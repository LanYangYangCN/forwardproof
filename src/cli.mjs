// L6：CLI —— 参数解析、策略载入、审计、渲染、退出码。
//
// 退出码语义（铁律 12/58/128/132/140）：
//   0  sound      —— 未发现任何可被攻击者利用的构造
//   1  forgeable  —— 至少一条可复现的伪造构造
//   3  unproven   —— 存在模型外行为或两层证据矛盾（**不冒充 sound**）
//   2  用法错误   —— 参数 / 策略结构不合法（绝不静默回落）
//   退出码行由 report.mjs 统一追加到最后一行，且必须在屏幕上可见。

import { readFileSync } from 'node:fs';
import { validatePolicy, SCHEMA } from './policy.mjs';
import { auditPolicy } from './audit.mjs';
import { render } from './report.mjs';
import { EXIT_CODES, exitCodeForVerdict } from './verdict.mjs';
import { UsageError, PolicyError } from './errors.mjs';
import { VERSION } from './version.mjs';
import { RULES, RULES_BY_CODE } from './rules.mjs';

const USAGE = `forwardproof — 审「客户端身份派生策略」在攻击者控制转发头时是否可被伪造

用法：
  forwardproof audit <policy.json> [--format text|json|markdown] [--verbose] [--quiet]
  forwardproof explain <规则码>          # 解释某条规则码的含义与判据
  forwardproof rules [--format text|json|markdown]
  forwardproof --version | --help

退出码：
  0  健全（sound）      未发现可被攻击者利用的构造
  1  可伪造（forgeable）至少一条可复现的伪造构造
  3  未决（unproven）   存在模型外行为或两层证据矛盾
  2  用法错误           参数 / 策略结构不合法

策略 schema（${SCHEMA}）：
  {
    "schema": "${SCHEMA}",
    "name": "生产网关",
    "trust":  { "mode": "list|all|count|none", "list": ["10.0.0.0/8"], "count": 1 },
    "source": { "headers": ["x-forwarded-for"], "singlesOverride": false },
    "strategy": "rightmost-untrusted|leftmost-untrusted|leftmost|rightmost",
    "parse":  { "malformed": "stop|skip|accept-raw|reject",
                "mapped": "fold|literal", "port": "strip|keep",
                "multiHeader": "join|last|first", "empty": "skip|stop" },
    "fallback": "peer|none|literal-header",
    "derivedClientPrivate": "allow|reject",
    "peerMode": "consult|ignore"
  }

任一枚举值都可写成 "opaque" —— 表示该处行为不在模型内，策略将被判 unproven。`;

export function parseArgs(argv) {
  const out = { command: null, file: null, format: 'text', verbose: false, quiet: false, code: null, help: false, version: false };
  const rest = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--help' || a === '-h') out.help = true;
    else if (a === '--version') out.version = true;
    else if (a === '--verbose') out.verbose = true;
    else if (a === '--quiet' || a === '-q') out.quiet = true;
    else if (a === '--format' || a.startsWith('--format=')) {
      const v = a === '--format' ? argv[i + 1] : a.slice('--format='.length);
      if (v === undefined) throw new UsageError('--format 需要一个值（text / json / markdown）');
      if (!['text', 'json', 'markdown', 'md'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);
      out.format = v;
      if (a === '--format') i += 1;
    } else if (a.startsWith('-')) {
      throw new UsageError(`不认识的选项：${a}`);
    } else {
      rest.push(a);
    }
  }
  out.command = rest[0] ?? null;
  if (out.command === 'audit') out.file = rest[1] ?? null;
  if (out.command === 'explain') out.code = rest[1] ?? null;
  return out;
}

export function loadPolicy(path) {
  if (!path) throw new UsageError('缺少策略文件路径：forwardproof audit <policy.json>');
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch (e) {
    throw new UsageError(`读不到策略文件 ${path}：${e.message}`);
  }
  let raw;
  try {
    raw = JSON.parse(text);
  } catch (e) {
    throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);
  }
  return validatePolicy(raw);
}

// 返回 { stdout, exitCode }，不直接打印 —— 便于测试断言（铁律 133：结论逻辑必须在可 import 的模块里）。
export function run(argv) {
  const args = parseArgs(argv);

  if (args.version) return { stdout: `forwardproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };
  if (args.help) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };
  if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };

  if (args.command === 'audit') {
    const policy = loadPolicy(args.file);
    const result = auditPolicy(policy);
    if (args.quiet) {
      // 退出码行必须在屏幕上可见（铁律 128）：--quiet 只折叠发现列表，不折叠退出码。
      const code = exitCodeForVerdict(result.verdict);
      return { stdout: `结论：${result.verdict}\n退出码：${code}`, exitCode: code };
    }
    return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };
  }

  if (args.command === 'rules') {
    return { stdout: renderRules(RULES, args.format), exitCode: EXIT_CODES.SOUND };
  }

  if (args.command === 'explain') {
    if (!args.code) throw new UsageError('缺少规则码：forwardproof explain FP101');
    const rule = RULES_BY_CODE.get(args.code.toUpperCase());
    if (!rule) throw new UsageError(`未登记的规则码：${args.code}（可用 forwardproof rules 查看全部）`);
    return { stdout: renderExplain(rule), exitCode: EXIT_CODES.SOUND };
  }

  throw new UsageError(`不认识的子命令：${args.command}`);
}

export function renderRules(rules, format) {
  if (format === 'json' || format === 'markdown' || format === 'md') {
    return JSON.stringify(rules.map((r) => ({
      code: r.code, layer: r.layer, severity: r.severity, title: r.title, summary: r.summary, forge: r.forge,
    })), null, 2);
  }
  const L = ['规则码总表（按层级）', ''];
  const byLayer = new Map();
  for (const r of rules) {
    if (!byLayer.has(r.layer)) byLayer.set(r.layer, []);
    byLayer.get(r.layer).push(r);
  }
  for (const [layer, list] of byLayer) {
    L.push(`── ${layer} ──`);
    for (const r of list) {
      L.push(`  ${r.code} [${r.severity}] ${r.title}`);
      L.push(`      ${r.summary}`);
    }
    L.push('');
  }
  L.push(`共 ${rules.length} 条规则码。`);
  return L.join('\n');
}

export function renderExplain(rule) {
  return [
    `${rule.code} — ${rule.title}`,
    '',
    `层级：${rule.layer}`,
    `严重度：${rule.severity}${rule.severity === 'warning' ? '（提示，不改变结论）' : ''}`,
    `是否说明「身份可被伪造」：${rule.forge ? '是' : '否'}`,
    '',
    '含义：',
    `  ${rule.summary}`,
    '',
    '判据：',
    rule.witnessKind
      ? `  必须构造出 ${rule.witnessKind} 形态的见证，且「只把该 dial 改回默认值」后该见证消失（受控实验归因）。`
      : '  该规则码由结构证明与见证搜索的交叉核对触发，不需要单独的可复现构造。',
  ].join('\n');
}

export { USAGE };
