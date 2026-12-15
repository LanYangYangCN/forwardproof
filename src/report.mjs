// L5：报告渲染 —— 把审计结果变成屏幕文本 / JSON / Markdown。
// 与生产者（audit.mjs）之间靠**字段名契约**连接，测试里有渲染级断言（铁律 25/84）。
//
// 三态折叠（铁律 107/108）：
//   · 结论行永远第一屏可见；
//   · findings 按严重度分组，warning 明确标注「不改变结论」；
//   · 见证的复现信息只在 `--verbose` 时展开，但**始终**打印 headersText（那是复现命令）。

import { RULES_BY_CODE, LAYER_LABELS } from './rules.mjs';
import { VERDICTS, EXIT_CODES } from './verdict.mjs';

const VERDICT_MARK = { sound: '✔', forgeable: '✘', unproven: '？' };

function severityTag(sev) {
  return { critical: '严重', error: '错误', warning: '提示', unproven: '未决' }[sev] ?? sev;
}

export function renderText(result, options = {}) {
  const { verbose = false } = options;
  const L = [];
  const mark = VERDICT_MARK[result.verdict] ?? '?';
  const exit = result.verdict === VERDICTS.SOUND ? EXIT_CODES.SOUND
    : result.verdict === VERDICTS.FORGEABLE ? EXIT_CODES.FORGEABLE : EXIT_CODES.UNPROVEN;

  L.push(`策略：${result.policy}`);
  L.push(`结论：${mark} ${result.verdict}（结构证明 ${result.proof.status}｜见证 ${result.witnesses.length} 条｜发现 ${result.findings.length} 条）`);
  L.push('');

  if (result.findings.length === 0) {
    L.push('未发现任何可被攻击者利用的构造。');
    L.push('结构证明的每条义务都成立，见证搜索也未能构造出反例。');
  } else {
    const deciding = result.findings.filter((f) => f.severity !== 'warning');
    const hints = result.findings.filter((f) => f.severity === 'warning');
    if (deciding.length > 0) {
      L.push(`── 会改变结论的发现（${deciding.length}）${'─'.repeat(30)}`);
      for (const f of deciding) L.push(...renderFinding(f, verbose));
      L.push('');
    }
    if (hints.length > 0) {
      L.push(`── 提示（${hints.length}）· 不改变结论，仅供排查 ${'─'.repeat(16)}`);
      for (const f of hints) L.push(...renderFinding(f, verbose));
      L.push('');
    }
  }

  if (result.opaqueDials.length > 0) {
    L.push(`── 模型外行为（${result.opaqueDials.length}）${'─'.repeat(32)}`);
    L.push(`  ${result.opaqueDials.join('、')} 被声明为 opaque：这些地方的行为无法从策略文本判读。`);
    L.push('  结论为 unproven —— 本工具不把「不知道」当成「没问题」。');
    L.push('');
  }

  L.push(`退出码：${exit}`);
  return L.join('\n');
}

function renderFinding(f, verbose) {
  const out = [];
  out.push(`  [${severityTag(f.severity)}] ${f.code} ${f.title}（${LAYER_LABELS[f.layer]?.split(' ')[0] ?? `${f.layer}层`}）`);
  out.push(`      ${f.message}`);
  const w = f.witness;
  if (w) {
    out.push(`      复现：对端 ${w.attacker} 发送 ${w.headersText}`);
    if (w.derived !== undefined && w.derived !== null) out.push(`      派生身份：${w.derived}（${w.derivedClass}）`);
    if (w.reference !== undefined && w.reference !== null) out.push(`      规范算法：${w.reference}`);
    if (w.trustEntry) out.push(`      相关信任条目：${w.trustEntry}`);
    if (w.necessity === 'unconditional') out.push('      归因：无法用受控实验归因（有害值即默认值）——已降级为提示');
    if (verbose) {
      out.push(`      见证类型：${w.kind}`);
      out.push(`      根因 dial：${w.rootDial ?? '（补充证据）'}`);
      if (w.via) out.push(`      行走终点：${w.via}`);
    }
  }
  return out;
}

export function renderJson(result) {
  return JSON.stringify({
    schema: 'forwardproof.report.v1',
    policy: result.policy,
    verdict: result.verdict,
    exitCode: result.verdict === VERDICTS.SOUND ? EXIT_CODES.SOUND
      : result.verdict === VERDICTS.FORGEABLE ? EXIT_CODES.FORGEABLE : EXIT_CODES.UNPROVEN,
    proof: result.proof,
    witnessCount: result.witnesses.length,
    opaqueDials: result.opaqueDials,
    findings: result.findings.map((f) => ({
      code: f.code, layer: f.layer, severity: f.severity, title: f.title,
      subject: f.subject, message: f.message,
      ...(f.witness ? { witness: f.witness } : {}),
    })),
  }, null, 2);
}

export function renderMarkdown(result) {
  const L = [];
  L.push(`# 客户端身份派生策略审计 — ${result.policy}`);
  L.push('');
  L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);
  L.push('');
  L.push('## 结构证明义务');
  L.push('');
  L.push('| 义务 | 主张 | 状态 | 说明 |');
  L.push('|---|---|---|---|');
  for (const o of result.proof.obligations) {
    L.push(`| \`${o.id}\` | ${o.claim} | ${o.status} | ${o.detail} |`);
  }
  L.push('');
  L.push('## 发现');
  L.push('');
  if (result.findings.length === 0) {
    L.push('无。');
  } else {
    L.push('| 规则 | 严重度 | 层级 | 标题 | 说明 |');
    L.push('|---|---|---|---|---|');
    for (const f of result.findings) {
      L.push(`| \`${f.code}\` | ${f.severity} | ${f.layer} | ${f.title} | ${f.message} |`);
    }
  }
  L.push('');
  if (result.witnesses.length > 0) {
    L.push('## 可复现构造');
    L.push('');
    for (const w of result.witnesses) {
      L.push(`- \`${w.code}\` — ${w.message}`);
    }
    L.push('');
  }
  return L.join('\n');
}

export function render(result, format, options = {}) {
  if (format === 'json') return renderJson(result);
  if (format === 'markdown' || format === 'md') return renderMarkdown(result);
  return renderText(result, options);
}

export { VERDICT_MARK, severityTag };
