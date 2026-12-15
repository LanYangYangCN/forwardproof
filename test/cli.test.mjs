import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { run, parseArgs, loadPolicy, USAGE } from '../src/cli.mjs';
import { UsageError, PolicyError } from '../src/errors.mjs';
import { render, renderText, renderJson, renderMarkdown } from '../src/report.mjs';
import { auditPolicy } from '../src/audit.mjs';
import { validatePolicy, SCHEMA } from '../src/policy.mjs';
import { EXIT_CODES, VERDICTS } from '../src/verdict.mjs';

const mk = (over = {}) => {
  const raw = {
    schema: SCHEMA, name: 't',
    trust: { mode: 'list', list: ['10.0.0.1'] },
    source: { headers: ['x-forwarded-for'] },
    strategy: 'rightmost-untrusted', parse: {}, fallback: 'peer',
    derivedClientPrivate: 'reject', peerMode: 'consult',
    ...over,
  };
  if (over.trust) raw.trust = { mode: 'list', list: [], count: 0, ...over.trust };
  if (over.source) raw.source = { headers: ['x-forwarded-for'], singlesOverride: false, ...over.source };
  if (over.parse) raw.parse = { malformed: 'stop', mapped: 'fold', port: 'strip', multiHeader: 'join', empty: 'skip', ...over.parse };
  return raw;
};

let dir;
const write = (name, obj) => {
  if (!dir) dir = mkdtempSync(join(tmpdir(), 'forwardproof-'));
  const p = join(dir, name);
  writeFileSync(p, typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2));
  return p;
};

process.on('exit', () => { if (dir) rmSync(dir, { recursive: true, force: true }); });

// ── 参数解析 ────────────────────────────────────────────────
test('parseArgs：基本子命令与选项', () => {
  const a = parseArgs(['audit', 'p.json', '--verbose']);
  assert.equal(a.command, 'audit');
  assert.equal(a.file, 'p.json');
  assert.equal(a.verbose, true);
});

test('parseArgs：--format 两种写法都支持', () => {
  assert.equal(parseArgs(['audit', 'p.json', '--format', 'json']).format, 'json');
  assert.equal(parseArgs(['audit', 'p.json', '--format=json']).format, 'json');
});

test('parseArgs：非法 --format 报用法错误', () => {
  assert.throws(() => parseArgs(['audit', 'p.json', '--format', 'yaml']), UsageError);
  assert.throws(() => parseArgs(['audit', 'p.json', '--format']), UsageError);
});

test('parseArgs：未知选项报用法错误', () => {
  assert.throws(() => parseArgs(['audit', 'p.json', '--bogus']), UsageError);
});

test('parseArgs：--help / --version', () => {
  assert.equal(parseArgs(['--help']).help, true);
  assert.equal(parseArgs(['-h']).help, true);
  assert.equal(parseArgs(['--version']).version, true);
});

// ── 退出码（铁律 12/58/128/132/140）────────────────────────────
test('run：健全策略 → 退出码 0', () => {
  const r = run(['audit', write('sound.json', mk())]);
  assert.equal(r.exitCode, EXIT_CODES.SOUND);
});

test('run：可伪造策略 → 退出码 1', () => {
  const r = run(['audit', write('forgeable.json', mk({ strategy: 'leftmost' }))]);
  assert.equal(r.exitCode, EXIT_CODES.FORGEABLE);
});

test('run：opaque 策略 → 退出码 3（不冒充 0）', () => {
  const r = run(['audit', write('opaque.json', mk({ strategy: 'opaque' }))]);
  assert.equal(r.exitCode, EXIT_CODES.UNPROVEN);
});

test('run：策略结构非法 → PolicyError（CLI 退出 2）', () => {
  const p = write('bad.json', { schema: SCHEMA, name: 'x', strategy: 'nope' });
  assert.throws(() => run(['audit', p]), PolicyError);
});

test('run：JSON 语法错误 → PolicyError', () => {
  const p = write('broken.json', '{ not json');
  assert.throws(() => run(['audit', p]), PolicyError);
});

test('run：文件不存在 → UsageError', () => {
  assert.throws(() => run(['audit', '/nonexistent/policy.json']), UsageError);
});

test('run：缺文件参数 → UsageError', () => {
  assert.throws(() => run(['audit']), UsageError);
});

test('run：未知子命令 → UsageError', () => {
  assert.throws(() => run(['frobnicate']), UsageError);
});

test('run：无参数 → 打印用法且退出码 2', () => {
  const r = run([]);
  assert.equal(r.exitCode, EXIT_CODES.USAGE);
  assert.match(r.stdout, /用法/);
});

test('run：--help → 退出码 0 且含用法', () => {
  const r = run(['--help']);
  assert.equal(r.exitCode, EXIT_CODES.SOUND);
  assert.match(r.stdout, /退出码/);
});

test('run：--version → 版本号', () => {
  const r = run(['--version']);
  assert.match(r.stdout, /forwardproof \d+\.\d+\.\d+/);
});

// ── 退出码行必须在屏幕上（铁律 12/58/128）──────────────────────
test('run：text 格式的报告末行必须是退出码行', () => {
  for (const [name, over] of [['a.json', {}], ['b.json', { strategy: 'leftmost' }], ['c.json', { strategy: 'opaque' }]]) {
    const r = run(['audit', write(name, mk(over))]);
    const lines = r.stdout.trimEnd().split('\n');
    assert.match(lines[lines.length - 1], /^退出码：\d+$/, `${name} 末行应是退出码行，实际 ${JSON.stringify(lines[lines.length - 1])}`);
  }
});

test('run：--quiet 仍打印结论（不能什么都不说）', () => {
  const r = run(['audit', write('q.json', mk()), '--quiet']);
  assert.match(r.stdout, /结论：sound/);
  assert.match(r.stdout, /退出码：0/, '--quiet 也必须把退出码行留在屏幕上');
  const f = run(['audit', write('q2.json', mk({ strategy: 'leftmost' })), '--quiet']);
  assert.match(f.stdout, /退出码：1/);
  assert.equal(f.exitCode, 1);
});

// ── 三种输出格式 ────────────────────────────────────────────
test('run：json 格式可被 JSON.parse 且含退出码字段', () => {
  const r = run(['audit', write('j.json', mk({ strategy: 'leftmost' })), '--format', 'json']);
  const obj = JSON.parse(r.stdout);
  assert.equal(obj.schema, 'forwardproof.report.v1');
  assert.equal(obj.verdict, 'forgeable');
  assert.equal(obj.exitCode, 1);
  assert.ok(Array.isArray(obj.findings));
});

test('run：markdown 格式含结论与义务表', () => {
  const r = run(['audit', write('m.json', mk()), '--format', 'markdown']);
  assert.match(r.stdout, /^# /);
  assert.match(r.stdout, /\*\*结论：sound\*\*/);
  assert.match(r.stdout, /A1-ANCHOR/);
});

test('run：markdown 与 json 的结论一致（同一份输入）', () => {
  const p = write('same.json', mk({ fallback: 'none' }));
  const t = run(['audit', p]);
  const j = JSON.parse(run(['audit', p, '--format', 'json']).stdout);
  const m = run(['audit', p, '--format', 'markdown']);
  assert.equal(j.verdict, 'forgeable');
  assert.match(t.stdout, /forgeable/);
  assert.match(m.stdout, /forgeable/);
});

// ── rules / explain 子命令 ──────────────────────────────────
test('run：rules 列出全部规则码', () => {
  const r = run(['rules']);
  assert.match(r.stdout, /FP101/);
  assert.match(r.stdout, /FP151/);
  assert.match(r.stdout, /共 \d+ 条规则码/);
});

test('run：rules --format json 可解析', () => {
  const arr = JSON.parse(run(['rules', '--format', 'json']).stdout);
  assert.ok(Array.isArray(arr));
  assert.ok(arr.every((x) => x.code && x.layer && x.severity));
});

test('run：explain 解释单条规则码', () => {
  const r = run(['explain', 'FP101']);
  assert.match(r.stdout, /FP101/);
  assert.match(r.stdout, /判据/);
});

test('run：explain 小写码也能识别', () => {
  assert.match(run(['explain', 'fp101']).stdout, /FP101/);
});

test('run：explain 未知码 → UsageError', () => {
  assert.throws(() => run(['explain', 'FP999']), UsageError);
  assert.throws(() => run(['explain']), UsageError);
});

// ── 渲染器字段契约（铁律 25/84）──────────────────────────────
test('renderText：三态折叠 —— 提示单独分组且标注不改变结论', () => {
  const r = auditPolicy(validatePolicy(mk({ derivedClientPrivate: 'allow', strategy: 'leftmost' })));
  const text = renderText(r);
  assert.match(text, /会改变结论的发现/);
  assert.match(text, /提示/);
  assert.match(text, /不改变结论/);
  // 层级标签本身已带「层」字，渲染时不得再拼一个（否则屏幕上出现「锚定层层」）
  assert.doesNotMatch(text, /层层/);
  assert.match(text, /（锚定层）/);
  assert.match(text, /（兜底层）/);
});

test('renderText：健全策略明确说「未发现」', () => {
  const r = auditPolicy(validatePolicy(mk()));
  assert.match(renderText(r), /未发现任何可被攻击者利用的构造/);
});

test('renderJson：BigInt 不会导致序列化失败', () => {
  const r = auditPolicy(validatePolicy(mk({ trust: { mode: 'list', list: ['10.0.0.0/8'] } })));
  assert.doesNotThrow(() => renderJson(r));
});

test('renderMarkdown：findings 为空时说明「无」', () => {
  const r = auditPolicy(validatePolicy(mk()));
  assert.match(renderMarkdown(r), /## 发现\n\n无。/);
});

test('render：未知格式回落 text', () => {
  const r = auditPolicy(validatePolicy(mk()));
  assert.equal(render(r, 'unknown'), renderText(r));
});

// ── loadPolicy ─────────────────────────────────────────────
test('loadPolicy：正常载入并归一', () => {
  const p = loadPolicy(write('ok.json', mk()));
  assert.equal(p.schema, SCHEMA);
  assert.equal(p.name, 't');
});

test('loadPolicy：未知字段被拒', () => {
  const p = write('extra.json', { ...mk(), bogus: 1 });
  assert.throws(() => loadPolicy(p), PolicyError);
});

test('USAGE：必须说明四种退出码', () => {
  for (const code of ['0', '1', '2', '3']) assert.ok(USAGE.includes(code), `用法应说明退出码 ${code}`);
  assert.match(USAGE, /opaque/);
});
