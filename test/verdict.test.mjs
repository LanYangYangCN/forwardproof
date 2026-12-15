import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import {
  VERDICTS, EXIT_CODES, effectOfSeverity, verdictFromFindings,
  exitCodeForVerdict, combineProofStatuses,
} from '../src/verdict.mjs';
import { RULES, FORGE_CODES, finding } from '../src/rules.mjs';
import { UsageError, PolicyError, ChainError } from '../src/errors.mjs';
import { VERSION } from '../src/version.mjs';
import { renderText } from '../src/report.mjs';
import { auditPolicy } from '../src/audit.mjs';
import { validatePolicy, SCHEMA } from '../src/policy.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

test('effectOfSeverity：只有 critical / error / unproven 改变结论，warning 返回 null', () => {
  assert.equal(effectOfSeverity('critical'), VERDICTS.FORGEABLE);
  assert.equal(effectOfSeverity('error'), VERDICTS.FORGEABLE);
  assert.equal(effectOfSeverity('unproven'), VERDICTS.UNPROVEN);
  assert.equal(effectOfSeverity('warning'), null);
});

test('verdictFromFindings：forgeable 优先于 unproven 与 sound', () => {
  assert.equal(verdictFromFindings([]), VERDICTS.SOUND);
  assert.equal(verdictFromFindings([{ severity: 'warning' }]), VERDICTS.SOUND);
  assert.equal(verdictFromFindings([{ severity: 'unproven' }]), VERDICTS.UNPROVEN);
  assert.equal(verdictFromFindings([{ severity: 'unproven' }, { severity: 'error' }]), VERDICTS.FORGEABLE);
  assert.equal(verdictFromFindings([{ severity: 'critical' }, { severity: 'unproven' }]), VERDICTS.FORGEABLE);
});

test('exitCodeForVerdict：三值结论 → 0 / 1 / 3，未知 → 2', () => {
  assert.equal(exitCodeForVerdict(VERDICTS.SOUND), 0);
  assert.equal(exitCodeForVerdict(VERDICTS.FORGEABLE), 1);
  assert.equal(exitCodeForVerdict(VERDICTS.UNPROVEN), 3);
  assert.equal(exitCodeForVerdict('nope'), 2);
  assert.deepEqual(EXIT_CODES, { SOUND: 0, FORGEABLE: 1, USAGE: 2, UNPROVEN: 3 });
});

test('combineProofStatuses：unsound 优先于 unproven 与 sound', () => {
  assert.equal(combineProofStatuses(['sound', 'sound']), 'sound');
  assert.equal(combineProofStatuses(['sound', 'unproven']), 'unproven');
  assert.equal(combineProofStatuses(['unproven', 'unsound']), 'unsound');
  assert.equal(combineProofStatuses(['unsound', 'unproven', 'sound']), 'unsound');
  assert.equal(combineProofStatuses([]), 'sound');
});

test('规则表：FORGE_CODES 恰好是 forge 且会改变结论的规则码', () => {
  const expected = RULES.filter((r) => r.forge && (r.severity === 'critical' || r.severity === 'error'))
    .map((r) => r.code).sort();
  assert.deepEqual([...FORGE_CODES].sort(), expected);
  assert.ok(FORGE_CODES.size > 0);
  for (const r of RULES) {
    if (r.severity === 'warning') assert.ok(!FORGE_CODES.has(r.code), `${r.code} 是 warning，不能进 FORGE_CODES`);
  }
});

test('finding：未登记的规则码直接抛错（不复用 FP 命名空间）', () => {
  assert.throws(() => finding('FP999', 'x', 'y'), /未登记的规则码/);
  assert.throws(() => finding('ERR_USAGE', 'x', 'y'), /未登记的规则码/);
});

test('finding：返回对象字段与规则表一致（code / layer / severity / title）', () => {
  for (const code of ['FP101', 'FP142', 'FP150']) {
    const rule = RULES.find((r) => r.code === code);
    const f = finding(code, 'subject', 'message');
    assert.equal(f.code, rule.code);
    assert.equal(f.layer, rule.layer);
    assert.equal(f.severity, rule.severity);
    assert.equal(f.title, rule.title);
    assert.equal(f.subject, 'subject');
    assert.equal(f.message, 'message');
    assert.equal('witness' in f, false, '没有见证时不应带 witness 字段');
  }
});

test('错误类型：三类错误各有独立 name 与机器码（不复用 FP 命名空间）', () => {
  const cases = [
    [UsageError, 'UsageError', 'ERR_USAGE'],
    [PolicyError, 'PolicyError', 'ERR_POLICY'],
    [ChainError, 'ChainError', 'ERR_CHAIN'],
  ];
  for (const [Cls, name, code] of cases) {
    const e = new Cls('boom');
    assert.ok(e instanceof Error);
    assert.equal(e.name, name);
    assert.equal(e.code, code);
    assert.equal(e.message, 'boom');
    assert.ok(!/^FP\d{3}$/.test(code), '机器码不得复用 FP 规则码命名空间');
  }
});

test('version：VERSION 与 package.json 的 version 一致', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  assert.equal(VERSION, pkg.version);
  assert.match(VERSION, /^\d+\.\d+\.\d+$/);
});

test('renderText：末行退出码与结论一致（sound=0 / forgeable=1 / unproven=3）', () => {
  const mk = (over = {}) => validatePolicy({
    schema: SCHEMA, name: 't', trust: { mode: 'list', list: ['10.0.0.1'] },
    source: { headers: ['x-forwarded-for'] }, derivedClientPrivate: 'reject', ...over,
  });
  for (const [over, want] of [[{}, 0], [{ strategy: 'leftmost' }, 1], [{ strategy: 'opaque' }, 3]]) {
    const r = auditPolicy(mk(over));
    const lines = renderText(r).trimEnd().split('\n');
    assert.equal(lines[lines.length - 1], `退出码：${want}`, `${JSON.stringify(over)} 的末行退出码应为 ${want}`);
  }
});
