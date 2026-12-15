import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as api from '../src/index.mjs';

// 回归：index.mjs 曾导出一个 rules.mjs 里不存在的名字（SEVERITIES），
// 而全部单元测试都是按模块直连 import 的 —— 包入口坏了却没有任何用例会红。
// 这两条用例专门盯住「包入口」本身。
const EXPECTED = [
  'ChainError', 'DECIDING_SEVERITIES', 'EXIT_CODES', 'FALLBACKS', 'FORGE_CODES', 'HEADER_KINDS', 'HEADER_PEER',
  'LAYERS', 'LAYER_LABELS', 'PEER_MODES', 'PolicyError', 'RULES', 'RULES_BY_CODE', 'RULE_ORDER', 'SCHEMA',
  'SEVERITIES', 'STRATEGIES', 'TRUST_MODES', 'USAGE', 'UsageError', 'VERDICTS', 'VERDICT_LABELS', 'VERDICT_MARK',
  'VERSION', 'WITNESS_KINDS', 'addressKey', 'auditPolicy', 'chainFromPeer', 'cidrContains', 'classify',
  'classifyElement', 'collectWitnesses', 'combineProofStatuses', 'crossCheck', 'derivePolicy', 'dialIsNecessary',
  'effectOfSeverity', 'exitCodeForVerdict', 'finding', 'formatIPv4', 'formatIPv6', 'headerValuesOf', 'isDeviant',
  'isDocumentation', 'isLinkLocal', 'isLoopback', 'isObfuscated', 'isPrivate', 'loadPolicy', 'opaqueDials',
  'parseAddress', 'parseArgs', 'parseCidr', 'provePolicy', 'proxyText', 'render', 'renderExplain', 'renderJson',
  'renderMarkdown', 'renderRules', 'renderText', 'resetDial', 'resolveReference', 'run', 'sameAddress',
  'severityTag', 'splitChain', 'stripPort', 'trustedCidrsOf', 'validatePolicy', 'verdictFromFindings',
];

test('index：公开 API 的导出集合与清单逐项一致（回归：曾导出不存在的 SEVERITIES）', () => {
  const actual = Object.keys(api).sort();
  assert.deepEqual(actual, [...EXPECTED].sort());
  for (const name of EXPECTED) assert.notEqual(api[name], undefined, `导出 ${name} 不能是 undefined`);
});

test('index：极简策略（省略 trust 字段）可审计且为 sound（回归：缺省 trust 曾缺 cidrs）', () => {
  const p = api.validatePolicy({ schema: api.SCHEMA, name: 'minimal' });
  assert.deepEqual(p.trust.cidrs, []);
  const r = api.auditPolicy(p);
  assert.equal(r.verdict, api.VERDICTS.SOUND);
  assert.equal(r.findings.length, 0);
});

test('index：SEVERITIES 覆盖规则表里出现的每一种严重度，DECIDING_SEVERITIES 是它的子集', () => {
  for (const r of api.RULES) assert.ok(api.SEVERITIES.includes(r.severity), `${r.code} 的严重度 ${r.severity} 不在 SEVERITIES 里`);
  for (const s of api.DECIDING_SEVERITIES) assert.ok(api.SEVERITIES.includes(s), `${s} 不在 SEVERITIES 里`);
  assert.deepEqual(api.DECIDING_SEVERITIES, ['critical', 'error', 'unproven']);
});
