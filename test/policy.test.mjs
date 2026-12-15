import { test } from 'node:test';
import assert from 'node:assert/strict';
import { validatePolicy, opaqueDials, SCHEMA, HEADER_KINDS } from '../src/policy.mjs';
import { PolicyError } from '../src/errors.mjs';

const base = (over = {}) => ({
  schema: SCHEMA, name: 't',
  trust: { mode: 'list', list: ['10.0.0.1'] },
  source: { headers: ['x-forwarded-for'] },
  strategy: 'rightmost-untrusted', parse: {}, fallback: 'peer',
  derivedClientPrivate: 'reject', peerMode: 'consult',
  ...over,
});

test('validatePolicy：默认值补齐', () => {
  const p = validatePolicy({ schema: SCHEMA, name: 'x' });
  assert.equal(p.strategy, 'rightmost-untrusted');
  assert.equal(p.fallback, 'peer');
  assert.equal(p.derivedClientPrivate, 'allow');
  assert.equal(p.peerMode, 'consult');
  assert.deepEqual(p.parse, { malformed: 'stop', mapped: 'fold', port: 'strip', multiHeader: 'join', empty: 'skip' });
  assert.deepEqual(p.source.headers, ['x-forwarded-for']);
  assert.equal(p.trust.mode, 'list');
});

test('validatePolicy：schema 不符一律拒绝（不静默回落）', () => {
  assert.throws(() => validatePolicy({ schema: 'wrong', name: 'x' }), PolicyError);
  assert.throws(() => validatePolicy({ name: 'x' }), PolicyError);
});

test('validatePolicy：未知字段拒绝（含顶层与嵌套）', () => {
  assert.throws(() => validatePolicy(base({ extra: 1 })), /不认识的字段/);
  assert.throws(() => validatePolicy(base({ trust: { mode: 'list', bogus: 1 } })), /不认识的字段/);
  assert.throws(() => validatePolicy(base({ source: { headers: ['x-forwarded-for'], bogus: 1 } })), /不认识的字段/);
  assert.throws(() => validatePolicy(base({ parse: { bogus: 'x' } })), /不认识的字段/);
});

test('validatePolicy：枚举值非法一律拒绝', () => {
  assert.throws(() => validatePolicy(base({ strategy: 'nope' })), PolicyError);
  assert.throws(() => validatePolicy(base({ fallback: 'nope' })), PolicyError);
  assert.throws(() => validatePolicy(base({ derivedClientPrivate: 'nope' })), PolicyError);
  assert.throws(() => validatePolicy(base({ peerMode: 'nope' })), PolicyError);
  assert.throws(() => validatePolicy(base({ trust: { mode: 'nope' } })), PolicyError);
  assert.throws(() => validatePolicy(base({ parse: { mapped: 'nope' } })), PolicyError);
});

test('validatePolicy：opaque 是合法值（显式弃权）', () => {
  const p = validatePolicy(base({ strategy: 'opaque', fallback: 'opaque' }));
  assert.equal(p.strategy, 'opaque');
  assert.equal(p.fallback, 'opaque');
  assert.deepEqual(opaqueDials(p).sort(), ['fallback', 'strategy']);
});

test('validatePolicy：opaqueDials 覆盖 trust.mode 与 parse.malformed', () => {
  const p = validatePolicy(base({ trust: { mode: 'opaque' }, parse: { malformed: 'opaque' } }));
  const dials = opaqueDials(p);
  assert.ok(dials.includes('trust.mode'));
  assert.ok(dials.includes('parse.malformed'));
});

test('validatePolicy：省略 trust 字段时也带 cidrs 数组（回归：曾让 provePolicy 崩溃）', () => {
  const p = validatePolicy({ schema: SCHEMA, name: 'minimal' });
  assert.deepEqual(p.trust.cidrs, [], '缺省 trust 必须有空的 cidrs，否则 provePolicy 读 trust.cidrs.filter 直接 TypeError');
  assert.equal(p.trust.mode, 'list');
});

test('validatePolicy：opaqueDials 覆盖 parse 下全部五个 dial（不只 malformed）', () => {
  const p = validatePolicy(base({ parse: { mapped: 'opaque', port: 'opaque', multiHeader: 'opaque', empty: 'opaque' } }));
  assert.deepEqual(opaqueDials(p).sort(), ['parse.empty', 'parse.mapped', 'parse.multiHeader', 'parse.port']);
});

test('validatePolicy：trust.count 必须是非负整数', () => {
  assert.throws(() => validatePolicy(base({ trust: { mode: 'count', count: -1 } })), PolicyError);
  assert.throws(() => validatePolicy(base({ trust: { mode: 'count', count: 1.5 } })), PolicyError);
  assert.throws(() => validatePolicy(base({ trust: { mode: 'count', count: '3' } })), PolicyError);
});

test('validatePolicy：mode=count 且 count=0 被拒（与 mode=none 重复）', () => {
  assert.throws(() => validatePolicy(base({ trust: { mode: 'count', count: 0 } })), /必须 ≥ 1/);
});

test('validatePolicy：trust.list 非法 CIDR 拒绝', () => {
  assert.throws(() => validatePolicy(base({ trust: { mode: 'list', list: ['nope'] } })), /不是合法 CIDR/);
  assert.throws(() => validatePolicy(base({ trust: { mode: 'list', list: ['10.0.0.0/33'] } })), /不是合法 CIDR/);
  assert.throws(() => validatePolicy(base({ trust: { mode: 'list', list: [1] } })), /必须是字符串/);
});

test('validatePolicy：trust.list 按掩码后形式去重', () => {
  const p = validatePolicy(base({ trust: { mode: 'list', list: ['10.0.0.0/8', '10.1.2.3/8'] } }));
  assert.equal(p.trust.list.length, 1, '两者掩码后都是 10.0.0.0/8');
  assert.equal(p.trust.list[0], '10.0.0.0/8');
});

test('validatePolicy：source.headers 必须是已知转发头', () => {
  assert.throws(() => validatePolicy(base({ source: { headers: ['x-bogus'] } })), /不是已知的转发头/);
  assert.throws(() => validatePolicy(base({ source: { headers: [] } })), /不能为空/);
  assert.throws(() => validatePolicy(base({ source: { headers: ['x-forwarded-for', 'X-Forwarded-For'] } })), /出现了两次/);
});

test('validatePolicy：source.headers 大小写归一', () => {
  const p = validatePolicy(base({ source: { headers: ['X-Forwarded-For'] } }));
  assert.deepEqual(p.source.headers, ['x-forwarded-for']);
});

test('validatePolicy：singlesOverride 必须是布尔值', () => {
  assert.throws(() => validatePolicy(base({ source: { headers: ['x-forwarded-for'], singlesOverride: 'yes' } })), PolicyError);
});

test('validatePolicy：name 必须是非空字符串', () => {
  assert.throws(() => validatePolicy(base({ name: '' })), PolicyError);
  assert.throws(() => validatePolicy(base({ name: 1 })), PolicyError);
});

test('validatePolicy：非对象输入拒绝', () => {
  for (const bad of [null, undefined, 'x', 1, []]) {
    assert.throws(() => validatePolicy(bad), PolicyError);
  }
});

test('HEADER_KINDS：列表头与单值头分类正确', () => {
  assert.equal(HEADER_KINDS['x-forwarded-for'], 'list');
  assert.equal(HEADER_KINDS.forwarded, 'list');
  assert.equal(HEADER_KINDS['x-real-ip'], 'single');
  assert.equal(HEADER_KINDS['cf-connecting-ip'], 'single');
  assert.equal(HEADER_KINDS['true-client-ip'], 'single');
  assert.equal(HEADER_KINDS['x-bogus'], undefined);
});

test('validatePolicy：返回的策略对象不可再含未知键', () => {
  const p = validatePolicy(base());
  const allowed = ['schema', 'name', 'trust', 'source', 'strategy', 'parse', 'fallback', 'derivedClientPrivate', 'peerMode'];
  for (const k of Object.keys(p)) assert.ok(allowed.includes(k), `不应出现 ${k}`);
});
