import { test } from 'node:test';
import assert from 'node:assert/strict';
import { provePolicy } from '../src/proof.mjs';
import { validatePolicy, SCHEMA } from '../src/policy.mjs';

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
  return validatePolicy(raw);
};

const obligation = (r, id) => r.obligations.find((o) => o.id === id);

test('provePolicy：健全策略 → 全部义务成立', () => {
  const r = provePolicy(mk());
  assert.equal(r.status, 'sound');
  for (const o of r.obligations) assert.equal(o.status, 'sound', `${o.id} 应为 sound：${o.detail}`);
});

test('provePolicy：义务集合固定', () => {
  const r = provePolicy(mk());
  assert.deepEqual(r.obligations.map((o) => o.id).sort(), [
    'A1-ANCHOR', 'A2-WALK', 'F1-FALLBACK', 'P1-PARSE', 'S1-SOURCE', 'T1-TRUST-SET', 'X1-PRIVATE',
  ]);
});

test('provePolicy：A1 锚定 —— peerMode=ignore 不成立', () => {
  assert.equal(obligation(provePolicy(mk({ peerMode: 'ignore' })), 'A1-ANCHOR').status, 'unsound');
});

test('provePolicy：A1 锚定 —— peerMode=opaque 未决', () => {
  assert.equal(obligation(provePolicy(mk({ peerMode: 'opaque' })), 'A1-ANCHOR').status, 'unproven');
});

test('provePolicy：A2 行走 —— leftmost 系列不成立', () => {
  for (const strategy of ['leftmost', 'leftmost-untrusted']) {
    assert.equal(obligation(provePolicy(mk({ strategy })), 'A2-WALK').status, 'unsound', strategy);
  }
});

test('provePolicy：A2 行走 —— rightmost 也不成立（攻击者可写最右条目）', () => {
  assert.equal(obligation(provePolicy(mk({ strategy: 'rightmost' })), 'A2-WALK').status, 'unsound');
});

test('provePolicy：A2 行走 —— rightmost-untrusted 成立', () => {
  assert.equal(obligation(provePolicy(mk()), 'A2-WALK').status, 'sound');
});

test('provePolicy：T1 信任集 —— 只有主机条目才成立', () => {
  assert.equal(obligation(provePolicy(mk()), 'T1-TRUST-SET').status, 'sound', '/32 单主机');
  assert.equal(obligation(provePolicy(mk({ trust: { mode: 'list', list: ['10.0.0.0/8'] } })), 'T1-TRUST-SET').status, 'unsound', '范围条目');
  assert.equal(obligation(provePolicy(mk({ trust: { mode: 'list', list: ['10.0.0.1', '10.0.0.2'] } })), 'T1-TRUST-SET').status, 'sound', '多个单主机');
});

test('provePolicy：T1 信任集 —— trust.mode=all 不成立', () => {
  assert.equal(obligation(provePolicy(mk({ trust: { mode: 'all' } })), 'T1-TRUST-SET').status, 'unsound');
});

test('provePolicy：T1 信任集 —— count 模式一律不成立', () => {
  assert.equal(obligation(provePolicy(mk({ trust: { mode: 'count', count: 1 } })), 'T1-TRUST-SET').status, 'unsound');
  assert.equal(obligation(provePolicy(mk({ trust: { mode: 'count', count: 9 } })), 'T1-TRUST-SET').status, 'unsound');
});

test('provePolicy：T1 信任集 —— none 与空列表成立', () => {
  assert.equal(obligation(provePolicy(mk({ trust: { mode: 'none' } })), 'T1-TRUST-SET').status, 'sound');
  assert.equal(obligation(provePolicy(mk({ trust: { mode: 'list', list: [] } })), 'T1-TRUST-SET').status, 'sound');
});

test('provePolicy：S1 来源 —— 只声明单值头不成立', () => {
  assert.equal(obligation(provePolicy(mk({ source: { headers: ['x-real-ip'] } })), 'S1-SOURCE').status, 'unsound');
});

test('provePolicy：S1 来源 —— singlesOverride 不成立', () => {
  const r = provePolicy(mk({ source: { headers: ['x-forwarded-for', 'x-real-ip'], singlesOverride: true } }));
  assert.equal(obligation(r, 'S1-SOURCE').status, 'unsound');
});

test('provePolicy：S1 来源 —— 列表头 + 单值头回退 → 未决（拓扑相关）', () => {
  const r = provePolicy(mk({ source: { headers: ['x-forwarded-for', 'x-real-ip'] } }));
  assert.equal(obligation(r, 'S1-SOURCE').status, 'unproven');
});

test('provePolicy：S1 来源 —— 只声明列表头成立', () => {
  assert.equal(obligation(provePolicy(mk()), 'S1-SOURCE').status, 'sound');
});

test('provePolicy：P1 解析 —— 可归因的三项不成立', () => {
  assert.equal(obligation(provePolicy(mk({ parse: { malformed: 'accept-raw' } })), 'P1-PARSE').status, 'unsound');
  assert.equal(obligation(provePolicy(mk({ parse: { malformed: 'skip' } })), 'P1-PARSE').status, 'unsound');
  assert.equal(obligation(provePolicy(mk({ parse: { multiHeader: 'first' } })), 'P1-PARSE').status, 'unsound');
});

test('provePolicy：P1 解析 —— empty=skip 与 mapped=literal 保持 sound（实测与规范等价）', () => {
  // 铁律 28/91：判据错了会伪装成「被审对象错了」。这两项实测不会造成伪造。
  assert.equal(obligation(provePolicy(mk({ parse: { empty: 'skip' } })), 'P1-PARSE').status, 'sound');
  assert.equal(obligation(provePolicy(mk({ parse: { mapped: 'literal' } })), 'P1-PARSE').status, 'sound');
  assert.equal(obligation(provePolicy(mk({ parse: { multiHeader: 'last' } })), 'P1-PARSE').status, 'sound');
  assert.equal(obligation(provePolicy(mk({ parse: { empty: 'stop' } })), 'P1-PARSE').status, 'sound');
});

test('provePolicy：F1 兜底 —— none 与 literal-header 不成立', () => {
  assert.equal(obligation(provePolicy(mk({ fallback: 'none' })), 'F1-FALLBACK').status, 'unsound');
  assert.equal(obligation(provePolicy(mk({ fallback: 'literal-header' })), 'F1-FALLBACK').status, 'unsound');
  assert.equal(obligation(provePolicy(mk({ fallback: 'peer' })), 'F1-FALLBACK').status, 'sound');
});

test('provePolicy：X1 私网派生身份 —— reject 成立，allow 是 warning', () => {
  assert.equal(obligation(provePolicy(mk({ derivedClientPrivate: 'reject' })), 'X1-PRIVATE').status, 'sound');
  assert.equal(obligation(provePolicy(mk({ derivedClientPrivate: 'allow' })), 'X1-PRIVATE').status, 'warning');
});

test('provePolicy：X1 的 warning 不把整体状态拉成 unsound', () => {
  assert.equal(provePolicy(mk({ derivedClientPrivate: 'allow' })).status, 'sound');
});

test('provePolicy：opaque dial 产生 OPAQUE 义务且整体未决', () => {
  const r = provePolicy(mk({ strategy: 'opaque' }));
  assert.equal(r.status, 'unproven');
  assert.ok(r.obligations.some((o) => o.id === 'OPAQUE-strategy'));
  assert.ok(r.opaqueDials.includes('strategy'));
});

test('provePolicy：嵌套 dial parse.port=opaque 也产生 OPAQUE 义务且整体未决', () => {
  const r = provePolicy(mk({ parse: { port: 'opaque' } }));
  assert.equal(r.status, 'unproven', 'parse.port=opaque 不能被静默当成 strip');
  assert.ok(r.obligations.some((o) => o.id === 'OPAQUE-parse.port'));
  assert.ok(r.opaqueDials.includes('parse.port'));
});

test('provePolicy：unsound 优先于 unproven', () => {
  const r = provePolicy(mk({ fallback: 'none', strategy: 'opaque' }));
  assert.equal(r.status, 'unsound', '既有 unsound 又有 unproven 时取 unsound');
});

test('provePolicy：不 import 求值器（结构证明只看 dial）', () => {
  // 这条用行为断言：给一份策略，证明层必须不依赖任何地址字面量也能出结论。
  const r = provePolicy(mk({ trust: { mode: 'list', list: ['203.0.113.0/24'] } }));
  assert.equal(obligation(r, 'T1-TRUST-SET').status, 'unsound');
  assert.match(obligation(r, 'T1-TRUST-SET').detail, /范围/);
});
