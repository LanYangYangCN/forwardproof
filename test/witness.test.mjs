import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  collectWitnesses, isolateDial, resetDial, isDeviant, dialIsNecessary,
  proxyText, WITNESS_KINDS, PUBLIC_A, PUBLIC_T, LOOP_T, PROXY,
} from '../src/witness.mjs';
import { validatePolicy, SCHEMA } from '../src/policy.mjs';
import { derivePolicy } from '../src/derive.mjs';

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

const codes = (policy) => [...new Set(collectWitnesses(policy).map((w) => w.code))].sort();
const witnessOf = (policy, code) => collectWitnesses(policy).find((w) => w.code === code);

// ── 健全策略不得产生任何见证 ─────────────────────────────────
test('见证搜索：健全策略 → 零见证', () => {
  assert.deepEqual(collectWitnesses(mk()), []);
});

// ── 每个 dial 的专用探针都必须能单独隔离出对应规则码（受控实验）──
// 每条用例显式写出（不用 for 循环动态生成）—— 静态 test( 计数才能与实跑 # tests 三向对齐。
// 本表仍保留给「见证形态覆盖」等聚合断言使用。
const DIAL_CASES = [
  ['FP101', { trust: { mode: 'all' } }],
  ['FP111', { trust: { mode: 'list', list: ['0.0.0.0/0'] } }],
  ['FP113', { trust: { mode: 'list', list: ['203.0.113.0/24'] } }],
  ['FP112', { trust: { mode: 'list', list: ['127.0.0.0/8'] } }],
  ['FP110', { trust: { mode: 'list', list: ['192.168.0.0/16'] } }],
  ['FP115', { trust: { mode: 'count', count: 2 } }],
  ['FP114', { trust: { mode: 'count', count: 8 } }],
  ['FP102', { strategy: 'leftmost' }],
  ['FP102', { strategy: 'leftmost-untrusted' }],
  ['FP103', { strategy: 'rightmost' }],
  ['FP104', { peerMode: 'ignore' }],
  ['FP120', { source: { headers: ['x-forwarded-for', 'x-real-ip'], singlesOverride: true } }],
  ['FP121', { source: { headers: ['x-real-ip'] } }],
  ['FP122', { source: { headers: ['x-forwarded-for', 'x-real-ip'] } }],
  ['FP130', { parse: { malformed: 'accept-raw' } }],
  ['FP131', { parse: { malformed: 'skip' } }],
  ['FP136', { parse: { multiHeader: 'first' } }],
  ['FP132', { parse: { mapped: 'literal' } }],
  ['FP133', { parse: { port: 'keep' } }],
  ['FP143', { parse: { empty: 'stop' } }],
  ['FP140', { fallback: 'none' }],
  ['FP141', { fallback: 'literal-header' }],
  ['FP142', { derivedClientPrivate: 'allow' }],
];
test('专用探针：FP101 在 {"trust":{"mode":"all"}} 下被单独触发', () => {
  const policy = mk({"trust":{"mode":"all"}});
  assert.ok(codes(policy).includes('FP101'), '应触发 FP101，实际 ' + codes(policy).join(','));
});

test('专用探针：FP111 在 {"trust":{"mode":"list","list":["0.0.0.0/0"]}} 下被单独触发', () => {
  const policy = mk({"trust":{"mode":"list","list":["0.0.0.0/0"]}});
  assert.ok(codes(policy).includes('FP111'), '应触发 FP111，实际 ' + codes(policy).join(','));
});

test('专用探针：FP113 在 {"trust":{"mode":"list","list":["203.0.113.0/24"]}} 下被单独触发', () => {
  const policy = mk({"trust":{"mode":"list","list":["203.0.113.0/24"]}});
  assert.ok(codes(policy).includes('FP113'), '应触发 FP113，实际 ' + codes(policy).join(','));
});

test('专用探针：FP112 在 {"trust":{"mode":"list","list":["127.0.0.0/8"]}} 下被单独触发', () => {
  const policy = mk({"trust":{"mode":"list","list":["127.0.0.0/8"]}});
  assert.ok(codes(policy).includes('FP112'), '应触发 FP112，实际 ' + codes(policy).join(','));
});

test('专用探针：FP110 在 {"trust":{"mode":"list","list":["192.168.0.0/16"]}} 下被单独触发', () => {
  const policy = mk({"trust":{"mode":"list","list":["192.168.0.0/16"]}});
  assert.ok(codes(policy).includes('FP110'), '应触发 FP110，实际 ' + codes(policy).join(','));
});

test('专用探针：FP115 在 {"trust":{"mode":"count","count":2}} 下被单独触发', () => {
  const policy = mk({"trust":{"mode":"count","count":2}});
  assert.ok(codes(policy).includes('FP115'), '应触发 FP115，实际 ' + codes(policy).join(','));
});

test('专用探针：FP114 在 {"trust":{"mode":"count","count":8}} 下被单独触发', () => {
  const policy = mk({"trust":{"mode":"count","count":8}});
  assert.ok(codes(policy).includes('FP114'), '应触发 FP114，实际 ' + codes(policy).join(','));
});

test('专用探针：FP102 在 {"strategy":"leftmost"} 下被单独触发', () => {
  const policy = mk({"strategy":"leftmost"});
  assert.ok(codes(policy).includes('FP102'), '应触发 FP102，实际 ' + codes(policy).join(','));
});

test('专用探针：FP102 在 {"strategy":"leftmost-untrusted"} 下被单独触发', () => {
  const policy = mk({"strategy":"leftmost-untrusted"});
  assert.ok(codes(policy).includes('FP102'), '应触发 FP102，实际 ' + codes(policy).join(','));
});

test('专用探针：FP103 在 {"strategy":"rightmost"} 下被单独触发', () => {
  const policy = mk({"strategy":"rightmost"});
  assert.ok(codes(policy).includes('FP103'), '应触发 FP103，实际 ' + codes(policy).join(','));
});

test('专用探针：FP104 在 {"peerMode":"ignore"} 下被单独触发', () => {
  const policy = mk({"peerMode":"ignore"});
  assert.ok(codes(policy).includes('FP104'), '应触发 FP104，实际 ' + codes(policy).join(','));
});

test('专用探针：FP120 在 {"source":{"headers":["x-forwarded-for","x-real-ip"],"singlesOverride":true}} 下被单独触发', () => {
  const policy = mk({"source":{"headers":["x-forwarded-for","x-real-ip"],"singlesOverride":true}});
  assert.ok(codes(policy).includes('FP120'), '应触发 FP120，实际 ' + codes(policy).join(','));
});

test('专用探针：FP121 在 {"source":{"headers":["x-real-ip"]}} 下被单独触发', () => {
  const policy = mk({"source":{"headers":["x-real-ip"]}});
  assert.ok(codes(policy).includes('FP121'), '应触发 FP121，实际 ' + codes(policy).join(','));
});

test('专用探针：FP122 在 {"source":{"headers":["x-forwarded-for","x-real-ip"]}} 下被单独触发', () => {
  const policy = mk({"source":{"headers":["x-forwarded-for","x-real-ip"]}});
  assert.ok(codes(policy).includes('FP122'), '应触发 FP122，实际 ' + codes(policy).join(','));
});

test('专用探针：FP130 在 {"parse":{"malformed":"accept-raw"}} 下被单独触发', () => {
  const policy = mk({"parse":{"malformed":"accept-raw"}});
  assert.ok(codes(policy).includes('FP130'), '应触发 FP130，实际 ' + codes(policy).join(','));
});

test('专用探针：FP131 在 {"parse":{"malformed":"skip"}} 下被单独触发', () => {
  const policy = mk({"parse":{"malformed":"skip"}});
  assert.ok(codes(policy).includes('FP131'), '应触发 FP131，实际 ' + codes(policy).join(','));
});

test('专用探针：FP136 在 {"parse":{"multiHeader":"first"}} 下被单独触发', () => {
  const policy = mk({"parse":{"multiHeader":"first"}});
  assert.ok(codes(policy).includes('FP136'), '应触发 FP136，实际 ' + codes(policy).join(','));
});

test('专用探针：FP132 在 {"parse":{"mapped":"literal"}} 下被单独触发', () => {
  const policy = mk({"parse":{"mapped":"literal"}});
  assert.ok(codes(policy).includes('FP132'), '应触发 FP132，实际 ' + codes(policy).join(','));
});

test('专用探针：FP133 在 {"parse":{"port":"keep"}} 下被单独触发', () => {
  const policy = mk({"parse":{"port":"keep"}});
  assert.ok(codes(policy).includes('FP133'), '应触发 FP133，实际 ' + codes(policy).join(','));
});

test('专用探针：FP143 在 {"parse":{"empty":"stop"}} 下被单独触发', () => {
  const policy = mk({"parse":{"empty":"stop"}});
  assert.ok(codes(policy).includes('FP143'), '应触发 FP143，实际 ' + codes(policy).join(','));
});

test('专用探针：FP140 在 {"fallback":"none"} 下被单独触发', () => {
  const policy = mk({"fallback":"none"});
  assert.ok(codes(policy).includes('FP140'), '应触发 FP140，实际 ' + codes(policy).join(','));
});

test('专用探针：FP141 在 {"fallback":"literal-header"} 下被单独触发', () => {
  const policy = mk({"fallback":"literal-header"});
  assert.ok(codes(policy).includes('FP141'), '应触发 FP141，实际 ' + codes(policy).join(','));
});

test('专用探针：FP142 在 {"derivedClientPrivate":"allow"} 下被单独触发', () => {
  const policy = mk({"derivedClientPrivate":"allow"});
  assert.ok(codes(policy).includes('FP142'), '应触发 FP142，实际 ' + codes(policy).join(','));
});

// ── 反向断言：默认值不得被误判成缺陷（铁律 160/161）─────────────
test('专用探针：全部取默认值时不得触发任何规则码', () => {
  const policy = mk({ derivedClientPrivate: 'reject' });
  assert.deepEqual(codes(policy), [], '默认配置必须零发现');
});

test('专用探针：derivedClientPrivate=reject 不得触发 FP142', () => {
  assert.ok(!codes(mk({ derivedClientPrivate: 'reject' })).includes('FP142'));
});

test('专用探针：parse.empty=skip 不得触发 FP143（默认值无害）', () => {
  assert.ok(!codes(mk({ parse: { empty: 'skip' } })).includes('FP143'));
});

test('专用探针：multiHeader=join 不得触发 FP136', () => {
  assert.ok(!codes(mk({ parse: { multiHeader: 'join' } })).includes('FP136'));
});

// ── 受控实验归因：necessity 字段 ──────────────────────────────
test('归因：单点偏离 → necessity=controlled', () => {
  const w = witnessOf(mk({ strategy: 'leftmost' }), 'FP102');
  assert.equal(w.witness.necessity, 'controlled');
  assert.equal(w.witness.rootDial, 'strategy');
});

test('归因：derivedClientPrivate 是默认值 → necessity=unconditional（无法回默认）', () => {
  const w = witnessOf(mk({ derivedClientPrivate: 'allow' }), 'FP142');
  assert.equal(w.witness.necessity, 'unconditional');
});

test('归因：被其他 dial 遮蔽时 → necessity=masked，且复现信息按隔离后策略计算', () => {
  // strategy=leftmost 会让信任集完全不起作用 → FP110 在原策略上看不出危害
  const policy = mk({ trust: { mode: 'list', list: ['192.168.0.0/16'] }, strategy: 'leftmost' });
  const w = witnessOf(policy, 'FP110');
  assert.ok(w, '被遮蔽的 dial 仍应出见证');
  assert.equal(w.witness.necessity, 'masked');
  // 复现信息必须用隔离后的策略算，否则屏幕说的原因不是真原因
  const isolated = isolateDial(policy, 'trust.list');
  const derived = derivePolicy(isolated, { peer: w.witness.attacker, headers: w.witness.headers }).identity;
  assert.equal(w.witness.derived, derived, '派生身份必须与隔离后策略一致');
});

// ── isolateDial / resetDial / isDeviant 的行为 ────────────────
test('resetDial：把单个 dial 改回默认值', () => {
  const p = mk({ strategy: 'leftmost', fallback: 'none' });
  assert.equal(resetDial(p, 'strategy').strategy, 'rightmost-untrusted');
  assert.equal(resetDial(p, 'fallback').fallback, 'peer');
  assert.equal(resetDial(p, 'strategy').fallback, 'none', '不该动别的 dial');
});

test('resetDial：parse.* 恢复对应默认值', () => {
  const p = mk({ parse: { malformed: 'skip', mapped: 'literal', port: 'keep', multiHeader: 'first', empty: 'stop' } });
  assert.equal(resetDial(p, 'parse.malformed').parse.malformed, 'stop');
  assert.equal(resetDial(p, 'parse.mapped').parse.mapped, 'fold');
  assert.equal(resetDial(p, 'parse.port').parse.port, 'strip');
  assert.equal(resetDial(p, 'parse.multiHeader').parse.multiHeader, 'join');
  assert.equal(resetDial(p, 'parse.empty').parse.empty, 'skip');
});

test('resetDial：重建 trust.cidrs（否则重置后仍用旧信任集）', () => {
  const p = mk({ trust: { mode: 'list', list: ['10.0.0.0/8'] } });
  const r = resetDial(p, 'trust.list');
  assert.equal(r.trust.list.length, 0);
  assert.equal(r.trust.cidrs.length, 0);
});

test('isolateDial：把目标 dial 以外的偏离项全部归零', () => {
  const p = mk({ strategy: 'leftmost', fallback: 'none', trust: { mode: 'list', list: ['10.0.0.0/8'] } });
  const iso = isolateDial(p, 'strategy');
  assert.equal(iso.strategy, 'leftmost', '目标 dial 保持偏离');
  assert.equal(iso.fallback, 'peer', '其他 dial 归零');
  assert.equal(iso.trust.list.length, 0);
});

test('isDeviant：识别每个 dial 是否偏离默认', () => {
  assert.equal(isDeviant(mk(), 'strategy'), false);
  assert.equal(isDeviant(mk({ strategy: 'leftmost' }), 'strategy'), true);
  assert.equal(isDeviant(mk(), 'parse.empty'), false);
  assert.equal(isDeviant(mk({ parse: { empty: 'stop' } }), 'parse.empty'), true);
  assert.equal(isDeviant(mk({ trust: { mode: 'list', list: [] } }), 'trust.list'), false);
  assert.equal(isDeviant(mk({ trust: { mode: 'list', list: ['10.0.0.1'] } }), 'trust.list'), true);
});

// ── 见证内容的完整性（复现命令必须齐备）─────────────────────────
test('见证：forged 见证必须带 attacker / derived / headersText', () => {
  const w = witnessOf(mk({ strategy: 'leftmost' }), 'FP102');
  assert.equal(w.witness.kind, 'forged');
  assert.ok(w.witness.attacker);
  assert.ok(w.witness.derived);
  assert.ok(w.witness.headersText);
  assert.ok(w.witness.claimed);
  assert.notEqual(w.witness.derived, w.witness.attacker, '伪造意味着身份 ≠ 攻击者真实地址');
});

test('见证：FP140 是 unusable-identity（身份为空，不是伪造）', () => {
  const w = witnessOf(mk({ fallback: 'none' }), 'FP140');
  assert.equal(w.witness.kind, 'unusable-identity');
  assert.equal(w.witness.derived, null);
});

test('见证：FP141 是 non-address-identity（原文被当身份）', () => {
  const w = witnessOf(mk({ fallback: 'literal-header' }), 'FP141');
  assert.equal(w.witness.kind, 'non-address-identity');
});

test('见证：FP133 是 non-address-identity（端口留在身份里）', () => {
  const w = witnessOf(mk({ parse: { port: 'keep' } }), 'FP133');
  assert.equal(w.witness.kind, 'non-address-identity');
  assert.match(w.witness.derived, /:1234$/);
});

test('见证：FP143 是 divergence-conservative', () => {
  const w = witnessOf(mk({ parse: { empty: 'stop' } }), 'FP143');
  assert.equal(w.witness.kind, 'divergence-conservative');
  assert.equal(w.witness.direction, 'conservative');
});

test('见证：FP142 是 private-identity', () => {
  const w = witnessOf(mk({ derivedClientPrivate: 'allow' }), 'FP142');
  assert.equal(w.witness.kind, 'private-identity');
  assert.equal(w.witness.derived, LOOP_T);
});

test('见证：WITNESS_KINDS 覆盖实际出现的全部形态', () => {
  const seen = new Set();
  for (const [, over] of DIAL_CASES) {
    for (const w of collectWitnesses(mk(over))) seen.add(w.witness.kind);
  }
  for (const k of seen) assert.ok(WITNESS_KINDS.includes(k), `${k} 应登记在 WITNESS_KINDS`);
});

// ── 代理地址推导 ─────────────────────────────────────────────
test('proxyText：从信任集取代表地址', () => {
  assert.equal(proxyText(mk({ trust: { mode: 'list', list: ['10.0.0.1'] } })), '10.0.0.1');
  assert.equal(proxyText(mk({ trust: { mode: 'list', list: ['10.0.0.0/8'] } })), '10.0.0.1');
  assert.equal(proxyText(mk({ trust: { mode: 'none' } })), PROXY, '无信任集时用默认代理');
});

// ── 伪造判据必须真的要求「身份 = 攻击者自称」────────────────────
test('伪造判据：身份等于攻击者真实地址时不算伪造', () => {
  // 信任集为空 → 停在攻击者自己，不该出 forged
  const policy = mk({ trust: { mode: 'none' }, peerMode: 'consult' });
  const forged = collectWitnesses(policy).filter((w) => w.witness.kind === 'forged');
  assert.equal(forged.length, 0);
});

test('伪造判据：攻击者公网直连 + 信任集只含私网主机 → 无伪造', () => {
  const policy = mk({ trust: { mode: 'list', list: ['10.0.0.1'] } });
  assert.deepEqual(collectWitnesses(policy), []);
});

// ── 常量自洽 ─────────────────────────────────────────────────
test('常量：攻击者与自称身份必须是不同地址', () => {
  assert.notEqual(PUBLIC_A, PUBLIC_T);
  assert.notEqual(PUBLIC_A, LOOP_T);
});
