import { test } from 'node:test';
import assert from 'node:assert/strict';
import { derivePolicy, trustedCidrsOf, headerValuesOf } from '../src/derive.mjs';
import { validatePolicy } from '../src/policy.mjs';
import { resolveReference } from '../src/reference.mjs';

const mk = (over = {}) => {
  const base = {
    schema: 'forwardproof.policy.v1',
    name: 't',
    trust: { mode: 'list', list: ['10.0.0.1'] },
    source: { headers: ['x-forwarded-for'] },
    strategy: 'rightmost-untrusted',
    parse: {},
    fallback: 'peer',
    derivedClientPrivate: 'reject',
    peerMode: 'consult',
  };
  const raw = { ...base, ...over };
  if (over.trust) raw.trust = { mode: 'list', list: [], count: 0, ...over.trust };
  if (over.source) raw.source = { headers: ['x-forwarded-for'], singlesOverride: false, ...over.source };
  if (over.parse) raw.parse = { ...base.parse, ...over.parse };
  return validatePolicy(raw);
};

const P = (peer, headers) => ({ peer, headers });

test('headerValuesOf：大小写不敏感，支持数组', () => {
  assert.deepEqual(headerValuesOf({ 'X-Forwarded-For': '1.1.1.1' }, 'x-forwarded-for'), ['1.1.1.1']);
  assert.deepEqual(headerValuesOf({ 'x-forwarded-for': ['1.1.1.1', '2.2.2.2'] }, 'x-forwarded-for'), ['1.1.1.1', '2.2.2.2']);
  assert.deepEqual(headerValuesOf({}, 'x-forwarded-for'), []);
});

test('trustedCidrsOf：四种模式', () => {
  assert.equal(trustedCidrsOf({ mode: 'none' }).length, 0);
  assert.equal(trustedCidrsOf({ mode: 'all' }).length, 2, 'all 展开成 0.0.0.0/0 与 ::/0');
  assert.equal(trustedCidrsOf(mk().trust).length, 1);
  assert.equal(trustedCidrsOf(undefined).length, 0);
});

test('derive：无来源头 → 兜底 peer', () => {
  const r = derivePolicy(mk(), P('10.0.0.1', {}));
  assert.equal(r.resolved, true);
  assert.equal(r.identity, '10.0.0.1');
  assert.equal(r.fallback, 'peer');
});

test('derive：fallback=none 且无来源头 → resolved=false', () => {
  const r = derivePolicy(mk({ fallback: 'none' }), P('10.0.0.1', {}));
  assert.equal(r.resolved, false);
  assert.equal(r.identity, null);
});

test('derive：fallback=literal-header 把原始头串当身份', () => {
  const r = derivePolicy(mk({ fallback: 'literal-header', parse: { malformed: 'stop' } }), P('10.0.0.1', { 'x-forwarded-for': '999.999.999.999' }));
  assert.equal(r.resolved, true);
  assert.equal(r.identity, '999.999.999.999');
  assert.equal(r.fallback, 'literal-header');
});

test('derive：peerMode=ignore 时链不含对端', () => {
  const r = derivePolicy(mk({ peerMode: 'ignore' }), P('203.0.113.7', { 'x-forwarded-for': '198.51.100.9' }));
  assert.equal(r.identity, '198.51.100.9');
});

test('derive：标准算法 —— 对端可信则走进头里', () => {
  const r = derivePolicy(mk(), P('10.0.0.1', { 'x-forwarded-for': '198.51.100.9' }));
  assert.equal(r.identity, '198.51.100.9');
  assert.equal(r.via, 'rightmost-untrusted');
  assert.equal(r.chainIndex, 1);
});

test('derive：对端不可信 → 停在链首（对端）', () => {
  const r = derivePolicy(mk({ trust: { mode: 'none' } }), P('203.0.113.7', { 'x-forwarded-for': '198.51.100.9' }));
  assert.equal(r.identity, '203.0.113.7');
  assert.equal(r.chainIndex, 0);
});

test('derive：strategy=leftmost 取头里最左条目', () => {
  const r = derivePolicy(mk({ strategy: 'leftmost' }), P('10.0.0.1', { 'x-forwarded-for': '198.51.100.9, 203.0.113.7' }));
  assert.equal(r.identity, '198.51.100.9');
});

test('derive：strategy=rightmost 取头里最右条目', () => {
  const r = derivePolicy(mk({ strategy: 'rightmost' }), P('10.0.0.1', { 'x-forwarded-for': '198.51.100.9, 203.0.113.7' }));
  assert.equal(r.identity, '203.0.113.7');
  assert.equal(r.chainIndex, 1);
});

test('derive：parse.malformed=stop 遇非法条目 → 回落', () => {
  const r = derivePolicy(mk({ parse: { malformed: 'stop' } }), P('10.0.0.1', { 'x-forwarded-for': '999.999.999.999' }));
  assert.equal(r.identity, '10.0.0.1', '回落到对端');
  assert.equal(r.fallback, 'peer');
});

test('derive：parse.malformed=skip 越过非法条目继续往左', () => {
  const r = derivePolicy(mk({ parse: { malformed: 'skip' } }), P('10.0.0.1', { 'x-forwarded-for': '198.51.100.9, 999.999.999.999' }));
  assert.equal(r.identity, '198.51.100.9');
});

test('derive：parse.malformed=accept-raw 原样当身份', () => {
  const r = derivePolicy(mk({ parse: { malformed: 'accept-raw' } }), P('10.0.0.1', { 'x-forwarded-for': '999.999.999.999' }));
  assert.equal(r.identity, '999.999.999.999');
});

test('derive：parse.mapped=literal 不折叠 mapped 地址', () => {
  const r = derivePolicy(mk({ parse: { mapped: 'literal' } }), P('10.0.0.1', { 'x-forwarded-for': '::ffff:198.51.100.9' }));
  assert.equal(r.identity, '::ffff:c633:6409');
  assert.notEqual(r.identity, '198.51.100.9');
});

test('derive：parse.port=keep 保留端口在身份里', () => {
  const r = derivePolicy(mk({ parse: { port: 'keep' } }), P('10.0.0.1', { 'x-forwarded-for': '203.0.113.7:1234' }));
  assert.equal(r.identity, '203.0.113.7:1234');
});

test('derive：parse.port=strip 剥离端口', () => {
  const r = derivePolicy(mk({ parse: { port: 'strip' } }), P('10.0.0.1', { 'x-forwarded-for': '203.0.113.7:1234' }));
  assert.equal(r.identity, '203.0.113.7');
});

test('derive：parse.multiHeader=first 只取第一行', () => {
  const r = derivePolicy(mk({ parse: { multiHeader: 'first' } }), P('10.0.0.1', { 'x-forwarded-for': ['198.51.100.9', '203.0.113.7'] }));
  assert.equal(r.identity, '198.51.100.9');
});

test('derive：parse.multiHeader=last 只取最后一行', () => {
  const r = derivePolicy(mk({ parse: { multiHeader: 'last' } }), P('10.0.0.1', { 'x-forwarded-for': ['198.51.100.9', '203.0.113.7'] }));
  assert.equal(r.identity, '203.0.113.7');
});

test('derive：parse.multiHeader=join 合并所有行（默认）', () => {
  const r = derivePolicy(mk(), P('10.0.0.1', { 'x-forwarded-for': ['203.0.113.7', '198.51.100.9'] }));
  // 合并成 "203.0.113.7, 198.51.100.9" → 反转 [198.51.100.9, 203.0.113.7] → 停在 198.51.100.9
  assert.equal(r.identity, '198.51.100.9');
  assert.equal(r.chainIndex, 1);
});

test('derive：parse.empty=stop 遇空条目即终止', () => {
  const r = derivePolicy(mk({ parse: { empty: 'stop' } }), P('10.0.0.1', { 'x-forwarded-for': '198.51.100.9, , 203.0.113.7' }));
  assert.equal(r.fallback, 'peer');
  assert.equal(r.identity, '10.0.0.1');
});

test('derive：parse.empty=skip 丢弃空条目继续', () => {
  const r = derivePolicy(mk({ parse: { empty: 'skip' } }), P('10.0.0.1', { 'x-forwarded-for': '198.51.100.9, , 203.0.113.7' }));
  assert.equal(r.identity, '203.0.113.7');
});

test('derive：单值头直接决定身份', () => {
  const r = derivePolicy(mk({ source: { headers: ['x-real-ip'] } }), P('10.0.0.1', { 'x-real-ip': '198.51.100.9' }));
  assert.equal(r.identity, '198.51.100.9');
  assert.equal(r.via, 'single');
});

test('derive：singlesOverride 让单值头优先于列表头', () => {
  const r = derivePolicy(
    mk({ source: { headers: ['x-forwarded-for', 'x-real-ip'], singlesOverride: true } }),
    P('10.0.0.1', { 'x-forwarded-for': '10.0.0.2', 'x-real-ip': '198.51.100.9' }),
  );
  assert.equal(r.identity, '198.51.100.9');
});

test('derive：默认顺序下列表头优先于单值头', () => {
  const r = derivePolicy(
    mk({ source: { headers: ['x-forwarded-for', 'x-real-ip'] } }),
    P('10.0.0.1', { 'x-forwarded-for': '198.51.100.9', 'x-real-ip': '203.0.113.7' }),
  );
  assert.equal(r.identity, '198.51.100.9', '列表头胜出，单值头被忽略');
});

test('derive：derivedClientPrivate=reject 时私网身份被拒并回落', () => {
  const r = derivePolicy(mk({ derivedClientPrivate: 'reject' }), P('10.0.0.1', { 'x-forwarded-for': '192.168.1.1' }));
  assert.equal(r.identity, '10.0.0.1', '回落到对端');
  assert.equal(r.fallback, 'peer');
});

test('derive：derivedClientPrivate=allow 时私网身份被接受', () => {
  const r = derivePolicy(mk({ derivedClientPrivate: 'allow' }), P('10.0.0.1', { 'x-forwarded-for': '192.168.1.1' }));
  assert.equal(r.identity, '192.168.1.1');
});

test('derive：信任集为空时私网身份回落不抛异常（回归：曾引用未定义变量）', () => {
  const r = derivePolicy(mk({ trust: { mode: 'none' }, derivedClientPrivate: 'reject' }), P('10.0.0.1', { 'x-forwarded-for': '192.168.1.1' }));
  assert.equal(r.resolved, true);
  assert.equal(r.identity, '10.0.0.1');
});

test('derive：trust.mode=count 按跳数信任', () => {
  const r = derivePolicy(mk({ trust: { mode: 'count', count: 1 } }), P('10.0.0.1', { 'x-forwarded-for': '198.51.100.9' }));
  // count=1 → i<1 可信 → i=0(对端)跳过，i=1(198.51.100.9)不可信 → 停在它
  assert.equal(r.identity, '198.51.100.9');
});

test('derive：Forwarded 头按 XFF 误解析（分号参数被拆成条目）', () => {
  // 误解析把 `proto=https` 拆成独立条目 `https`，它不是合法地址 → 在 malformed=stop 下终止派生。
  // 记 FP143（更保守的分歧）：规范算法用专门的 RFC 7239 解析器，不会走到这一步。
  const r = derivePolicy(mk({ source: { headers: ['forwarded'] } }), P('10.0.0.1', { forwarded: 'for=198.51.100.9;proto=https' }));
  assert.equal(r.fallback, 'peer', '误解析的产物不是地址 → 派生失败并回落');
  assert.equal(r.identity, '10.0.0.1');
  assert.ok(r.steps.some((s) => s.action === 'malformed'), '应记录一条 malformed 条目');
});

test('derive：obfuscated token 导致回落（不被当身份）', () => {
  const r = derivePolicy(mk(), P('10.0.0.1', { 'x-forwarded-for': '_hidden' }));
  assert.equal(r.fallback, 'peer');
  assert.equal(r.identity, '10.0.0.1');
});

test('canonical 一致性：全部 dial 取标准值时，与规范算法在网格上逐条一致', () => {
  // 注意：这份策略必须**不含** derivedClientPrivate=reject —— 那是本项目在 canonical
  // 之上额外加的 dial，会让私网身份被拒（规范算法没有这个概念）。比较时它必须置 allow。
  const policy = mk({ trust: { mode: 'list', list: ['10.0.0.0/8'] }, derivedClientPrivate: 'allow' });
  const trust = trustedCidrsOf(policy.trust);
  const peers = ['10.0.0.1', '203.0.113.7', '198.51.100.9'];
  const chains = [
    '198.51.100.9',
    '203.0.113.7, 198.51.100.9',
    '10.0.0.2, 203.0.113.7',
    '10.0.0.2, 10.0.0.3, 203.0.113.7',
    '198.51.100.9, , 203.0.113.7',
    '10.0.0.2',
  ];
  let compared = 0;
  for (const peer of peers) {
    for (const line of chains) {
      const headers = { 'x-forwarded-for': line };
      const pol = derivePolicy(policy, { peer, headers });
      const ref = resolveReference({ peer, headerValues: [line], trustedCidrs: trust });
      assert.equal(pol.resolved, ref.resolved, `peer=${peer} line=${JSON.stringify(line)} 可解性应一致`);
      assert.equal(pol.identity, ref.identity, `peer=${peer} line=${JSON.stringify(line)} 身份应一致`);
      assert.equal(pol.chainIndex, ref.truncatedAt, `peer=${peer} line=${JSON.stringify(line)} 截断位置应一致`);
      compared += 1;
    }
  }
  assert.equal(compared, peers.length * chains.length, '所有组合都应参与比较');
});

test('canonical 一致性：mapped 地址在 fold 下也一致', () => {
  const policy = mk({ trust: { mode: 'list', list: ['10.0.0.0/8'] }, derivedClientPrivate: 'allow' });
  const trust = trustedCidrsOf(policy.trust);
  const pol = derivePolicy(policy, { peer: '10.0.0.1', headers: { 'x-forwarded-for': '::ffff:10.0.0.9' } });
  const ref = resolveReference({ peer: '10.0.0.1', headerValues: ['::ffff:10.0.0.9'], trustedCidrs: trust });
  assert.equal(pol.identity, ref.identity, '折叠后两边都是 10.0.0.9');
  assert.equal(pol.chainIndex, ref.truncatedAt);
});
