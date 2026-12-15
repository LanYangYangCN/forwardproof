import { test } from 'node:test';
import assert from 'node:assert/strict';
import { auditPolicy, crossCheck } from '../src/audit.mjs';
import { validatePolicy, SCHEMA } from '../src/policy.mjs';
import { provePolicy } from '../src/proof.mjs';
import { collectWitnesses } from '../src/witness.mjs';
import { VERDICTS } from '../src/verdict.mjs';
import { RULES_BY_CODE, FORGE_CODES } from '../src/rules.mjs';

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

const findings = (policy) => auditPolicy(policy).findings.map((f) => f.code);

// ── 结论语义 ────────────────────────────────────────────────
test('audit：健全策略 → sound，零发现', () => {
  const r = auditPolicy(mk());
  assert.equal(r.verdict, VERDICTS.SOUND);
  assert.equal(r.proof.status, 'sound');
  assert.equal(r.findings.length, 0);
  assert.equal(r.witnesses.length, 0);
});

test('audit：可伪造策略 → forgeable', () => {
  for (const over of [
    { strategy: 'leftmost' },
    { strategy: 'rightmost' },
    { trust: { mode: 'all' } },
    { fallback: 'none' },
    { fallback: 'literal-header' },
    { source: { headers: ['x-real-ip'] } },
    { parse: { malformed: 'skip' } },
    { parse: { multiHeader: 'first' } },
    { peerMode: 'ignore' },
  ]) {
    const r = auditPolicy(mk(over));
    assert.equal(r.verdict, VERDICTS.FORGEABLE, `${JSON.stringify(over)} 应判 forgeable`);
  }
});

test('audit：opaque → unproven（不冒充 sound）', () => {
  const r = auditPolicy(mk({ strategy: 'opaque' }));
  assert.equal(r.verdict, VERDICTS.UNPROVEN);
  assert.ok(r.findings.some((f) => f.code === 'FP150'));
  assert.deepEqual(r.opaqueDials, ['strategy']);
});

test('audit：嵌套 dial parse.port=opaque → unproven（显式弃权不能漏判）', () => {
  const r = auditPolicy(mk({ parse: { port: 'opaque' } }));
  assert.equal(r.verdict, VERDICTS.UNPROVEN);
  assert.ok(r.findings.some((f) => f.code === 'FP150'));
  assert.deepEqual(r.opaqueDials, ['parse.port']);
});

test('audit：warning 不改变结论（可用性问题不冒充可伪造）', () => {
  // 铁律 28/91：判据错了会伪装成「被审对象错了」
  for (const over of [
    { derivedClientPrivate: 'allow' },
    { parse: { port: 'keep' } },
    { parse: { mapped: 'literal' } },
    { parse: { empty: 'stop' } },
  ]) {
    const r = auditPolicy(mk(over));
    assert.equal(r.verdict, VERDICTS.SOUND, `${JSON.stringify(over)} 只应是提示`);
    assert.ok(r.findings.length > 0, '提示仍应出现在报告里');
    assert.ok(r.findings.every((f) => f.severity === 'warning'), '全部应为 warning');
  }
});

// ── 去重与排序 ──────────────────────────────────────────────
test('audit：同一规则码只出一条发现', () => {
  const r = auditPolicy(mk({ trust: { mode: 'all' } }));
  const seen = new Set();
  for (const f of r.findings) {
    assert.ok(!seen.has(f.code), `${f.code} 重复出现`);
    seen.add(f.code);
  }
});

test('audit：发现按规则表顺序排列（可稳定 diff）', () => {
  const r = auditPolicy(mk({ strategy: 'leftmost', fallback: 'none', parse: { malformed: 'skip' } }));
  const order = r.findings.map((f) => f.code);
  const sorted = [...order].sort((a, b) => Number(a.slice(2)) - Number(b.slice(2)));
  assert.deepEqual(order, sorted, `应按码号升序：${order.join(',')}`);
});

// ── 两层证据的交叉核对 ──────────────────────────────────────
test('crossCheck：两层同向时不产生 FP151', () => {
  for (const over of [
    {},
    { strategy: 'leftmost' },
    { trust: { mode: 'all' } },
    { fallback: 'none' },
    { source: { headers: ['x-real-ip'] } },
    { parse: { malformed: 'skip' } },
  ]) {
    const policy = mk(over);
    const r = auditPolicy(policy);
    assert.ok(!r.findings.some((f) => f.code === 'FP151'), `${JSON.stringify(over)} 不该矛盾：${JSON.stringify(r.findings.filter((f) => f.code === 'FP151'))}`);
  }
});

test('crossCheck：结构证明 unsound 但零见证 → 报矛盾', () => {
  // 伪造一份「证明说不成立、但见证为空」的输入
  const proof = { status: 'unsound', obligations: [{ id: 'T1-TRUST-SET', claim: 'x', status: 'unsound', detail: 'y' }] };
  const msg = crossCheck(proof, [], []);
  assert.ok(msg, '应报矛盾');
  assert.match(msg, /T1-TRUST-SET/);
});

test('crossCheck：有 forged 见证但证明说 sound → 报矛盾', () => {
  const proof = { status: 'sound', obligations: [] };
  const witnesses = [{ code: 'FP103', message: 'm', witness: { kind: 'forged', headersText: 'x' } }];
  const msg = crossCheck(proof, witnesses, [{ code: 'FP103' }]);
  assert.ok(msg);
  assert.match(msg, /FP103/);
});

test('crossCheck：规则码要求特定证据形态，形态不符 → 报矛盾', () => {
  const proof = { status: 'sound', obligations: [] };
  // FP142 要求 private-identity，给一条 forged 就算形态不符
  const witnesses = [{ code: 'FP142', message: 'm', witness: { kind: 'forged', headersText: 'x' } }];
  const msg = crossCheck(proof, witnesses, [{ code: 'FP142' }]);
  assert.ok(msg);
  assert.match(msg, /形态/);
});

test('crossCheck：见证形态匹配时不报矛盾', () => {
  const proof = { status: 'sound', obligations: [] };
  const witnesses = [{ code: 'FP142', message: 'm', witness: { kind: 'private-identity', headersText: 'x' } }];
  assert.equal(crossCheck(proof, witnesses, [{ code: 'FP142' }]), null);
});

// ── 每条 forge 规则码都必须有 forged 见证支撑 ─────────────────
test('规则表：所有 forge 码在触发时都有对应形态的见证', () => {
  const TRIGGERS = {
    FP101: { trust: { mode: 'all' } },
    FP102: { strategy: 'leftmost' },
    FP103: { strategy: 'rightmost' },
    FP104: { peerMode: 'ignore' },
    FP110: { trust: { mode: 'list', list: ['192.168.0.0/16'] } },
    FP111: { trust: { mode: 'list', list: ['0.0.0.0/0'] } },
    FP112: { trust: { mode: 'list', list: ['127.0.0.0/8'] } },
    FP113: { trust: { mode: 'list', list: ['203.0.113.0/24'] } },
    FP114: { trust: { mode: 'count', count: 8 } },
    FP115: { trust: { mode: 'count', count: 2 } },
    FP120: { source: { headers: ['x-forwarded-for', 'x-real-ip'], singlesOverride: true } },
    FP121: { source: { headers: ['x-real-ip'] } },
    FP122: { source: { headers: ['x-forwarded-for', 'x-real-ip'] } },
    FP130: { parse: { malformed: 'accept-raw' } },
    FP131: { parse: { malformed: 'skip' } },
    FP136: { parse: { multiHeader: 'first' } },
    FP140: { fallback: 'none' },
    FP141: { fallback: 'literal-header' },
  };
  for (const code of FORGE_CODES) {
    const over = TRIGGERS[code];
    assert.ok(over, `${code} 缺少触发夹具`);
    const ws = collectWitnesses(mk(over));
    const w = ws.find((x) => x.code === code);
    assert.ok(w, `${code} 未触发：实际 ${ws.map((x) => x.code).join(',')}`);
    assert.equal(w.witness.kind, RULES_BY_CODE.get(code).witnessKind, `${code} 的见证形态不符`);
  }
});

// ── 报告字段契约（渲染级断言，铁律 25/84）──────────────────────
test('audit：返回对象含渲染所需的全部字段', () => {
  const r = auditPolicy(mk({ strategy: 'leftmost' }));
  for (const k of ['policy', 'proof', 'witnesses', 'findings', 'opaqueDials', 'verdict']) {
    assert.ok(k in r, `缺少字段 ${k}`);
  }
  assert.equal(r.policy, 't');
  assert.ok(Array.isArray(r.proof.obligations));
  for (const f of r.findings) {
    for (const k of ['code', 'layer', 'severity', 'title', 'subject', 'message']) {
      assert.ok(k in f, `发现缺少字段 ${k}`);
    }
  }
});

test('audit：带见证的发现必须有 witness 子对象', () => {
  const r = auditPolicy(mk({ strategy: 'leftmost' }));
  const withW = r.findings.filter((f) => f.witness);
  assert.ok(withW.length > 0);
  for (const f of withW) {
    assert.ok(f.witness.headersText, '复现信息必须含 headersText');
    assert.ok(f.witness.kind, '见证必须含 kind');
  }
});

test('audit：subject 非空（报告里要能定位到具体 dial）', () => {
  const r = auditPolicy(mk({ strategy: 'leftmost', fallback: 'none' }));
  for (const f of r.findings) assert.ok(f.subject && f.subject.length > 0, `${f.code} 的 subject 为空`);
});

// ── 组合场景：多个缺陷叠加 ──────────────────────────────────
test('audit：多个缺陷叠加时全部报出且结论为 forgeable', () => {
  const r = auditPolicy(mk({
    trust: { mode: 'list', list: ['10.0.0.0/8'] },
    strategy: 'leftmost',
    parse: { malformed: 'skip' },
    fallback: 'literal-header',
    derivedClientPrivate: 'allow',
  }));
  assert.equal(r.verdict, VERDICTS.FORGEABLE);
  const cs = r.findings.map((f) => f.code);
  for (const c of ['FP110', 'FP102', 'FP131', 'FP141']) {
    assert.ok(cs.includes(c), `应报出 ${c}，实际 ${cs.join(',')}`);
  }
});

test('audit：遮蔽场景下被遮蔽的 dial 仍被报出（不因遮蔽而漏报）', () => {
  const r = auditPolicy(mk({ trust: { mode: 'list', list: ['192.168.0.0/16'] }, strategy: 'leftmost' }));
  const cs = r.findings.map((f) => f.code);
  assert.ok(cs.includes('FP102'), '直接根因');
  assert.ok(cs.includes('FP110'), '被遮蔽但真实存在的缺陷');
});
