import { test } from 'node:test';
import assert from 'node:assert/strict';
import { resolveReference, classifyElement, splitChain, chainFromPeer, HEADER_PEER } from '../src/reference.mjs';
import { parseAddress, parseCidr } from '../src/cidr.mjs';

const T = (list) => list.map(parseCidr);

test('splitChain：多个字段值按 RFC 9110 §5.3 逗号合并', () => {
  assert.deepEqual(splitChain(['a, b']), ['a', 'b']);
  assert.deepEqual(splitChain(['a', 'b']), ['a', 'b']);
  assert.deepEqual(splitChain(['a, b', 'c']), ['a', 'b', 'c']);
  assert.deepEqual(splitChain([]), []);
});

test('classifyElement：三类条目', () => {
  assert.equal(classifyElement('10.0.0.1').kind, 'address');
  assert.equal(classifyElement('  ').kind, 'empty');
  assert.equal(classifyElement('unknown').kind, 'token');
  assert.equal(classifyElement('999.999.999.999').kind, 'token');
  assert.equal(classifyElement('10.0.0.1:80').kind, 'address', '带端口的条目先剥端口再判定');
});

test('chainFromPeer：头里条目反转（最右 = 离服务端最近）', () => {
  const peer = parseAddress('10.0.0.1');
  const chain = chainFromPeer(peer, [classifyElement('1.1.1.1'), classifyElement('2.2.2.2')]);
  assert.equal(chain[0].from, HEADER_PEER);
  assert.equal(chain[1].text, '2.2.2.2', '头里最右的条目紧挨对端');
  assert.equal(chain[2].text, '1.1.1.1');
});

test('chainFromPeer：空条目丢弃，token 保留', () => {
  const peer = parseAddress('10.0.0.1');
  const chain = chainFromPeer(peer, [classifyElement('1.1.1.1'), classifyElement(''), classifyElement('unknown')]);
  assert.equal(chain.length, 3, '空条目被丢弃，对端 + 2 条');
  assert.equal(chain[1].text, 'unknown');
});

test('resolveReference：信任集为空 → 身份是对端（最安全）', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['198.51.100.9'], trustedCidrs: [] });
  assert.equal(r.resolved, true);
  assert.equal(r.identity, '10.0.0.1');
  assert.equal(r.truncatedAt, 0);
});

test('resolveReference：对端可信 → 走进头里（标准行为）', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['198.51.100.9'], trustedCidrs: T(['10.0.0.0/8']) });
  assert.equal(r.identity, '198.51.100.9');
  assert.equal(r.truncatedAt, 1);
});

test('resolveReference：多跳链走到第一个不被信任的地址', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['203.0.113.7, 198.51.100.9'], trustedCidrs: T(['10.0.0.0/8']) });
  // chain = [10.0.0.1(信), 198.51.100.9(不信)] → 停在 index 1
  assert.equal(r.identity, '198.51.100.9');
  assert.equal(r.truncatedAt, 1);
  // 两个相邻的不可信条目：截断必须停在第一个（最靠右）不可信条目上，不得被更左的不可信条目覆盖
  // chain = [10.0.0.1(信), 198.51.100.10(不信), 198.51.100.9(不信), 203.0.113.7(不信)] → 停在 index 1
  const r2 = resolveReference({ peer: '10.0.0.1', headerValues: ['203.0.113.7, 198.51.100.9, 198.51.100.10'], trustedCidrs: T(['10.0.0.0/8']) });
  assert.equal(r2.identity, '198.51.100.10');
  assert.equal(r2.truncatedAt, 1);
});

test('resolveReference：全链可信 → 走到最远条目', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['203.0.113.7, 10.0.0.2'], trustedCidrs: T(['10.0.0.0/8']) });
  assert.equal(r.identity, '203.0.113.7');
  assert.equal(r.truncatedAt, 2);
});

test('resolveReference：空条目被丢弃，不参与行走（与 proxy-addr 一致）', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['198.51.100.9, , 203.0.113.7'], trustedCidrs: T(['10.0.0.0/8']) });
  assert.equal(r.identity, '203.0.113.7');
  assert.equal(r.identityIsAddress, true);
});

test('resolveReference：非地址 token 原样成为身份，且 identityIsAddress=false', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['unknown'], trustedCidrs: T(['10.0.0.0/8']) });
  assert.equal(r.identity, 'unknown');
  assert.equal(r.identityIsAddress, false);
  assert.equal(r.reason, 'resolved-to-token');
});

test('resolveReference：非法条目（不是 obfuscated）也原样成为身份', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['999.999.999.999'], trustedCidrs: T(['10.0.0.0/8']) });
  assert.equal(r.identity, '999.999.999.999');
  assert.equal(r.identityIsAddress, false);
});

test('resolveReference：对端不可解析 → resolved=false', () => {
  const r = resolveReference({ peer: 'nope', headerValues: ['1.1.1.1'], trustedCidrs: [] });
  assert.equal(r.resolved, false);
  assert.equal(r.reason, 'peer-unparseable');
});

test('resolveReference：带端口的条目被归一（与 canonical 的刻意差异）', () => {
  // proxy-addr 会把 `203.0.113.7:1234` 原样当身份返回；本项目以「身份必须是地址」
  // 为前置条件，故归一掉端口。差异被 crosscheck 单独记录（信任决策仍逐条一致）。
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['203.0.113.7:1234'], trustedCidrs: T(['10.0.0.0/8']) });
  assert.equal(r.identity, '203.0.113.7', '归一后是合法地址');
  assert.equal(r.identityIsAddress, true);
});

test('resolveReference：IPv4-mapped 折叠后参与信任判定', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['::ffff:10.0.0.9'], trustedCidrs: T(['10.0.0.0/8']) });
  // 折叠成 10.0.0.9 落在信任集内 → 一路走到它
  assert.equal(r.identity, '10.0.0.9');
  assert.equal(r.identityIsAddress, true);
});

test('resolveReference：多行头等价于逗号合并（顺序敏感）', () => {
  const a = resolveReference({ peer: '10.0.0.1', headerValues: ['203.0.113.7', '10.0.0.2'], trustedCidrs: T(['10.0.0.0/8']) });
  const b = resolveReference({ peer: '10.0.0.1', headerValues: ['203.0.113.7, 10.0.0.2'], trustedCidrs: T(['10.0.0.0/8']) });
  assert.equal(a.identity, b.identity);
  assert.equal(a.truncatedAt, b.truncatedAt);
});

test('resolveReference：steps 记录每次行走决策', () => {
  const r = resolveReference({ peer: '10.0.0.1', headerValues: ['203.0.113.7'], trustedCidrs: T(['10.0.0.0/8']) });
  // chain = [对端(信), 203.0.113.7(不信)] → 循环在 i=1 处 break，但 steps 只记到 i<n-1
  assert.equal(r.steps.length, 1);
  assert.deepEqual(r.steps.map((s) => s.action), ['skip']);
  assert.equal(r.truncatedAt, 1);
});
