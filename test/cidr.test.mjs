import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  parseAddress, parseCidr, cidrContains, stripPort, isObfuscated,
  classify, isPrivate, isLoopback, formatIPv4, formatIPv6, sameAddress, addressKey,
} from '../src/cidr.mjs';

test('parseAddress：IPv4 严格十进制', () => {
  assert.deepEqual(parseAddress('10.0.0.1'), { ok: true, family: 4, value: 0x0a000001n, text: '10.0.0.1' });
  assert.equal(parseAddress('255.255.255.255').text, '255.255.255.255');
  assert.equal(parseAddress('0.0.0.0').text, '0.0.0.0');
});

test('parseAddress：拒绝前导零（部分栈按八进制读，接受等于埋解析分歧）', () => {
  assert.equal(parseAddress('010.0.0.1').ok, false);
  assert.equal(parseAddress('01.2.3.4').ok, false);
  assert.equal(parseAddress('0.0.0.0').ok, true, '单个 0 是合法的');
});

test('parseAddress：越界与畸形一律拒绝', () => {
  for (const bad of ['256.0.0.1', '1.2.3', '1.2.3.4.5', '', '  ', 'a.b.c.d', '1.2.3.-1', '1.2.3.4:80']) {
    assert.equal(parseAddress(bad).ok, false, `应拒绝 ${JSON.stringify(bad)}`);
  }
});

test('parseAddress：IPv4-mapped IPv6 折叠回 IPv4（它们是同一个地址）', () => {
  const a = parseAddress('::ffff:10.0.0.1');
  assert.equal(a.ok, true);
  assert.equal(a.family, 4);
  assert.equal(a.text, '10.0.0.1');
  assert.equal(a.mapped, true);
});

test('parseAddress：mapped 判定必须看高 96 位，不能只看低位', () => {
  // `::ffff:0:1` 的高 96 位是 0:0:0:0:0:ffff → 是 mapped
  assert.equal(parseAddress('::ffff:0:1').text, '0.0.0.1');
  // `1:2:3:4:5:ffff:6:7` 不是 mapped（高 96 位不为 0xffff）
  const b = parseAddress('1:2:3:4:5:ffff:6:7');
  assert.equal(b.ok, true);
  assert.equal(b.family, 6, '不应被误判成 IPv4-mapped');
  assert.notEqual(b.mapped, true, 'mapped 标志必须为假值');
});

test('parseAddress：foldMapped=false 时保留 IPv6 字面量', () => {
  const a = parseAddress('::ffff:10.0.0.9', { foldMapped: false });
  assert.equal(a.ok, true);
  assert.equal(a.family, 6);
  assert.equal(a.mapped, true);
  assert.notEqual(a.text, '10.0.0.9');
});

test('parseAddress：IPv6 多种写法归一成同一个值', () => {
  const forms = ['fe80::00ed:1', 'fe80:0:0:0:0:0:ed:1', 'FE80::ED:1'];
  const keys = forms.map((f) => addressKey(parseAddress(f)));
  assert.equal(new Set(keys).size, 1, `应归一为同一地址，实际 ${JSON.stringify(keys)}`);
});

test('parseAddress：方括号包裹的 IPv6 被接受', () => {
  assert.equal(parseAddress('[2001:db8::1]').ok, true);
  assert.equal(addressKey(parseAddress('[2001:db8::1]')), addressKey(parseAddress('2001:db8::1')));
});

test('parseAddress：拒绝双 :: 与段数不足', () => {
  assert.equal(parseAddress('1::2::3').ok, false);
  assert.equal(parseAddress('1:2:3').ok, false);
  assert.equal(parseAddress('1:2:3:4:5:6:7::8').ok, false, ':: 至少要代表一段 0');
  assert.equal(parseAddress('::').ok, true, ':: 是合法的全零地址');
});

test('formatIPv6：压缩最长的零段', () => {
  assert.equal(formatIPv6(0n), '::');
  assert.equal(formatIPv6(1n), '::1');
  assert.equal(formatIPv6(parseAddress('2001:db8::1').value), '2001:db8::1');
});

test('stripPort：剥离端口，保留无端口原样', () => {
  assert.equal(stripPort('1.2.3.4:80'), '1.2.3.4');
  assert.equal(stripPort('[::1]:8080'), '::1');
  assert.equal(stripPort('1.2.3.4'), '1.2.3.4');
  assert.equal(stripPort('::1'), '::1', 'IPv6 的冒号不能被当成端口');
  assert.equal(stripPort('2001:db8::1'), '2001:db8::1');
});

test('isObfuscated：RFC 7239 的 unknown 与下划线 token', () => {
  assert.equal(isObfuscated('unknown'), true);
  assert.equal(isObfuscated('UNKNOWN'), true);
  assert.equal(isObfuscated('_hidden'), true);
  assert.equal(isObfuscated('_'), true);
  assert.equal(isObfuscated('10.0.0.1'), false);
  assert.equal(isObfuscated(''), false);
  assert.equal(isObfuscated('known'), false);
});

test('classify：地址分类', () => {
  assert.equal(classify(parseAddress('127.0.0.1')), 'loopback');
  assert.equal(classify(parseAddress('::1')), 'loopback');
  assert.equal(classify(parseAddress('10.0.0.1')), 'private');
  assert.equal(classify(parseAddress('192.168.1.1')), 'private');
  assert.equal(classify(parseAddress('172.16.0.1')), 'private');
  assert.equal(classify(parseAddress('100.64.0.1')), 'private');
  assert.equal(classify(parseAddress('fc00::1')), 'private');
  assert.equal(classify(parseAddress('169.254.1.1')), 'link-local');
  assert.equal(classify(parseAddress('203.0.113.7')), 'documentation');
  assert.equal(classify(parseAddress('198.51.100.9')), 'documentation');
  assert.equal(classify(parseAddress('192.0.2.1')), 'documentation');
  assert.equal(classify(parseAddress('8.8.8.8')), 'public');
  assert.equal(classify(parseAddress('not-an-ip')), 'unknown');
});

test('isPrivate：172.16/12 的边界', () => {
  assert.equal(isPrivate(parseAddress('172.15.255.255')), false);
  assert.equal(isPrivate(parseAddress('172.16.0.0')), true);
  assert.equal(isPrivate(parseAddress('172.31.255.255')), true);
  assert.equal(isPrivate(parseAddress('172.32.0.0')), false);
});

test('parseCidr：前缀与掩码', () => {
  const c = parseCidr('10.0.0.0/8');
  assert.equal(c.ok, true);
  assert.equal(c.family, 4);
  assert.equal(c.prefix, 8);
  assert.equal(c.text, '10.0.0.0/8');
  assert.equal(parseCidr('10.1.2.3/8').text, '10.0.0.0/8', '主机位应被掩掉');
  assert.equal(parseCidr('10.0.0.1').prefix, 32, '无前缀默认 /32');
  assert.equal(parseCidr('::1').prefix, 128);
});

test('parseCidr：非法输入', () => {
  for (const bad of ['10.0.0.0/33', '::/129', '10.0.0.0/-1', '10.0.0.0/abc', 'nope/8', '', '10.0.0.0/']) {
    assert.equal(parseCidr(bad).ok, false, `应拒绝 ${JSON.stringify(bad)}`);
  }
});

test('cidrContains：跨族一律不包含', () => {
  const v4 = parseCidr('10.0.0.0/8');
  assert.equal(cidrContains(v4, parseAddress('10.1.2.3')), true);
  assert.equal(cidrContains(v4, parseAddress('11.1.2.3')), false);
  assert.equal(cidrContains(v4, parseAddress('::ffff:10.1.2.3')), true, 'mapped 折叠后应命中');
  assert.equal(cidrContains(parseCidr('::/0'), parseAddress('10.0.0.1')), false, 'IPv6 通配不覆盖 IPv4');
});

test('cidrContains：/0 覆盖全空间', () => {
  assert.equal(cidrContains(parseCidr('0.0.0.0/0'), parseAddress('8.8.8.8')), true);
  assert.equal(cidrContains(parseCidr('0.0.0.0/0'), parseAddress('0.0.0.0')), true);
});

test('sameAddress：跨族相等性按归一后的值判定', () => {
  assert.equal(sameAddress(parseAddress('::ffff:10.0.0.1'), parseAddress('10.0.0.1')), true);
  assert.equal(sameAddress(parseAddress('fe80::1'), parseAddress('fe80:0:0:0:0:0:0:1')), true);
  assert.equal(sameAddress(parseAddress('10.0.0.1'), parseAddress('10.0.0.2')), false);
});

test('addressKey：非法地址返回 null', () => {
  assert.equal(addressKey(parseAddress('nope')), null);
  assert.equal(addressKey(parseAddress('10.0.0.1')), '4:10.0.0.1');
});

test('formatIPv4：与 parse 互为逆运算', () => {
  for (const t of ['0.0.0.0', '1.2.3.4', '255.255.255.255', '203.0.113.7']) {
    assert.equal(formatIPv4(parseAddress(t).value), t);
  }
});
