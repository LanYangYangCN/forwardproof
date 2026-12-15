// 纯叶子模块：IP 地址与 CIDR 的解析、归一与包含判定。零内部 import。
//
// 为什么必须自己写：本项目要判「信任列表是否覆盖对端」，而地址相等性不是字符串相等性。
// 三个真实陷阱都在这一层：
//   1. IPv4-mapped IPv6（`::ffff:10.0.0.1` 与 `10.0.0.1` 是同一个地址）；
//   2. IPv6 的多种写法（`fe80::00ed:1` 与 `fe80:0:0:0:0:0:ed:1` 相同）；
//   3. IPv4 前导零（`010.0.0.1` 在部分栈里被当八进制 → 解析成 `8.0.0.1`）。
// 一律归一成 (family, BigInt) 再比较，绝不比字符串。

const V4 = 4;
const V6 = 6;

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

// 严格十进制 IPv4：四段 0–255，允许单字符 0，但拒绝前导零（`010` 这种写法在真实栈里
// 会被某些实现按八进制读，接受它等于给自己埋一个「解析分歧」）。
function parseIPv4(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const p of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

function parseIPv6(text) {
  let head = text;
  let tail = '';
  const dc = text.indexOf('::');
  if (dc !== -1) {
    if (text.indexOf('::', dc + 2) !== -1) return null; // 只允许一个 ::
    head = text.slice(0, dc);
    tail = text.slice(dc + 2);
  }
  const headGroups = head === '' ? [] : head.split(':');
  const tailGroups = tail === '' ? [] : tail.split(':');
  if (headGroups.some((g) => g === '') || tailGroups.some((g) => g === '')) return null;

  const groups = [];
  const push = (list) => {
    for (let i = 0; i < list.length; i += 1) {
      const g = list[i];
      if (i === list.length - 1 && g.includes('.')) {
        const v4 = parseIPv4(g);
        if (v4 === null) return false;
        groups.push(Number((v4 >> 16n) & 0xffffn));
        groups.push(Number(v4 & 0xffffn));
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return false;
      groups.push(parseInt(g, 16));
    }
    return true;
  };
  if (!push(headGroups)) return null;
  const headLen = groups.length;
  if (!push(tailGroups)) return null;
  const total = groups.length;

  if (dc === -1) {
    if (total !== 8) return null;
  } else {
    if (total >= 8) return null;
    const fill = 8 - total;
    groups.splice(headLen, 0, ...new Array(fill).fill(0));
  }
  if (groups.length !== 8) return null;

  let value = 0n;
  for (const g of groups) value = (value << 16n) | BigInt(g);
  return value;
}

// IPv4-mapped IPv6：`::ffff:a.b.c.d` 即 0:0:0:0:0:ffff:aabb:ccdd。
// 判定条件：高 96 位（bits 127..32）恰为 0xffff。
const MAPPED_HIGH = 0xffffn;

// 归一：IPv4-mapped IPv6（::ffff:a.b.c.d）折叠回 IPv4 —— 它们**是同一个地址**。
// 严格解析：只接受纯地址（可带方括号包裹的 IPv6），**不**处理端口。
// 端口处理由调用方显式决定（stripPort / 保留原串），这样 `parse.port` 这个 dial 才不会空转。
// foldMapped=false 时把 `::ffff:a.b.c.d` 当作 IPv6 字面量（`parse.mapped=literal` 用）。
export function parseAddress(text, options = {}) {
  const foldMapped = options.foldMapped !== false;
  if (typeof text !== 'string') return { ok: false, reason: 'not-a-string' };
  let s = text.trim();
  if (s.length === 0) return { ok: false, reason: 'empty' };
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);

  if (s.includes('.')) {
    const v4 = parseIPv4(s);
    if (v4 !== null) return { ok: true, family: V4, value: v4, text: formatIPv4(v4) };
  }
  if (s.includes(':')) {
    const v6 = parseIPv6(s);
    if (v6 !== null) {
      if (foldMapped && (v6 >> 32n) === MAPPED_HIGH) {
        return { ok: true, family: V4, value: v6 & 0xffffffffn, text: formatIPv4(v6 & 0xffffffffn), mapped: true };
      }
      return { ok: true, family: V6, value: v6, text: formatIPv6(v6), mapped: !foldMapped && (v6 >> 32n) === MAPPED_HIGH };
    }
  }
  return { ok: false, reason: 'unparseable' };
}

export function formatIPv4(value) {
  return [24n, 16n, 8n, 0n].map((sh) => Number((value >> sh) & 0xffn)).join('.');
}

export function formatIPv6(value) {
  const groups = [];
  for (let i = 7; i >= 0; i -= 1) groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) { bestLen = curLen; bestStart = curStart; }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(':');
  const head = hex.slice(0, bestStart).join(':');
  const tail = hex.slice(bestStart + bestLen).join(':');
  return `${head}::${tail}`;
}

export function parseCidr(text) {
  if (typeof text !== 'string' || text.trim().length === 0) return { ok: false, reason: 'empty' };
  const raw = text.trim();
  const slash = raw.lastIndexOf('/');
  const addrPart = slash === -1 ? raw : raw.slice(0, slash);
  const addr = parseAddress(addrPart);
  if (!addr.ok) return { ok: false, reason: addr.reason };
  const maxBits = addr.family === V4 ? 32 : 128;
  let prefix = maxBits;
  if (slash !== -1) {
    const p = raw.slice(slash + 1);
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return { ok: false, reason: 'bad-prefix' };
    prefix = Number(p);
    if (prefix > maxBits) return { ok: false, reason: 'prefix-out-of-range' };
  }
  const bits = BigInt(maxBits);
  const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << (bits - BigInt(prefix));
  const base = addr.value & mask;
  // `text` 必须是**掩码后**的规范形式：否则 `10.1.2.3/8` 与 `10.0.0.0/8` 的 text 不同、
  // base/mask 却相同，去重会失效（policy.mjs 按 text 去重）。
  const baseText = addr.family === V4 ? formatIPv4(base) : formatIPv6(base);
  return {
    ok: true,
    family: addr.family,
    prefix,
    bits: maxBits,
    base,
    mask,
    text: `${baseText}/${prefix}`,
  };
}

export function cidrContains(cidr, addr) {
  if (!cidr || !cidr.ok || !addr || !addr.ok) return false;
  if (cidr.family !== addr.family) return false;
  return (addr.value & cidr.mask) === cidr.base;
}

export function addressKey(addr) {
  if (!addr || !addr.ok) return null;
  return `${addr.family}:${addr.family === V4 ? formatIPv4(addr.value) : formatIPv6(addr.value)}`;
}

export function sameAddress(a, b) {
  const ka = addressKey(a);
  const kb = addressKey(b);
  return ka !== null && ka === kb;
}

// ── 地址分类（信任边界判定用）────────────────────────────────────
const LOOPBACK_V4 = parseCidr('127.0.0.0/8');
const LINKLOCAL_V4 = parseCidr('169.254.0.0/16');
const PRIVATE_V4 = [parseCidr('10.0.0.0/8'), parseCidr('172.16.0.0/12'), parseCidr('192.168.0.0/16')];
const CGNAT_V4 = parseCidr('100.64.0.0/10');
const LOOPBACK_V6 = parseCidr('::1/128');
const LINKLOCAL_V6 = parseCidr('fe80::/10');
const UNIQUE_LOCAL_V6 = parseCidr('fc00::/7');
const DOC_V4 = [parseCidr('192.0.2.0/24'), parseCidr('198.51.100.0/24'), parseCidr('203.0.113.0/24')];

export function isLoopback(addr) {
  return cidrContains(LOOPBACK_V4, addr) || cidrContains(LOOPBACK_V6, addr);
}

export function isPrivate(addr) {
  return PRIVATE_V4.some((c) => cidrContains(c, addr))
    || cidrContains(UNIQUE_LOCAL_V6, addr)
    || cidrContains(CGNAT_V4, addr);
}

export function isLinkLocal(addr) {
  return cidrContains(LINKLOCAL_V4, addr) || cidrContains(LINKLOCAL_V6, addr);
}

export function isDocumentation(addr) {
  return DOC_V4.some((c) => cidrContains(c, addr));
}

export function classify(addr) {
  if (!addr || !addr.ok) return 'unknown';
  if (isLoopback(addr)) return 'loopback';
  if (isLinkLocal(addr)) return 'link-local';
  if (isPrivate(addr)) return 'private';
  if (isDocumentation(addr)) return 'documentation';
  return 'public';
}

// 剥离端口（不解析）：`1.2.3.4:80` → `1.2.3.4`，`[::1]:80` → `::1`。
// parse.port=keep 时调用方**不**用它，好让身份字符串保留端口（那正是 FP133 的构造）。
export function stripPort(text) {
  const s = String(text).trim();
  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    return close === -1 ? s : s.slice(1, close);
  }
  const colons = (s.match(/:/g) ?? []).length;
  if (colons === 1 && s.includes('.')) return s.slice(0, s.indexOf(':'));
  return s;
}

// RFC 7239 §6.3 的混淆标识：`unknown` 与 `_` 开头的 token（如 `_hidden`、`_secret`）。
// 语法是 `obfnode = "_" [ 1*( ALPHA / DIGIT / "." / "_" / "-" ) ]` —— **单个下划线也合法**。
// 它们**不是地址**；把它当身份等于把「我不知道」当成「这是攻击者」或「这是可信方」。
const OBFUSCATED_TOKEN = /^_[A-Za-z0-9._-]*$/;

export function isObfuscated(text) {
  if (typeof text !== 'string') return false;
  const s = text.trim();
  if (s.length === 0) return false;
  if (s.toLowerCase() === 'unknown') return true;
  return OBFUSCATED_TOKEN.test(s);
}

export const ADDRESS_FAMILIES = { V4, V6 };
export { isPlainObject };
