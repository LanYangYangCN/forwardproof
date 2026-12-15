// 门禁⑥：独立重实现交叉验证。
//
// 判据不能由「自己写的规则」当基准（铁律 7/135）—— 两个实现一起错就永远发现不了。
// 这里的外部事实是**一份不 import src/ 任何解析器 / 求值器的独立规范算法重实现**：
// 地址解析（IPv4 / IPv6 / mapped 折叠 / 方括号）、CIDR 掩码与包含、信任链行走、条目归一，
// 全部按 RFC 7239 + `proxy-addr@2.0.8` / `forwarded@0.2.0` 的实测语义写成。
// 机器上若装有实测 oracle（/tmp/fp-oracle/node_modules/proxy-addr），再把同一张网格喂给真包对账。
//
// 对账项：
//   A  地址 / CIDR 解析与包含判定：独立重实现 vs src/cidr.mjs（网格逐格）
//   B  规范算法参考：独立重实现 vs resolveReference（resolved / identity / identityIsAddress / truncatedAt）
//   C  默认 dial 的 derivePolicy vs 独立重实现（identity / chainIndex 逐格）
//   D  每份夹具的结论 / 退出码 / 计数 / 证明状态由发现独立重算，且 CLI 退出码一致
//   E  每条 forged 见证都由独立重实现复核：按见证的请求重跑，派生身份 = 见证记录、= 攻击者自称、≠ 攻击者真实地址
//   F  规则表与两层证据自洽：规则码唯一、FORGE_CODES 与严重度一致、发现的层级 / 严重度与规则表一致、义务集合固定
//   G  见证搜索可复算：每条见证按自身形态重跑判据都成立；sound 策略零见证；opaque 策略不冒充 sound
//   H  sound 夹具在扰动网格（对端 × 头串 × 信任集）上与独立重实现零分歧
//   O  （可选）实测 oracle proxy-addr@2.0.8：同一张网格逐格对账
//
// 刻意差异（不与 canonical 逐项对账的 dial，单独分类计数、不计入失败）：
//   · 身份字符串归一：canonical 原样返回（端口 / mapped / 方括号 / 展开 IPv6），forwardproof 归一 → 只比截断位置
//   · parse.malformed=stop：canonical 把非法 / 混淆条目当不可信 token 停在它上面，
//     forwardproof 默认回落到对端（更保守，身份不可被攻击者声明）
//   · trust.mode=count / derivedClientPrivate / peerMode / fallback / singlesOverride / 其它 strategy
//   · /0：proxy-addr 的 parseipNotation 拒绝 range<=0，forwardproof 接受并判 FP111
//   · 多行头：proxy-addr 要求调用方先合并成单行，forwardproof 自己处理
//
// 退出码：0 全一致 / 1 有不一致 / 2 夹具不可用。
import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  parseAddress, parseCidr, cidrContains, resolveReference, derivePolicy, validatePolicy,
  auditPolicy, collectWitnesses, provePolicy, opaqueDials, trustedCidrsOf,
  RULES, RULES_BY_CODE, RULE_ORDER, FORGE_CODES, LAYERS, DECIDING_SEVERITIES, finding,
  renderJson, run, SCHEMA, PolicyError, UsageError,
} from '../src/index.mjs';

const ROOT = dirname(dirname(fileURLToPath(import.meta.url)));
const FIX_DIR = join(ROOT, 'examples', 'fixtures');

const failures = [];
const fail = (m) => failures.push(m);
const count = (prefix) => failures.filter((f) => f.startsWith(`${prefix} `)).length;

const MY_KINDS = [
  'forged', 'divergence-normalization', 'divergence-conservative',
  'non-address-identity', 'private-identity', 'unusable-identity',
  'trust-reachability', 'single-header-fallback',
];
const MY_SEVERITIES = ['critical', 'error', 'warning', 'unproven'];

let FIXTURES;
try {
  FIXTURES = readdirSync(FIX_DIR).filter((n) => n.endsWith('.json')).sort()
    .map((name) => ({ name, path: join(FIX_DIR, name), raw: JSON.parse(readFileSync(join(FIX_DIR, name), 'utf8')) }));
} catch (e) {
  process.stderr.write(`夹具不可用：${e.code ?? e.message}\n`);
  process.exit(2);
}
if (FIXTURES.length === 0) {
  process.stderr.write('夹具不可用：examples/fixtures 里没有任何 JSON\n');
  process.exit(2);
}

// ── 独立重实现（不 import 任何 src 解析器 / 求值器）────────────────
// IPv4：严格十进制，每段 0–255，无前导零。
function myV4(text) {
  const parts = text.split('.');
  if (parts.length !== 4) return null;
  let v = 0n;
  for (const p of parts) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    v = (v << 8n) | BigInt(n);
  }
  return v;
}

// IPv6：8 组 × 16 位；`::` 至多一次且至少压缩一组；末段可内嵌 IPv4（占两组）。
function myV6(text) {
  if (text.includes(':::')) return null;
  const dc = text.indexOf('::');
  if (dc !== -1 && text.indexOf('::', dc + 1) !== -1) return null;
  const parseSide = (side) => {
    if (side === '') return [];
    const out = [];
    const groups = side.split(':');
    for (let i = 0; i < groups.length; i += 1) {
      const g = groups[i];
      if (g.includes('.')) {
        if (i !== groups.length - 1) return null;
        const v4 = myV4(g);
        if (v4 === null) return null;
        out.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
        continue;
      }
      if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  let groups;
  if (dc === -1) {
    groups = parseSide(text);
    if (groups === null || groups.length !== 8) return null;
  } else {
    const head = parseSide(text.slice(0, dc));
    const tail = parseSide(text.slice(dc + 2));
    if (head === null || tail === null) return null;
    const total = head.length + tail.length;
    if (total >= 8) return null;
    groups = [...head, ...new Array(8 - total).fill(0), ...tail];
  }
  let v = 0n;
  for (const g of groups) v = (v << 16n) | BigInt(g);
  return v;
}

function myFormatV4(v) {
  return [24n, 16n, 8n, 0n].map((s) => Number((v >> s) & 0xffn)).join('.');
}

// RFC 5952：最长（≥2 组）的零段压缩成 `::`，并列取最左。
function myFormatV6(v) {
  const g = [];
  for (let i = 7; i >= 0; i -= 1) g.push(Number((v >> BigInt(i * 16)) & 0xffffn));
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== 0) { i += 1; continue; }
    let j = i;
    while (j < 8 && g[j] === 0) j += 1;
    if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
    i = j;
  }
  const hex = g.map((x) => x.toString(16));
  if (bestLen < 2) return hex.join(':');
  return `${hex.slice(0, bestStart).join(':')}::${hex.slice(bestStart + bestLen).join(':')}`;
}

// 返回 { family, value, text, mapped } 或 null。foldMapped 默认 true（与 canonical 一致）。
function myParseAddr(text, { foldMapped = true } = {}) {
  if (typeof text !== 'string') return null;
  let s = text.trim();
  if (s === '') return null;
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  if (s.includes('.')) {
    const v4 = myV4(s);
    if (v4 !== null) return { family: 4, value: v4, text: myFormatV4(v4) };
  }
  if (s.includes(':')) {
    const v6 = myV6(s);
    if (v6 !== null) {
      if (foldMapped && (v6 >> 32n) === 0xffffn) {
        const v4 = v6 & 0xffffffffn;
        return { family: 4, value: v4, text: myFormatV4(v4), mapped: true };
      }
      return { family: 6, value: v6, text: myFormatV6(v6) };
    }
  }
  return null;
}

function myParseCidr(text) {
  if (typeof text !== 'string' || text.trim() === '') return null;
  const raw = text.trim();
  const slash = raw.lastIndexOf('/');
  const addrPart = slash === -1 ? raw : raw.slice(0, slash);
  const a = myParseAddr(addrPart);
  if (!a) return null;
  const maxBits = a.family === 4 ? 32 : 128;
  let prefix = maxBits;
  if (slash !== -1) {
    const p = raw.slice(slash + 1);
    if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;
    prefix = Number(p);
    if (prefix > maxBits) return null;
  }
  const bits = BigInt(maxBits);
  const mask = prefix === 0 ? 0n : ((1n << BigInt(prefix)) - 1n) << (bits - BigInt(prefix));
  const base = a.value & mask;
  return {
    ok: true, family: a.family, prefix, bits: maxBits, base, mask,
    text: `${a.family === 4 ? myFormatV4(base) : myFormatV6(base)}/${prefix}`,
  };
}

function myContains(c, a) {
  if (!c || !a || c.family !== a.family) return false;
  return (a.value & c.mask) === c.base;
}

function myStripPort(text) {
  const s = String(text).trim();
  if (s.startsWith('[')) {
    const close = s.indexOf(']');
    return close === -1 ? s : s.slice(1, close);
  }
  const colons = (s.match(/:/g) ?? []).length;
  if (colons === 1 && s.includes('.')) return s.slice(0, s.indexOf(':'));
  return s;
}

// 规范算法（proxy-addr@2.0.8 + forwarded@0.2.0 语义）：
//   chain = [对端] ++ 头里条目反转（最右 = 离服务端最近）；空条目丢弃；非法 / 混淆 token 保留
//   for i in 0..n-2: trust(chain[i]) 为真则继续，否则截断在 i（对端自己也参与判定）
//   identity = chain[stopAt]；地址归一成 text，token 原样
function myResolve({ peer, headerValues, trustedCidrs }) {
  const p = myParseAddr(peer ?? '');
  if (!p) return { resolved: false, identity: null, truncatedAt: null, identityIsAddress: false, verbatim: null, refIdentity: null };
  const elements = [];
  for (const v of headerValues ?? []) {
    if (typeof v !== 'string') continue;
    for (const part of v.split(',')) {
      const t = part.trim();
      if (t === '') continue;
      const a = myParseAddr(myStripPort(t));
      if (a) elements.push({ text: a.text, addr: a, verbatim: t });
      else elements.push({ text: t, addr: null, verbatim: t });
    }
  }
  const chain = [{ text: p.text, addr: p, verbatim: String(peer).trim() }, ...elements.reverse()];
  const n = chain.length;
  let stopAt = n - 1;
  for (let i = 0; i < n - 1; i += 1) {
    const cur = chain[i];
    const trustedHere = cur.addr !== null && trustedCidrs.some((c) => myContains(c, cur.addr));
    if (!trustedHere) { stopAt = i; break; }
  }
  const chosen = chain[stopAt];
  return {
    resolved: true,
    identity: chosen.text,
    identityIsAddress: chosen.addr !== null,
    truncatedAt: stopAt,
    verbatim: chosen.verbatim,
    refIdentity: chosen.text,
  };
}

// 独立的地址分类（用于复核 private / trust-reachability 见证）。
const MY_RANGES = {
  loopback: ['127.0.0.0/8', '::1/128'],
  'link-local': ['169.254.0.0/16', 'fe80::/10'],
  private: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7'],
  documentation: ['192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'],
};
const MY_CLASS = {};
for (const [k, list] of Object.entries(MY_RANGES)) MY_CLASS[k] = list.map(myParseCidr);
function myClassify(addr) {
  if (!addr) return 'unknown';
  for (const k of ['loopback', 'link-local', 'private', 'documentation']) {
    if (MY_CLASS[k].some((c) => myContains(c, addr))) return k;
  }
  return 'public';
}
function mySameAddr(aText, bText) {
  const a = myParseAddr(aText);
  const b = myParseAddr(bText);
  if (a === null || b === null) return aText === bText;
  return a.family === b.family && a.value === b.value;
}

function myTrustedCidrs(policy) {
  if (policy.trust.mode === 'all') return [myParseCidr('0.0.0.0/0'), myParseCidr('::/0')];
  if (policy.trust.mode === 'none') return [];
  return policy.trust.list.map(myParseCidr).filter(Boolean);
}

// 独立的「隔离一个 dial」：把目标 dial 以外的偏离项全部恢复默认值（与 witness.mjs 同语义）。
const MY_DIALS = [
  'trust.mode', 'trust.list', 'trust.count', 'source.headers', 'source.singlesOverride',
  'strategy', 'parse.malformed', 'parse.mapped', 'parse.port', 'parse.multiHeader', 'parse.empty',
  'fallback', 'derivedClientPrivate', 'peerMode',
];
function myIsDeviant(p, dial) {
  switch (dial) {
    case 'trust.mode': return p.trust.mode !== 'list';
    case 'trust.list': return p.trust.list.length > 0;
    case 'trust.count': return p.trust.mode === 'count';
    case 'source.singlesOverride': return p.source.singlesOverride === true;
    case 'source.headers': return !(p.source.headers.length === 1 && p.source.headers[0] === 'x-forwarded-for');
    case 'strategy': return p.strategy !== 'rightmost-untrusted';
    case 'fallback': return p.fallback !== 'peer';
    case 'derivedClientPrivate': return p.derivedClientPrivate !== 'allow';
    case 'peerMode': return p.peerMode !== 'consult';
    case 'parse.malformed': return p.parse.malformed !== 'stop';
    case 'parse.mapped': return p.parse.mapped !== 'fold';
    case 'parse.port': return p.parse.port !== 'strip';
    case 'parse.multiHeader': return p.parse.multiHeader !== 'join';
    case 'parse.empty': return p.parse.empty !== 'skip';
    default: return false;
  }
}
function myResetDial(policy, dial) {
  const c = {
    schema: policy.schema, name: policy.name,
    trust: { mode: policy.trust.mode, list: [...policy.trust.list], count: policy.trust.count },
    source: { headers: [...policy.source.headers], singlesOverride: policy.source.singlesOverride },
    strategy: policy.strategy, parse: { ...policy.parse }, fallback: policy.fallback,
    derivedClientPrivate: policy.derivedClientPrivate, peerMode: policy.peerMode,
  };
  if (dial === 'trust.mode') { c.trust.mode = 'list'; c.trust.count = 0; }
  else if (dial === 'trust.list') { c.trust.list = []; }
  else if (dial === 'trust.count') { c.trust.count = 0; c.trust.mode = 'list'; }
  else if (dial === 'source.singlesOverride') { c.source.singlesOverride = false; }
  else if (dial === 'source.headers') { c.source.headers = ['x-forwarded-for']; }
  else if (dial === 'strategy') { c.strategy = 'rightmost-untrusted'; }
  else if (dial === 'fallback') { c.fallback = 'peer'; }
  else if (dial === 'derivedClientPrivate') { c.derivedClientPrivate = 'allow'; }
  else if (dial === 'peerMode') { c.peerMode = 'consult'; }
  else if (dial.startsWith('parse.')) {
    c.parse[dial.slice(6)] = { malformed: 'stop', mapped: 'fold', port: 'strip', multiHeader: 'join', empty: 'skip' }[dial.slice(6)];
  }
  c.trust.cidrs = c.trust.mode === 'list'
    ? c.trust.list.map((t) => { const x = myParseCidr(t); return x ? { ok: true, ...x } : null; }).filter(Boolean)
    : c.trust.mode === 'all' ? [{ ok: true, ...myParseCidr('0.0.0.0/0') }, { ok: true, ...myParseCidr('::/0') }] : [];
  return c;
}
function myIsolate(policy, keep) {
  let p = policy;
  for (const d of MY_DIALS) {
    if (d === keep) continue;
    if (myIsDeviant(p, d)) p = myResetDial(p, d);
  }
  return p;
}

// ── A：地址 / CIDR 解析与包含判定 ─────────────────────────────
const ADDR_TEXTS = [
  '0.0.0.0', '10.0.0.1', '10.255.255.255', '172.16.0.1', '172.31.255.255', '172.32.0.1', '192.168.1.1',
  '127.0.0.1', '127.255.255.254', '169.254.1.1', '100.64.0.1', '100.127.255.254', '192.0.2.1', '198.51.100.9',
  '203.0.113.7', '8.8.8.8', '255.255.255.255', '01.2.3.4', '1.2.3.256', '1.2.3', '1.2.3.4.5', ' 10.0.0.1 ',
  '::', '::1', '::ffff:10.0.0.9', '::ffff:1.2.3.4', '::ffff:0:1', '::ffff:999.1.1.1', '2001:db8::1',
  '2001:0db8:0000:0000:0000:0000:0000:0001', '2001:db8:0:0:1:0:0:1', '2001:db8::1:0:0:1', 'fe80::1',
  'fe80::1%eth0', 'fc00::1', 'fd12:3456::1', 'ff02::1', '[2001:db8::1]', '[::1]', '1:2:3:4:5:6:7:8',
  '1:2:3:4:5:6:7::8', '1::2::3', ':::', '1:2:3:4:5:6:7:8:9', '0:0:0:0:0:0:0:0', '1:0:0:2:0:0:0:3',
  '2001:db8::', '::ffff:192.168.0.1', 'g::1', '1.2.3.4:80', '[::1]:80',
];
const CIDR_TEXTS = [
  '10.0.0.0/8', '10.1.2.3/8', '0.0.0.0/0', '::/0', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8',
  '203.0.113.0/24', '198.51.100.0/24', '100.64.0.0/10', '10.0.0.1/32', '10.0.0.1', '2001:db8::/32',
  '2001:db8::1/128', '2001:db8::1', 'fe80::/10', 'fc00::/7', '::ffff:10.0.0.0/104', '10.0.0.0/33',
  '2001:db8::1/129', '10.0.0.0/-1', '10.0.0.0/08', '10.0.0.0/', '999.0.0.0/8', '/8', ' 10.0.0.0/8 ',
  '10.0.0.0/8/8', '::1/128', '0.0.0.0/32',
];
let aCells = 0;

for (const text of ADDR_TEXTS) {
  for (const fold of [true, false]) {
    aCells += 1;
    const s = parseAddress(text, { foldMapped: fold });
    const m = myParseAddr(text, { foldMapped: fold });
    if (s.ok !== (m !== null)) { fail(`A 地址 ${JSON.stringify(text)} fold=${fold} 可解析性不一致：src=${s.ok} 独立=${m !== null}`); continue; }
    if (!s.ok) continue;
    if (s.family !== m.family) fail(`A 地址 ${JSON.stringify(text)} fold=${fold} 族不一致：src=${s.family} 独立=${m.family}`);
    if (s.value !== m.value) fail(`A 地址 ${JSON.stringify(text)} fold=${fold} 值不一致`);
    if (s.text !== m.text) fail(`A 地址 ${JSON.stringify(text)} fold=${fold} 规范文本不一致：src=${s.text} 独立=${m.text}`);
  }
}

for (const text of CIDR_TEXTS) {
  aCells += 1;
  const s = parseCidr(text);
  const m = myParseCidr(text);
  if (s.ok !== (m !== null)) { fail(`A CIDR ${JSON.stringify(text)} 可解析性不一致：src=${s.ok} 独立=${m !== null}`); continue; }
  if (!s.ok) continue;
  for (const k of ['family', 'prefix', 'base', 'mask', 'text']) {
    if (s[k] !== m[k]) fail(`A CIDR ${JSON.stringify(text)} 字段 ${k} 不一致：src=${s[k]} 独立=${m[k]}`);
  }
}

const MY_CIDRS = CIDR_TEXTS.map(myParseCidr);
for (let i = 0; i < CIDR_TEXTS.length; i += 1) {
  const sc = parseCidr(CIDR_TEXTS[i]);
  const mc = MY_CIDRS[i];
  if (!sc.ok || !mc) continue;
  for (const text of ADDR_TEXTS) {
    const sa = parseAddress(text);
    const ma = myParseAddr(text);
    if (!sa.ok || !ma) continue;
    aCells += 1;
    const s = cidrContains(sc, sa);
    const m = myContains(mc, ma);
    if (s !== m) fail(`A 包含 ${CIDR_TEXTS[i]} ∋ ${text}：src=${s} 独立=${m}`);
  }
}

// ── B：规范算法参考 vs 独立重实现 ─────────────────────────────
const B_PEERS = ['10.0.0.1', '203.0.113.7', '198.51.100.9', '::ffff:10.0.0.5', '2001:db8::1', 'not-an-ip', '10.0.0.1:8080', ''];
const B_HEADERS = [
  [''], ['198.51.100.9'], ['203.0.113.7, 198.51.100.9'], ['10.0.0.2, 10.0.0.3, 203.0.113.7'],
  ['198.51.100.9, , 203.0.113.7'], ['10.0.0.2'], ['unknown'], ['_hidden, 203.0.113.7'],
  ['999.999.999.999, 198.51.100.9'], ['198.51.100.9, 999.999.999.999'], ['1.2.3.4:1234, 10.0.0.2'],
  ['[2001:db8::1], 10.0.0.2'], ['::ffff:10.0.0.9'], [' 10.0.0.2 ,  198.51.100.9 '],
  ['10.0.0.2', '203.0.113.7'], ['203.0.113.7', '10.0.0.2'], ['10.0.0.2', '10.0.0.3, 198.51.100.9'],
  ['127.0.0.1'], ['fe80::1, 10.0.0.2'], ['::1'],
];
const B_TRUST = [
  [], ['10.0.0.0/8'], ['10.0.0.0/8', '198.51.100.0/24'], ['0.0.0.0/0'], ['10.0.0.1/32'],
  ['2001:db8::/32'], ['10.0.0.0/8', '::/0'], ['10.0.0.0/8', '2001:db8::/32'],
];
let bCells = 0;
let bNormDiff = 0;

for (const trustTexts of B_TRUST) {
  const srcTrust = trustTexts.map(parseCidr).filter((c) => c.ok);
  const myTrust = trustTexts.map(myParseCidr).filter(Boolean);
  for (const peer of B_PEERS) {
    for (const headerValues of B_HEADERS) {
      bCells += 1;
      const ref = resolveReference({ peer, headerValues, trustedCidrs: srcTrust });
      const mine = myResolve({ peer, headerValues, trustedCidrs: myTrust });
      const tag = `B peer=${JSON.stringify(peer)} xff=${JSON.stringify(headerValues)} trust=${JSON.stringify(trustTexts)}`;
      if (ref.resolved !== mine.resolved) { fail(`${tag} resolved：src=${ref.resolved} 独立=${mine.resolved}`); continue; }
      if (!ref.resolved) continue;
      if (ref.identity !== mine.identity) fail(`${tag} identity：src=${JSON.stringify(ref.identity)} 独立=${JSON.stringify(mine.identity)}`);
      if (ref.identityIsAddress !== mine.identityIsAddress) fail(`${tag} identityIsAddress：src=${ref.identityIsAddress} 独立=${mine.identityIsAddress}`);
      if ((ref.truncatedAt ?? null) !== mine.truncatedAt) fail(`${tag} truncatedAt：src=${ref.truncatedAt} 独立=${mine.truncatedAt}`);
      // canonical（proxy-addr）返回原串；这里统计「原串 ≠ 归一后字符串」的格数 —— 刻意差异，只分类不计失败。
      if (mine.verbatim !== null && mine.verbatim !== mine.identity) bNormDiff += 1;
    }
  }
}

// ── C：默认 dial 的 derivePolicy vs 独立重实现 ─────────────────
// 网格只含合法地址条目（端口 / mapped / 方括号 / 空条目 / 多行）：
// 非法 / 混淆条目属于「刻意差异」（默认 parse.malformed=stop 回落对端，比 canonical 更保守），
// 单独在下面的差异分类里核对，不计入本项。
const C_PEERS = ['10.0.0.1', '203.0.113.7', '198.51.100.9', '::ffff:10.0.0.5', '2001:db8::1'];
const C_CHAINS = [
  [''], ['198.51.100.9'], ['203.0.113.7, 198.51.100.9'], ['10.0.0.2, 10.0.0.3, 203.0.113.7'],
  ['198.51.100.9, , 203.0.113.7'], ['10.0.0.2'], ['1.2.3.4:1234, 10.0.0.2'], ['[2001:db8::1], 10.0.0.2'],
  ['::ffff:10.0.0.9'], [' 10.0.0.2 ,  198.51.100.9 '], ['10.0.0.2', '203.0.113.7'], ['203.0.113.7', '10.0.0.2'],
  ['10.0.0.2', '10.0.0.3, 198.51.100.9'], ['127.0.0.1'], ['fe80::1, 10.0.0.2'], ['::1'], ['0.0.0.0'],
];
const defaultPolicy = (trustList) => validatePolicy({
  schema: SCHEMA, name: 'crosscheck-c',
  trust: { mode: 'list', list: trustList },
  source: { headers: ['x-forwarded-for'] },
  derivedClientPrivate: 'allow',
});
const headersOf = (headerValues) => ({ 'x-forwarded-for': headerValues.length === 1 ? headerValues[0] : headerValues });
let cCells = 0;

for (const trustList of B_TRUST) {
  const policy = defaultPolicy(trustList);
  const myTrust = trustList.map(myParseCidr).filter(Boolean);
  for (const peer of C_PEERS) {
    for (const headerValues of C_CHAINS) {
      cCells += 1;
      const pol = derivePolicy(policy, { peer, headers: headersOf(headerValues) });
      const mine = myResolve({ peer, headerValues, trustedCidrs: myTrust });
      const tag = `C peer=${JSON.stringify(peer)} xff=${JSON.stringify(headerValues)} trust=${JSON.stringify(trustList)}`;
      if (pol.resolved !== mine.resolved) { fail(`${tag} resolved：src=${pol.resolved} 独立=${mine.resolved}`); continue; }
      if (!pol.resolved) continue;
      if (pol.identity !== mine.identity) fail(`${tag} identity：src=${JSON.stringify(pol.identity)} 独立=${JSON.stringify(mine.identity)}`);
      if (pol.chainIndex !== mine.truncatedAt) fail(`${tag} chainIndex：src=${pol.chainIndex} 独立=${mine.truncatedAt}`);
    }
  }
}

// ── 刻意差异分类（只计数与核对方向，不计入失败）──────────────────
const DIFF_CHAINS = [
  ['unknown'], ['_hidden, 203.0.113.7'], ['999.999.999.999, 198.51.100.9'],
  ['198.51.100.9, 999.999.999.999'], ['10.0.0.2, unknown, 203.0.113.7'], ['_a, _b'],
];
let diffMalformed = 0;
let diffFallback = 0;
for (const trustList of B_TRUST) {
  const policy = defaultPolicy(trustList);
  const myTrust = trustList.map(myParseCidr).filter(Boolean);
  for (const peer of C_PEERS) {
    for (const headerValues of DIFF_CHAINS) {
      diffMalformed += 1;
      const pol = derivePolicy(policy, { peer, headers: headersOf(headerValues) });
      const mine = myResolve({ peer, headerValues, trustedCidrs: myTrust });
      const peerText = myParseAddr(peer).text;
      if (pol.resolved && pol.identity === peerText) diffFallback += 1;
      else if (pol.identity === mine.identity) { /* 与 canonical 同向，不算差异 */ } else {
        fail(`差异分类：含非法条目的请求既没回落对端也没与规范一致：peer=${peer} xff=${JSON.stringify(headerValues)} src=${pol.identity} 独立=${mine.identity}`);
      }
    }
  }
}

// ── D：每份夹具的结论 / 退出码 / 计数 / 证明状态独立重算 ─────────
const OBLIGATION_IDS = ['A1-ANCHOR', 'A2-WALK', 'T1-TRUST-SET', 'S1-SOURCE', 'P1-PARSE', 'F1-FALLBACK'];
const EXIT_BY_VERDICT = { sound: 0, forgeable: 1, unproven: 3 };
function myVerdict(findings) {
  if (findings.some((f) => f.severity === 'critical' || f.severity === 'error')) return 'forgeable';
  if (findings.some((f) => f.severity === 'unproven')) return 'unproven';
  return 'sound';
}
function myProofStatus(obligations) {
  if (obligations.some((o) => o.status === 'unsound')) return 'unsound';
  if (obligations.some((o) => o.status === 'unproven')) return 'unproven';
  return 'sound';
}
function myOpaqueDials(policy) {
  const out = [];
  for (const [k, v] of Object.entries(policy)) if (v === 'opaque') out.push(k);
  if (policy.trust.mode === 'opaque') out.push('trust.mode');
  for (const [k, v] of Object.entries(policy.parse)) if (v === 'opaque') out.push(`parse.${k}`);
  return out;
}
const LIST_HEADERS = ['x-forwarded-for', 'forwarded', 'x-cluster-client-ip'];
function headerValuesFrom(headers) {
  if (!headers || typeof headers !== 'object') return [];
  const name = Object.keys(headers).find((k) => LIST_HEADERS.includes(k.toLowerCase()));
  if (!name) return [];
  const v = headers[name];
  return Array.isArray(v) ? v.map(String) : [String(v)];
}

let dChecked = 0;
let dInvalid = 0;
const VALID = [];
for (const fx of FIXTURES) {
  if (fx.name.startsWith('invalid-')) {
    dChecked += 1;
    dInvalid += 1;
    let err = null;
    try { validatePolicy(fx.raw); } catch (e) { err = e; }
    if (err === null) fail(`D ${fx.name} 以 invalid- 开头却通过了 validatePolicy`);
    let runErr = null;
    try { run(['audit', fx.path]); } catch (e) { runErr = e; }
    if (runErr === null) fail(`D ${fx.name} CLI 未拒绝非法策略`);
    continue;
  }
  let policy;
  try { policy = validatePolicy(fx.raw); } catch (e) { fail(`D ${fx.name} 合法夹具却校验失败：${e.message}`); continue; }
  VALID.push({ fx, policy });
  dChecked += 1;
  const result = auditPolicy(policy);
  const tag = `D ${fx.name}`;

  const wantVerdict = myVerdict(result.findings);
  if (result.verdict !== wantVerdict) fail(`${tag} 结论 ${result.verdict} 与发现重算 ${wantVerdict} 不一致`);
  const wantExit = EXIT_BY_VERDICT[wantVerdict];

  // 发现：码唯一、已登记、按规则表顺序、层级 / 严重度 / 标题与规则表一致
  const seen = new Set();
  let lastOrder = -1;
  for (const f of result.findings) {
    if (seen.has(f.code)) fail(`${tag} 规则码 ${f.code} 出现多条发现`);
    seen.add(f.code);
    const rule = RULES_BY_CODE.get(f.code);
    if (!rule) { fail(`${tag} 发现用了未登记的规则码 ${f.code}`); continue; }
    if (f.layer !== rule.layer) fail(`${tag} ${f.code} 层级 ${f.layer} 与规则表 ${rule.layer} 不一致`);
    if (f.severity !== rule.severity) fail(`${tag} ${f.code} 严重度 ${f.severity} 与规则表 ${rule.severity} 不一致`);
    if (f.title !== rule.title) fail(`${tag} ${f.code} 标题与规则表不一致`);
    if (typeof f.message !== 'string' || f.message.length === 0) fail(`${tag} ${f.code} 缺少说明`);
    const order = RULE_ORDER.get(f.code);
    if (!(order > lastOrder)) fail(`${tag} 发现未按规则表顺序排列（${f.code}）`);
    lastOrder = order;
    if (f.witness && !MY_KINDS.includes(f.witness.kind)) fail(`${tag} ${f.code} 见证形态 ${f.witness.kind} 不在形态表里`);
  }

  // 证明：固定义务 6 条、状态合法、整体状态由义务重算
  const obs = result.proof.obligations;
  for (const id of OBLIGATION_IDS) if (!obs.some((o) => o.id === id)) fail(`${tag} 缺少固定义务 ${id}`);
  for (const o of obs) {
    if (!['sound', 'unsound', 'unproven', 'warning'].includes(o.status)) fail(`${tag} 义务 ${o.id} 状态非法：${o.status}`);
    if (typeof o.detail !== 'string' || o.detail.length === 0) fail(`${tag} 义务 ${o.id} 缺少 detail`);
  }
  const wantProof = myProofStatus(obs);
  if (result.proof.status !== wantProof) fail(`${tag} 证明状态 ${result.proof.status} 与义务重算 ${wantProof} 不一致`);

  // opaque：与独立扫描一致
  const wantOpaque = myOpaqueDials(policy);
  if (result.opaqueDials.join(',') !== wantOpaque.join(',')) fail(`${tag} opaqueDials ${result.opaqueDials.join(',')} 与独立扫描 ${wantOpaque.join(',')} 不一致`);

  // JSON 报告字段契约
  const report = JSON.parse(renderJson(result));
  if (report.verdict !== wantVerdict) fail(`${tag} JSON verdict ${report.verdict} 与重算 ${wantVerdict} 不一致`);
  if (report.exitCode !== wantExit) fail(`${tag} JSON exitCode ${report.exitCode} 应为 ${wantExit}`);
  if (report.witnessCount !== result.witnesses.length) fail(`${tag} JSON witnessCount ${report.witnessCount} 应为 ${result.witnesses.length}`);
  if (report.findings.length !== result.findings.length) fail(`${tag} JSON findings 数 ${report.findings.length} 应为 ${result.findings.length}`);
  if (report.findings.some((f, i) => f.code !== result.findings[i].code)) fail(`${tag} JSON findings 顺序与结果不一致`);
  if (report.proof.status !== wantProof) fail(`${tag} JSON proof.status ${report.proof.status} 应为 ${wantProof}`);
  if (report.opaqueDials.join(',') !== wantOpaque.join(',')) fail(`${tag} JSON opaqueDials 与独立扫描不一致`);

  // CLI 退出码与 --quiet 输出
  const cli = run(['audit', fx.path]);
  if (cli.exitCode !== wantExit) fail(`${tag} CLI 退出码 ${cli.exitCode} 应为 ${wantExit}`);
  const quiet = run(['audit', '--quiet', fx.path]);
  if (quiet.exitCode !== wantExit) fail(`${tag} --quiet 退出码 ${quiet.exitCode} 应为 ${wantExit}`);
  if (quiet.stdout.trim() !== `结论：${wantVerdict}\n退出码：${wantExit}`) fail(`${tag} --quiet 输出 ${JSON.stringify(quiet.stdout.trim())} 应为 结论：${wantVerdict}\\n退出码：${wantExit}`);
}

// ── E：每条 forged 见证都由独立重实现复核 ──────────────────────
let eWitnesses = 0;
let eChecked = 0;
for (const { fx, policy } of VALID) {
  const result = auditPolicy(policy);
  for (const w of result.witnesses) {
    if (w.witness?.kind !== 'forged') continue;
    eWitnesses += 1;
    const tag = `E ${fx.name} ${w.code}`;
    const wit = w.witness;
    if (!wit.attacker || !wit.derived || !wit.headers) { fail(`${tag} forged 见证缺少 attacker / derived / headers`); continue; }
    const effective = wit.necessity === 'masked' ? myIsolate(policy, wit.rootDial) : policy;
    const r = derivePolicy(effective, { peer: wit.attacker, headers: wit.headers });
    if (!r.resolved) { fail(`${tag} 重跑派生失败，见证不成立`); continue; }
    if (r.identity !== wit.derived) fail(`${tag} 重跑派生身份 ${JSON.stringify(r.identity)} 与见证记录 ${JSON.stringify(wit.derived)} 不一致`);
    if (!mySameAddr(wit.derived, wit.claimed)) fail(`${tag} 派生身份 ${JSON.stringify(wit.derived)} 不是攻击者自称的 ${JSON.stringify(wit.claimed)}`);
    if (mySameAddr(wit.derived, wit.attacker)) fail(`${tag} 派生身份等于攻击者真实地址 ${wit.attacker}，不算伪造`);
    eChecked += 1;
  }
}

// ── F：规则表与两层证据自洽 ───────────────────────────────────
let fChecked = 0;
const codes = new Set();
for (const r of RULES) {
  fChecked += 1;
  if (codes.has(r.code)) fail(`F 规则码重复：${r.code}`);
  codes.add(r.code);
  if (!LAYERS.includes(r.layer)) fail(`F ${r.code} 层级 ${r.layer} 不在 LAYERS 里`);
  if (!MY_SEVERITIES.includes(r.severity)) fail(`F ${r.code} 严重度 ${r.severity} 非法`);
  if (r.witnessKind && !MY_KINDS.includes(r.witnessKind)) fail(`F ${r.code} witnessKind ${r.witnessKind} 不在形态表里`);
  if (r.forge && r.severity === 'warning') fail(`F ${r.code} 标了 forge 却是 warning`);
  if (r.forge && DECIDING_SEVERITIES.includes(r.severity) && !r.witnessKind) fail(`F ${r.code} 是可伪造判定码却没有 witnessKind`);
  if (typeof r.summary !== 'string' || r.summary.length === 0) fail(`F ${r.code} 缺少 summary`);
}
fChecked += 1;
const wantForge = new Set(RULES.filter((r) => r.forge && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code));
if (FORGE_CODES.size !== wantForge.size || [...wantForge].some((c) => !FORGE_CODES.has(c))) fail('F FORGE_CODES 与「forge 且 critical/error」的规则集合不一致');
fChecked += 1;
let unknownRejected = false;
try { finding('FP999', 'x', 'y'); } catch { unknownRejected = true; }
if (!unknownRejected) fail('F finding() 接受未登记的规则码');
fChecked += 1;
for (const r of RULES) {
  const f = finding(r.code, 'subj', 'msg');
  if (f.layer !== r.layer || f.severity !== r.severity || f.title !== r.title) fail(`F finding(${r.code}) 的层级 / 严重度 / 标题与规则表不一致`);
}
fChecked += 1;

// ── G：见证搜索可复算 ─────────────────────────────────────────
let gWitnesses = 0;
let gChecked = 0;
const sigOf = (ws) => ws.map((w) => `${w.code}|${w.witness.kind}|${w.witness.headersText}|${w.witness.derived ?? ''}`).join('\n');
for (const { fx, policy } of VALID) {
  gChecked += 1;
  const result = auditPolicy(policy);
  const tag = `G ${fx.name}`;
  const again = collectWitnesses(policy);
  if (again.length !== result.witnesses.length) fail(`${tag} 重跑见证数 ${again.length} 与审计结果 ${result.witnesses.length} 不一致`);
  if (sigOf(again) !== sigOf(result.witnesses)) fail(`${tag} 重跑见证列表与审计结果不一致`);
  if (result.verdict === 'sound') {
    // warning 只进报告、不改变结论（铁律 28/91）—— 所以 sound 可以有 warning 发现，
    // 但绝不能有会改变结论的发现，也不能有 forged 见证。
    const deciding = result.findings.filter((f) => f.severity !== 'warning');
    if (deciding.length !== 0) fail(`${tag} sound 却有会改变结论的发现：${deciding.map((f) => f.code).join(',')}`);
    if (result.witnesses.some((w) => w.witness.kind === 'forged')) fail(`${tag} sound 却有 forged 见证`);
  }
  if (result.opaqueDials.length > 0 && result.verdict === 'sound') fail(`${tag} 声明了 opaque dial 却判 sound`);
  for (const w of result.witnesses) {
    gWitnesses += 1;
    gChecked += 1;
    const wit = w.witness;
    const wtag = `${tag} ${w.code}（${wit.kind}）`;
    if (!MY_KINDS.includes(wit.kind)) { fail(`${wtag} 形态不在形态表里`); continue; }
    if (typeof wit.headersText !== 'string' || wit.headersText.length === 0) fail(`${wtag} 缺少可复现的 headersText`);
    if (wit.kind === 'trust-reachability') {
      const c = myParseCidr(wit.trustEntry);
      if (!c) { fail(`${wtag} trustEntry ${wit.trustEntry} 不是合法 CIDR`); continue; }
      if (!(c.prefix > 0 && c.prefix < c.bits)) { fail(`${wtag} trustEntry ${wit.trustEntry} 不是范围条目（prefix=${c.prefix}/${c.bits}）`); continue; }
      const sample = c.prefix === c.bits ? c.base : c.base | 1n;
      const sampleText = c.family === 4 ? myFormatV4(sample) : myFormatV6(sample);
      if (myClassify(myParseAddr(sampleText)) !== 'public') fail(`${wtag} trustEntry 样本 ${sampleText} 不是公网地址`);
      if (sampleText !== wit.attacker) fail(`${wtag} 见证 attacker=${wit.attacker} 不是该段的代表地址 ${sampleText}`);
      continue;
    }
    const effective = wit.necessity === 'masked' ? myIsolate(policy, wit.rootDial) : policy;
    const r = derivePolicy(effective, { peer: wit.attacker, headers: wit.headers ?? {} });
    if (wit.kind === 'single-header-fallback') {
      if (!r.resolved || r.identity !== wit.derived) fail(`${wtag} 重跑派生 ${JSON.stringify(r.identity)} 与见证记录 ${JSON.stringify(wit.derived)} 不一致`);
      continue;
    }
    if (wit.kind === 'forged') {
      if (!r.resolved || r.identity !== wit.derived) fail(`${wtag} 重跑不成立：resolved=${r.resolved} identity=${JSON.stringify(r.identity)}`);
      if (mySameAddr(wit.derived, wit.attacker)) fail(`${wtag} 身份等于攻击者真实地址`);
      continue;
    }
    if (wit.kind === 'non-address-identity') {
      if (!r.resolved || r.identity !== wit.derived) { fail(`${wtag} 重跑不成立：resolved=${r.resolved} identity=${JSON.stringify(r.identity)}`); continue; }
      if (myParseAddr(wit.derived) !== null) fail(`${wtag} 派生身份 ${JSON.stringify(wit.derived)} 其实是合法地址`);
      continue;
    }
    if (wit.kind === 'private-identity') {
      if (!r.resolved || r.identity !== wit.derived) { fail(`${wtag} 重跑不成立：resolved=${r.resolved} identity=${JSON.stringify(r.identity)}`); continue; }
      const a = myParseAddr(wit.derived);
      if (!a) { fail(`${wtag} 派生身份不是地址`); continue; }
      const cls = myClassify(a);
      if (!['private', 'loopback'].includes(cls)) fail(`${wtag} 派生身份分类 ${cls} 不是 private / loopback`);
      if (mySameAddr(wit.derived, wit.attacker)) fail(`${wtag} 只是回显对端，不算采纳注入值`);
      continue;
    }
    if (wit.kind === 'unusable-identity') {
      if (r.resolved) fail(`${wtag} 重跑却派生出身份 ${JSON.stringify(r.identity)}`);
      continue;
    }
    if (wit.kind === 'divergence-normalization' || wit.kind === 'divergence-conservative') {
      if (!r.resolved || r.identity !== wit.derived) { fail(`${wtag} 重跑不成立：resolved=${r.resolved} identity=${JSON.stringify(r.identity)}`); continue; }
      const ref = myResolve({ peer: wit.attacker, headerValues: headerValuesFrom(wit.headers), trustedCidrs: myTrustedCidrs(effective) });
      if (ref.identity === r.identity) { fail(`${wtag} 策略身份与独立规范算法相同（${r.identity}），不构成分歧`); continue; }
      if (wit.kind === 'divergence-normalization') {
        if (!(r.chainIndex !== null && ref.resolved && ref.identityIsAddress && r.chainIndex === ref.truncatedAt)) {
          fail(`${wtag} 归一化分歧应在同一链位置：策略 chainIndex=${r.chainIndex} 规范 truncatedAt=${ref.truncatedAt}`);
        }
      } else if (!(r.chainIndex === null || (ref.resolved && ref.identityIsAddress && r.chainIndex < ref.truncatedAt))) {
        fail(`${wtag} 保守分歧应停在更近的位置：策略 chainIndex=${r.chainIndex} 规范 truncatedAt=${ref.truncatedAt}`);
      }
      continue;
    }
    fail(`${wtag} 未知见证形态`);
  }
}

// ── H：sound 夹具的 canonical 孪生在扰动网格上零分歧 ────────────
const H_TRUST_EXTRA = [[], ['10.0.0.0/8'], ['10.0.0.0/8', '198.51.100.0/24'], ['10.0.0.0/8', '2001:db8::/32']];
let hFixtures = 0;
let hCells = 0;
for (const { fx, policy } of VALID) {
  const res = auditPolicy(policy);
  if (res.verdict !== 'sound') continue;
  hFixtures += 1;
  const tag = `H ${fx.name}`;
  if (res.findings.some((f) => f.severity !== 'warning')) fail(`${tag} sound 却有非 warning 发现`);
  if (res.proof.status !== 'sound') fail(`${tag} sound 却 proof=${res.proof.status}`);
  const ownTrust = policy.trust.mode === 'list' ? policy.trust.list : [];
  for (const trustList of [ownTrust, ...H_TRUST_EXTRA]) {
    const twin = validatePolicy({
      schema: SCHEMA, name: 'crosscheck-h',
      trust: { mode: 'list', list: trustList },
      source: { headers: [...policy.source.headers], singlesOverride: false },
      derivedClientPrivate: 'allow',
    });
    const myTrust = trustList.map(myParseCidr).filter(Boolean);
    for (const peer of C_PEERS) {
      for (const headerValues of C_CHAINS) {
        hCells += 1;
        const pol = derivePolicy(twin, { peer, headers: headersOf(headerValues) });
        const mine = myResolve({ peer, headerValues, trustedCidrs: myTrust });
        if (pol.resolved !== mine.resolved || pol.identity !== mine.identity || pol.chainIndex !== mine.truncatedAt) {
          fail(`${tag} 孪生 trust=${JSON.stringify(trustList)} peer=${peer} xff=${JSON.stringify(headerValues)}：src=(${pol.resolved},${JSON.stringify(pol.identity)},${pol.chainIndex}) 独立=(${mine.resolved},${JSON.stringify(mine.identity)},${mine.truncatedAt})`);
        }
      }
    }
  }
}

// ── O：实测 oracle proxy-addr（可选）───────────────────────────
// 只在机器上装了真包时运行；未安装时跳过，不影响 A–H 的结论（独立重实现是常驻基准）。
const ORACLE_DIR = process.env.FORWARDPROOF_ORACLE || '/tmp/fp-oracle';
let oracle = null;
let oracleNote = '';
try {
  const { createRequire } = await import('node:module');
  const req = createRequire(join(ORACLE_DIR, 'noop.js'));
  const proxyaddr = req('proxy-addr');
  const pkg = req('proxy-addr/package.json');
  oracle = { proxyaddr, version: pkg.version };
} catch {
  oracleNote = `未安装（${ORACLE_DIR} 不可用）—— 跳过实测对账，以独立重实现为准`;
}
// oracle 网格只用纯地址条目：proxy-addr 的 trust 判定直接吃 forwarded 的原始字符串，
// 带端口 / 方括号的条目会被它当成非法 IP（不信任）—— 那是「身份归一」刻意差异，不在本项对账。
const O_CHAINS = [
  [''], ['198.51.100.9'], ['203.0.113.7, 198.51.100.9'], ['10.0.0.2, 10.0.0.3, 203.0.113.7'],
  ['198.51.100.9, , 203.0.113.7'], ['10.0.0.2'], ['::ffff:10.0.0.9'], [' 10.0.0.2 ,  198.51.100.9 '],
  ['10.0.0.2', '203.0.113.7'], ['203.0.113.7', '10.0.0.2'], ['10.0.0.2', '10.0.0.3, 198.51.100.9'],
  ['127.0.0.1'], ['::1'], ['0.0.0.0'], ['2001:db8::1, 10.0.0.2'], ['::ffff:203.0.113.7'],
];
let oCells = 0;
if (oracle) {
  const { proxyaddr } = oracle;
  const compile = (trustTexts) => {
    const parts = [];
    for (const t of trustTexts) {
      const c = myParseCidr(t);
      if (!c) return null;
      if (c.prefix === 0) return null; // proxy-addr 拒绝 range <= 0（/0），差异分类里单独记录
      parts.push(`${c.family === 4 ? myFormatV4(c.base) : myFormatV6(c.base)}/${c.prefix}`);
    }
    return parts.length === 0 ? () => false : proxyaddr.compile(parts);
  };
  for (const trustTexts of B_TRUST) {
    const trust = compile(trustTexts);
    if (!trust) continue;
    const myTrust = trustTexts.map(myParseCidr).filter(Boolean);
    for (const peer of C_PEERS) {
      for (const headerValues of O_CHAINS) {
        oCells += 1;
        const req = { socket: { remoteAddress: peer }, headers: { 'x-forwarded-for': headerValues.join(', ') } };
        const all = proxyaddr.all(req, trust);
        const rawIdentity = proxyaddr(req, trust);
        const mine = myResolve({ peer, headerValues, trustedCidrs: myTrust });
        const tag = `O trust=${JSON.stringify(trustTexts)} peer=${peer} xff=${JSON.stringify(headerValues)}`;
        if (!mine.resolved) { fail(`${tag} 独立重实现认为对端不可解析，oracle 却给出 ${JSON.stringify(rawIdentity)}`); continue; }
        if (all.length - 1 !== mine.truncatedAt) fail(`${tag} 截断位置：oracle=${all.length - 1} 独立=${mine.truncatedAt}（all=${JSON.stringify(all)}）`);
        if (rawIdentity !== mine.verbatim) fail(`${tag} 原串身份：oracle=${JSON.stringify(rawIdentity)} 独立=${JSON.stringify(mine.verbatim)}`);
      }
    }
  }
}

// ── 输出 ──────────────────────────────────────────────────────
const out = [];
out.push('forwardproof · 独立重实现交叉验证');
out.push('');
out.push('外部事实：一份不 import src/ 任何解析器 / 求值器的独立规范算法重实现（地址 / CIDR / 信任链行走），语义来自 RFC 7239 与 proxy-addr@2.0.8 / forwarded@0.2.0 实测');
out.push('');
out.push(`A  地址 / CIDR 解析与包含判定：独立重实现 vs src/cidr.mjs（${aCells} 格）一致：${aCells - count('A')} / ${aCells}`);
out.push(`B  规范算法参考：独立重实现 vs resolveReference（${bCells} 格）一致：${bCells - count('B')} / ${bCells}`);
out.push(`C  默认 dial 的 derivePolicy vs 独立重实现（${cCells} 格）一致：${cCells - count('C')} / ${cCells}`);
out.push(`D  夹具结论 / 退出码 / 计数 / 证明状态独立重算（${dChecked} 份：合法 ${VALID.length} + 非法 ${dInvalid}）通过：${dChecked - count('D')} / ${dChecked}`);
out.push(`E  forged 见证独立复核（${eWitnesses} 条）通过：${eWitnesses - count('E')} / ${eWitnesses}`);
out.push(`F  规则表与两层证据自洽（${RULES.length} 条规则码 · ${fChecked} 项断言）通过：${fChecked - count('F')} / ${fChecked}`);
out.push(`G  见证搜索可复算（${VALID.length} 份夹具 · ${gWitnesses} 条见证）通过：${gChecked - count('G')} / ${gChecked}`);
out.push(`H  sound 夹具（${hFixtures} 份）canonical 孪生在扰动网格（${hCells} 格）上与独立重实现一致：${hCells - count('H')} / ${hCells}`);
out.push(oracle
  ? `O  实测 oracle proxy-addr@${oracle.version}：同一张网格（${oCells} 格）逐格一致：${oCells - count('O')} / ${oCells}`
  : `O  实测 oracle：${oracleNote}`);
out.push('');
out.push('差异分类（刻意差异，不计入失败）：');
out.push(`  identity 字符串归一：B 网格 ${bCells} 格中 ${bNormDiff} 格 canonical 原串 ≠ 归一后字符串（端口 / mapped / 方括号 / 展开 IPv6），截断位置逐格一致`);
out.push(`  parse.malformed=stop：含非法 / 混淆条目的 ${diffMalformed} 格中 ${diffFallback} 格 forwardproof 回落到对端（更保守），canonical 停在 token`);
out.push('  /0：proxy-addr 的 parseipNotation 拒绝 range<=0，forwardproof 接受并判 FP111（O 网格跳过含 /0 的信任集）');
out.push('  多行头：proxy-addr 要求调用方先合并成单行，forwardproof 自己处理（O 网格按逗号合并后喂入）');
out.push('');
if (failures.length === 0) {
  out.push('结论 独立重实现与全部审计结果完全一致');
} else {
  out.push(`不一致 ${failures.length} 项：`);
  for (const f of failures.slice(0, 20)) out.push(`  - ${f}`);
  if (failures.length > 20) out.push(`  ...（还有 ${failures.length - 20} 项）`);
  out.push('');
  out.push('结论 交叉验证发现不一致');
}
out.push(`退出码 ${failures.length === 0 ? 0 : 1}`);
process.stdout.write(`${out.join('\n')}\n`);
process.exitCode = failures.length === 0 ? 0 : 1;


