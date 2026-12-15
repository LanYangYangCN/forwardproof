// L1：策略校验与归一 —— 把「一份被声明的客户端身份派生策略」变成带默认值的规范对象。
// 结构不合法一律 PolicyError（CLI 退出 2），不静默回落到默认值。
import { PolicyError } from './errors.mjs';
import { parseCidr } from './cidr.mjs';

export const SCHEMA = 'forwardproof.policy.v1';

// 单值头 / 列表头的分类决定「链式证据是否存在」：单值头没有链，任何中间层都能直接改写。
export const HEADER_KINDS = {
  'x-forwarded-for': 'list',
  forwarded: 'list',
  'x-cluster-client-ip': 'list',
  'x-real-ip': 'single',
  'x-client-ip': 'single',
  'true-client-ip': 'single',
  'cf-connecting-ip': 'single',
  'fastly-client-ip': 'single',
  'x-forwarded': 'single',
  'x-originating-ip': 'single',
  'x-remote-ip': 'single',
  'x-remote-addr': 'single',
};

// `opaque` 是**显式弃权**声明：该 dial 的行为不在本模型内（例如身份派生由一段无法
// 静态判读的代码决定）。声明 opaque 的策略一律判 unproven（FP150），绝不冒充 sound。
export const STRATEGIES = ['rightmost-untrusted', 'leftmost-untrusted', 'leftmost', 'rightmost', 'opaque'];
export const TRUST_MODES = ['list', 'all', 'count', 'none', 'opaque'];
export const FALLBACKS = ['peer', 'none', 'literal-header', 'opaque'];
export const PARSE_MALFORMED = ['stop', 'skip', 'accept-raw', 'reject', 'opaque'];
export const PARSE_MAPPED = ['fold', 'literal', 'opaque'];
export const PARSE_PORT = ['strip', 'keep', 'opaque'];
export const PARSE_MULTI_HEADER = ['join', 'last', 'first', 'opaque'];
export const PARSE_EMPTY = ['skip', 'stop', 'opaque'];
export const PRIVATE_POLICIES = ['allow', 'reject', 'opaque'];
export const PEER_MODES = ['consult', 'ignore', 'opaque'];

const TOP_KEYS = ['schema', 'name', 'trust', 'source', 'strategy', 'parse', 'fallback', 'derivedClientPrivate', 'peerMode'];
const TRUST_KEYS = ['mode', 'list', 'count'];
const SOURCE_KEYS = ['headers', 'singlesOverride'];
const PARSE_KEYS = ['malformed', 'mapped', 'port', 'multiHeader', 'empty'];

const DEFAULTS = {
  strategy: 'rightmost-untrusted',
  fallback: 'peer',
  derivedClientPrivate: 'allow',
  peerMode: 'consult',
};

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function rejectUnknown(obj, allowed, where) {
  for (const k of Object.keys(obj)) {
    if (!allowed.includes(k)) throw new PolicyError(`${where} 里不认识的字段：${k}`);
  }
}

function pickEnum(value, name, allowed, fallback) {
  if (value === undefined) return fallback;
  if (typeof value !== 'string' || !allowed.includes(value)) {
    throw new PolicyError(`${name} 必须是 ${allowed.join(' / ')} 之一（收到 ${JSON.stringify(value)}）`);
  }
  return value;
}

function normalizeTrust(raw) {
  if (raw === undefined) return { mode: 'list', list: [], count: 0, cidrs: [] };
  if (!isPlainObject(raw)) throw new PolicyError('trust 必须是对象');
  rejectUnknown(raw, TRUST_KEYS, 'trust');
  const mode = pickEnum(raw.mode, 'trust.mode', TRUST_MODES, 'list');

  const listRaw = raw.list === undefined ? [] : raw.list;
  if (!Array.isArray(listRaw)) throw new PolicyError('trust.list 必须是字符串数组（CIDR 或地址）');
  const list = [];
  const parsed = [];
  for (const item of listRaw) {
    if (typeof item !== 'string') throw new PolicyError(`trust.list 的条目必须是字符串（收到 ${JSON.stringify(item)}）`);
    const c = parseCidr(item);
    if (!c.ok) throw new PolicyError(`trust.list 里不是合法 CIDR / 地址：${JSON.stringify(item)}（${c.reason}）`);
    if (list.includes(c.text)) continue; // 归一后去重，避免同一段写两遍影响计数
    list.push(c.text);
    parsed.push(c);
  }

  const countRaw = raw.count === undefined ? 0 : raw.count;
  if (!Number.isInteger(countRaw) || countRaw < 0) {
    throw new PolicyError(`trust.count 必须是非负整数（收到 ${JSON.stringify(raw.count)}）`);
  }
  if (mode === 'count' && countRaw === 0) {
    throw new PolicyError('trust.mode=count 时 count 必须 ≥ 1（0 与 mode=none 重复，请显式选一个）');
  }
  return { mode, list, count: countRaw, cidrs: parsed };
}

function normalizeSource(raw) {
  if (raw === undefined) return { headers: ['x-forwarded-for'], singlesOverride: false };
  if (!isPlainObject(raw)) throw new PolicyError('source 必须是对象');
  rejectUnknown(raw, SOURCE_KEYS, 'source');
  const headersRaw = raw.headers === undefined ? ['x-forwarded-for'] : raw.headers;
  if (!Array.isArray(headersRaw)) throw new PolicyError('source.headers 必须是字符串数组（按优先级从左到右）');
  if (headersRaw.length === 0) throw new PolicyError('source.headers 不能为空（至少声明一个来源头）');
  const headers = [];
  for (const h of headersRaw) {
    if (typeof h !== 'string') throw new PolicyError(`source.headers 的条目必须是字符串（收到 ${JSON.stringify(h)}）`);
    const lower = h.toLowerCase();
    if (!HEADER_KINDS[lower]) throw new PolicyError(`source.headers 里不是已知的转发头：${JSON.stringify(h)}（可用：${Object.keys(HEADER_KINDS).join('、')}）`);
    if (headers.includes(lower)) throw new PolicyError(`source.headers 里 ${lower} 出现了两次`);
    headers.push(lower);
  }
  if (raw.singlesOverride !== undefined && typeof raw.singlesOverride !== 'boolean') {
    throw new PolicyError('source.singlesOverride 必须是布尔值');
  }
  return { headers, singlesOverride: raw.singlesOverride === true };
}

function normalizeParse(raw) {
  if (raw === undefined) raw = {};
  if (!isPlainObject(raw)) throw new PolicyError('parse 必须是对象');
  rejectUnknown(raw, PARSE_KEYS, 'parse');
  return {
    malformed: pickEnum(raw.malformed, 'parse.malformed', PARSE_MALFORMED, 'stop'),
    mapped: pickEnum(raw.mapped, 'parse.mapped', PARSE_MAPPED, 'fold'),
    port: pickEnum(raw.port, 'parse.port', PARSE_PORT, 'strip'),
    multiHeader: pickEnum(raw.multiHeader, 'parse.multiHeader', PARSE_MULTI_HEADER, 'join'),
    empty: pickEnum(raw.empty, 'parse.empty', PARSE_EMPTY, 'skip'),
  };
}

export function validatePolicy(raw) {
  if (!isPlainObject(raw)) throw new PolicyError('策略必须是 JSON 对象');
  rejectUnknown(raw, TOP_KEYS, '策略');
  if (raw.schema !== SCHEMA) {
    throw new PolicyError(`schema 必须是 "${SCHEMA}"（收到 ${JSON.stringify(raw.schema)}）`);
  }
  const name = raw.name === undefined ? 'unnamed' : raw.name;
  if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');

  return {
    schema: SCHEMA,
    name,
    trust: normalizeTrust(raw.trust),
    source: normalizeSource(raw.source),
    strategy: pickEnum(raw.strategy, 'strategy', STRATEGIES, DEFAULTS.strategy),
    parse: normalizeParse(raw.parse),
    fallback: pickEnum(raw.fallback, 'fallback', FALLBACKS, DEFAULTS.fallback),
    derivedClientPrivate: pickEnum(raw.derivedClientPrivate, 'derivedClientPrivate', PRIVATE_POLICIES, DEFAULTS.derivedClientPrivate),
    peerMode: pickEnum(raw.peerMode, 'peerMode', PEER_MODES, DEFAULTS.peerMode),
  };
}

// 哪些 dial 被声明为 opaque —— 顺序固定，供 FP150 与证明义务使用。
export function opaqueDials(policy) {
  const out = [];
  for (const [key, value] of Object.entries(policy)) {
    if (value === 'opaque') out.push(key);
  }
  if (policy.trust.mode === 'opaque') out.push('trust.mode');
  // parse 下的 5 个 dial 都要扫：枚举表里每个值都允许写 "opaque"，
  // 漏掉任何一个都会让「显式弃权」变成「静默按默认值处理」。
  for (const [key, value] of Object.entries(policy.parse)) {
    if (value === 'opaque') out.push(`parse.${key}`);
  }
  return out;
}
