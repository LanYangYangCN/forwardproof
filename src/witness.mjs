// L3：见证搜索 —— 构造**具体可复现的攻击**，只在真的成立时才出见证。
//
// ── 攻击者能力模型（外部事实，与任何实现无关）────────────────────
//   攻击者能完全控制自己发出的请求头（任意名字、任意值、任意多行）；
//   攻击者**不能**伪造自己的对端地址（socket 的 remoteAddress 由内核填）。
//
// ── 见证类型，各有独立的成立判据 ────────────────────────────────
//   forged                 存在请求使 derive() = 攻击者**自称**的身份 C，且 C ≠ 攻击者真实地址 A。
//                          推论（本项目的核心结论）：这要求 A 本身落在信任集内 ——
//                          否则行走在 A 处就停住，注入的条目永远到不了。所以 forged 的根因
//                          只可能是「信任集太宽 / 对端不参与 / 行走取最远 / 越过非法条目」。
//   divergence-normalization  与规范算法停在**同一链位置**，但身份字符串写法不同（归一化差异）。
//   divergence-conservative   与规范算法身份不同，且策略停在**更近**的位置（更保守）。
//   non-address-identity   派生身份是一个**不是地址**的字符串（调用方的地址比较必然失配）。
//   private-identity       派生身份落在调用方会特殊对待的私网 / 回环段。
//   unusable-identity      派生彻底失败（身份为空），`if (!clientIp) allow` 的失败模式。
//
// ── 归因纪律（铁律 24/83/136/160/161）───────────────────────────
//   每条规则码配一个**专用探针**，并做**必要性受控实验**：只把该 dial 改回默认值，
//   看这类见证是否消失。不消失 → 该 dial 不是根因，不发射。
//   唯一例外是 `derivedClientPrivate`：它的「有害值」就是默认值，无法用受控实验归因
//   （铁律 160：等价变异必然存活），因此显式标 necessity:'unconditional' 并降级为 warning。

import { parseAddress, isPrivate, classify, formatIPv4, formatIPv6, parseCidr } from './cidr.mjs';
import { derivePolicy, trustedCidrsOf } from './derive.mjs';
import { resolveReference } from './reference.mjs';
import { HEADER_KINDS } from './policy.mjs';

export const WITNESS_KINDS = [
  'forged', 'divergence-normalization', 'divergence-conservative',
  'non-address-identity', 'private-identity', 'unusable-identity',
  'trust-reachability', 'single-header-fallback',
];

const PUBLIC_A = '203.0.113.7';   // 攻击者：公网直连（TEST-NET-3）
const PUBLIC_T = '198.51.100.9';  // 攻击者自称的身份：另一个公网地址
const PRIVATE_A = '10.0.0.9';     // 攻击者：与目标同私网
const LOOP_T = '127.0.0.1';       // 攻击者想冒充的本机身份
const PROXY = '10.0.0.1';         // 正常部署里的可信代理（对端）

function proxyText(policy) {
  for (const c of trustedCidrsOf(policy.trust)) {
    if (!c.ok) continue;
    return formatCidrSample(c);
  }
  return PROXY;
}

// 取一个 CIDR 的代表地址（用于分类与构造对端地址）。
function formatCidrSample(c) {
  const sample = c.prefix === c.bits ? c.base : c.base | 1n;
  return c.family === 4 ? formatIPv4(sample) : formatIPv6(sample);
}

// 把「恢复某个 dial 默认值」作用到一份可求值的策略副本上（含 trust.cidrs 重建）。
function resetDial(policy, dial) {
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
    ? c.trust.list.map((t) => parseCidr(t)).filter((x) => x.ok)
    : c.trust.mode === 'all' ? [parseCidr('0.0.0.0/0'), parseCidr('::/0')] : [];
  return c;
}

function isDeviant(policy, dial) {
  const p = policy;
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

const ALL_DIALS = [
  'trust.mode', 'trust.list', 'trust.count', 'source.headers', 'source.singlesOverride',
  'strategy', 'parse.malformed', 'parse.mapped', 'parse.port', 'parse.multiHeader', 'parse.empty',
  'fallback', 'derivedClientPrivate', 'peerMode',
];

// 隔离一个 dial：把它**以外**的所有偏离项都改回默认值。
// 用途：某个 dial 的危害可能被另一个 dial 遮蔽（`strategy=leftmost` 会让信任集完全不起作用），
// 单点回默认看不出必要性。隔离后若见证出现，说明该 dial 的危害是**真实但被遮蔽**的，
// 不是误报；两层证据依然同向（铁律 24/83/136）。
export function isolateDial(policy, dial) {
  let p = policy;
  for (const d of ALL_DIALS) {
    if (d === dial) continue;
    if (isDeviant(p, d)) p = resetDial(p, d);
  }
  return p;
}

// 在隔离后的策略上重跑见证搜索，看该 dial 是否能独立造出见证。
export function witnessWhenIsolated(policy, dial) {
  const isolated = isolateDial(policy, dial);
  if (!isDeviant(isolated, dial)) return null;
  const ws = collectWitnesses(isolated);
  return ws.length > 0 ? ws : null;
}

const addrKey = (text) => { const a = parseAddress(text); return a.ok ? a.text : text; };

// ── 判据 ──────────────────────────────────────────────────────
function checkForged(policy, sc) {
  let r;
  try { r = derivePolicy(policy, { peer: sc.peer, headers: sc.headers }); } catch { return false; }
  if (!r.resolved || !r.identity || r.identity === sc.peer) return false;
  return addrKey(r.identity) === addrKey(sc.claimed);
}
function checkNonAddress(policy, sc) {
  let r;
  try { r = derivePolicy(policy, { peer: sc.peer, headers: sc.headers }); } catch { return false; }
  if (!r.resolved || !r.identity) return false;
  return !parseAddress(r.identity).ok;
}
function checkUnusable(policy, sc) {
  let r;
  try { r = derivePolicy(policy, { peer: sc.peer, headers: sc.headers }); } catch { return false; }
  return !r.resolved;
}
// 私网身份：派生出的身份落在私网 / 回环段，且**不是在对端自己**（排除「原样回显对端」）。
// 早期版本写成「对端本身是私网就不算」——那会把「可信代理 + 透传客户端头」这一最常见
// 的真实形态整个漏掉（对端是私网代理，被冒充的却是 127.0.0.1）。判据错会伪装成对象没错（铁律 28/91）。
function checkPrivate(policy, sc) {
  let r;
  try { r = derivePolicy(policy, { peer: sc.peer, headers: sc.headers }); } catch { return false; }
  if (!r.resolved || !r.identity) return false;
  const a = parseAddress(r.identity);
  if (!a.ok) return false;
  const peer = parseAddress(sc.peer);
  if (peer.ok && a.text === peer.text) return false; // 只是回显对端，不是「采纳注入的私网值」
  return isPrivate(a) || classify(a) === 'loopback';
}
// 分歧：策略与规范算法给出不同身份。返回 { holds, direction }。
function checkDivergence(policy, sc) {
  let pol;
  let ref;
  try {
    pol = derivePolicy(policy, { peer: sc.peer, headers: sc.headers });
    ref = resolveReference({ peer: sc.peer, headerValues: sc.headerValues, trustedCidrs: trustedCidrsOf(policy.trust) });
  } catch { return { holds: false } }
  if (!pol.resolved || !parseAddress(pol.identity).ok) return { holds: false };
  if (!ref.resolved) return { holds: true, direction: 'permissive', refIdentity: null };
  if (!ref.identityIsAddress) return { holds: true, direction: 'permissive', refIdentity: ref.identity };
  if (ref.identity === pol.identity) return { holds: false };
  // 同一链位置、不同字符串 → 归一化差异；策略停得更远 → 更保守。
  // 策略走兜底（chainIndex 为 null）意味着它比规范算法停得更早 → 更保守。
  const pi = pol.chainIndex;
  const ri = ref.truncatedAt;
  if (pi === null) return { holds: true, direction: 'conservative', refIdentity: ref.identity };
  if (ri !== null && pi < ri) return { holds: true, direction: 'conservative', refIdentity: ref.identity };
  if (ri !== null && pi === ri) return { holds: true, direction: 'normalization', refIdentity: ref.identity };
  return { holds: true, direction: 'permissive', refIdentity: ref.identity };
}

const CHECKS = { forged: checkForged, divergence: checkDivergence, nonAddress: checkNonAddress, private: checkPrivate, unusable: checkUnusable };

// 判据统一成布尔：divergence 返回对象，取它的 holds。
function holds(mode, policy, sc) {
  const r = CHECKS[mode](policy, sc);
  return mode === 'divergence' ? r.holds === true : r === true;
}

// 必要性：改回默认后判据必须不再成立。
// 三级判定（铁律 24/83/160/161）：
//   controlled   —— 单点回默认即消失：根因确凿。
//   masked       —— 单点回默认仍在，但**隔离该 dial 后**能独立造出见证：
//                   该 dial 的危害被另一个 dial 遮蔽了，是真实但非当前触发的根因。
//   unconditional—— 有害值即默认值，无法回默认：显式声明，并由规则表降级为提示。
function necessityOf(policy, dial, mode, sc, unconditional = false) {
  if (unconditional) return holds(mode, policy, sc) ? 'unconditional' : null;
  if (!isDeviant(policy, dial)) return null;
  // ① 单点回默认即消失 → 根因确凿。
  if (holds(mode, policy, sc) && !holds(mode, resetDial(policy, dial), sc)) return 'controlled';
  // ② 原策略上可能根本不成立（被别的 dial 遮蔽）——隔离该 dial 后仍能独立成立即算数。
  const isolated = isolateDial(policy, dial);
  if (isDeviant(isolated, dial) && holds(mode, isolated, sc)) return 'masked';
  return null;
}

function dialIsNecessary(policy, dial, mode, sc, unconditional = false) {
  return necessityOf(policy, dial, mode, sc, unconditional) !== null;
}

// ── 专用探针表 ────────────────────────────────────────────────
function probes(policy) {
  const lists = policy.source.headers.filter((h) => HEADER_KINDS[h] === 'list');
  const singles = policy.source.headers.filter((h) => HEADER_KINDS[h] === 'single');
  const L = lists[0] ?? 'x-forwarded-for';
  const S = singles[0] ?? 'x-real-ip';
  const trust = policy.trust.list;
  const out = [];
  const P = (code, dial, mode, build, note) => out.push({ code, dial, mode, build, note });

  const behindProxy = (line) => ({ peer: PROXY, headerValues: [line], headers: { [L]: line }, headersText: `${L}: ${line}` });
  const twoLines = (a, b) => ({ peer: PROXY, headerValues: [a, b], headers: { [L]: [a, b] }, headersText: `${L}: ${a} ⏎ ${b}` });

  // ── forged 家族 ───────────────────────────────────────────────
  P('FP101', 'trust.mode', 'forged', () => policy.trust.mode === 'all'
    ? { peer: PUBLIC_A, headers: { [L]: PUBLIC_T }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}` } : null);

  P('FP102', 'strategy', 'forged', () => (policy.strategy === 'leftmost' || policy.strategy === 'leftmost-untrusted')
    ? { peer: PUBLIC_A, headers: { [L]: `${PUBLIC_T}, ${PUBLIC_A}` }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}, ${PUBLIC_A}` } : null);

  P('FP103', 'strategy', 'forged', () => policy.strategy === 'rightmost'
    ? { peer: PUBLIC_A, headers: { [L]: PUBLIC_T }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}` } : null);

  P('FP104', 'peerMode', 'forged', () => policy.peerMode === 'ignore'
    ? { peer: PUBLIC_A, headers: { [L]: PUBLIC_T }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}` } : null);

  P('FP111', 'trust.list', 'forged', () => (trust.includes('0.0.0.0/0') || trust.includes('::/0'))
    ? { peer: PUBLIC_A, headers: { [L]: PUBLIC_T }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}` } : null);

  // 信任集里的**范围**条目 → 段内任何主机都被当作可信代理。
  // 三个探针按分类互斥，避免同一段同时发射多条规则码：
  //   FP113 保留 / 文档段（不可路由，声称来自该段必属伪造）
  //   FP112 回环段（同主机进程 / 容器网络）
  //   FP110 其余范围（公网段可被任意主机占据；私网段要求攻击者已在内网）
  const rangeOf = (pred) => {
    const c = trust.map(parseCidr).find((x) => x.ok && x.prefix > 0 && x.prefix < x.bits && pred(classify(parseAddress(formatCidrSample(x)))));
    return c ?? null;
  };
  const fromRange = (c) => {
    const a = formatCidrSample(c);
    return { peer: a, headers: { [L]: PUBLIC_T }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}`, trustEntry: c.text, attackerClass: classify(parseAddress(a)) };
  };

  P('FP113', 'trust.list', 'forged', () => { const c = rangeOf((k) => k === 'documentation'); return c ? fromRange(c) : null; });
  P('FP112', 'trust.list', 'forged', () => { const c = rangeOf((k) => k === 'loopback'); return c ? fromRange(c) : null; });
  P('FP110', 'trust.list', 'forged', () => { const c = rangeOf((k) => k !== 'documentation' && k !== 'loopback'); return c ? fromRange(c) : null; });

  P('FP114', 'trust.count', 'forged', () => (policy.trust.mode === 'count' && policy.trust.count >= 8)
    ? { peer: PUBLIC_A, headers: { [L]: PUBLIC_T }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}` } : null);

  P('FP115', 'trust.count', 'forged', () => (policy.trust.mode === 'count' && policy.trust.count >= 2 && policy.trust.count < 8)
    // 真实拓扑 1 层代理：链 = [peer(代理), 攻击者真实地址, 攻击者预置值]
    ? { peer: PROXY, headers: { [L]: `${PUBLIC_T}, ${PUBLIC_A}` }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}, ${PUBLIC_A}` } : null);

  P('FP120', 'source.singlesOverride', 'forged', () => (policy.source.singlesOverride && singles.length > 0)
    // 同时发两个头：优先级决定谁赢。关掉 override 后列表头胜出 → 身份变回攻击者真实地址。
    ? { peer: PUBLIC_A, headers: { [S]: PUBLIC_T, [L]: PUBLIC_A }, claimed: PUBLIC_T, headersText: `${S}: ${PUBLIC_T} ＋ ${L}: ${PUBLIC_A}` } : null);

  P('FP121', 'source.headers', 'forged', () => (lists.length === 0 && singles.length > 0)
    ? { peer: PUBLIC_A, headers: { [S]: PUBLIC_T }, claimed: PUBLIC_T, headersText: `${S}: ${PUBLIC_T}` } : null);

  // FP122：有列表头、单值头只作回退，且攻击者**只**发单值头 → 单值头接管。
  // 必须排除 singlesOverride：那时单值头是首选而非回退，归因应落在 FP120。
  P('FP122', 'source.headers', 'forged', () => (lists.length > 0 && singles.length > 0 && !policy.source.singlesOverride)
    ? { peer: PUBLIC_A, headers: { [S]: PUBLIC_T }, claimed: PUBLIC_T, headersText: `${S}: ${PUBLIC_T}（${L} 缺失）` } : null);

  // ── 解析层 ────────────────────────────────────────────────────
  P('FP130', 'parse.malformed', 'forged', () => (policy.parse.malformed === 'accept-raw')
    ? { peer: PROXY, headers: { [L]: '999.999.999.999' }, claimed: '999.999.999.999', headersText: `${L}: 999.999.999.999` } : null);

  // FP131：非法条目在链的**近端**，skip 越过它走到攻击者预置的可用地址。
  P('FP131', 'parse.malformed', 'forged', () => (policy.parse.malformed === 'skip')
    ? { peer: PROXY, headers: { [L]: `${PUBLIC_T}, 999.999.999.999` }, claimed: PUBLIC_T, headersText: `${L}: ${PUBLIC_T}, 999.999.999.999` } : null);

  P('FP136', 'parse.multiHeader', 'forged', () => (policy.parse.multiHeader === 'first')
    ? (() => { const sc = twoLines(PUBLIC_T, PUBLIC_A); sc.claimed = PUBLIC_T; return sc; })() : null);

  // FP132：用**公网** mapped 地址 —— 私网地址会被 derivedClientPrivate=reject 先行拦掉，
  // 分歧就观察不到了（实测踩过：夹具选错会把「可归因」误判成「不可归因」，铁律 161）。
  P('FP132', 'parse.mapped', 'divergence', () => (policy.parse.mapped === 'literal')
    ? behindProxy(`::ffff:${PUBLIC_T}`) : null);

  // FP133：身份字符串保留端口 → 它不是可解析的地址，调用方做地址比较必然失配。
  P('FP133', 'parse.port', 'nonAddress', () => (policy.parse.port === 'keep')
    ? behindProxy(`${PUBLIC_A}:1234`) : null);

  P('FP143', 'parse.empty', 'divergence', () => (policy.parse.empty === 'stop')
    ? behindProxy(`${PUBLIC_T}, , ${PUBLIC_A}`) : null);

  // ── 兜底层 ────────────────────────────────────────────────────
  P('FP140', 'fallback', 'unusable', () => (policy.fallback === 'none')
    ? { peer: PROXY, headers: { [L]: '999.999.999.999' }, headersText: `${L}: 999.999.999.999` } : null);

  P('FP141', 'fallback', 'nonAddress', () => (policy.fallback === 'literal-header')
    ? { peer: PROXY, headers: { [L]: '999.999.999.999' }, headersText: `${L}: 999.999.999.999` } : null);

  // FP142：无法用受控实验归因（allow 就是默认值）→ 显式标 unconditional，
  // 并在 build() 里自行约束「确实是 allow 且确实是私网目标」，避免把默认值当成缺陷。
  P('FP142', 'derivedClientPrivate', 'unconditional', () => (policy.derivedClientPrivate === 'allow')
    ? { peer: PROXY, headers: { [L]: LOOP_T }, headersText: `${L}: ${LOOP_T}`, check: 'private' } : null);

  return out;
}

// ── 见证构造 ──────────────────────────────────────────────────
export function collectWitnesses(policy) {
  const out = [];
  const seen = new Set();
  const push = (code, message, witness) => {
    const key = `${code}|${witness.kind}|${witness.headersText}|${witness.derived ?? ''}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ code, message, witness });
  };

  for (const probe of probes(policy)) {
    const sc = probe.build();
    if (!sc) continue;
    const unconditional = probe.mode === 'unconditional';
    const mode = unconditional ? sc.check : probe.mode;
    if (mode === 'divergence') {
      const d = checkDivergence(policy, sc);
      if (!d.holds) continue;
      const necessity = necessityOf(policy, probe.dial, 'divergence', sc, unconditional);
      if (necessity === null) continue;
      const evalPolicy = necessity === 'masked' ? isolateDial(policy, probe.dial) : policy;
      const r = derivePolicy(evalPolicy, { peer: sc.peer, headers: sc.headers });
      const kind = d.direction === 'conservative' ? 'divergence-conservative' : 'divergence-normalization';
      push(probe.code, `对端 ${sc.peer} 发送 ${sc.headersText}：策略派生 ${r.identity}，规范算法派生 ${d.refIdentity ?? '（失败）'}（${d.direction === 'conservative' ? '策略更保守' : '同一位置但写法不同'}；根因 dial：${probe.dial}${necessity === 'masked' ? '，被其他 dial 遮蔽' : ''}）`, {
        kind, attacker: sc.peer, attackerClass: classify(parseAddress(sc.peer)),
        derived: r.identity, derivedClass: classify(parseAddress(r.identity)),
        reference: d.refIdentity, direction: d.direction,
        method: 'direct', headersText: sc.headersText, headers: sc.headers,
        rootDial: probe.dial, via: r.via ?? r.fallback ?? null, necessity,
      });
      continue;
    }
    const necessity = necessityOf(policy, probe.dial, mode, sc, unconditional);
    if (necessity === null) continue;
    // masked 时原策略上看不出危害（被别的 dial 遮蔽），复现信息必须用**隔离后**的策略算，
    // 否则报告里给出的派生身份与实际构造对不上（铁律 16/88：屏幕说的原因必须是真原因）。
    const evalPolicy = necessity === 'masked' ? isolateDial(policy, probe.dial) : policy;
    let r;
    try { r = derivePolicy(evalPolicy, { peer: sc.peer, headers: sc.headers }); } catch { continue; }
    const identity = r.identity;
    const a = parseAddress(identity);
    const cls = a.ok ? classify(a) : 'non-address';
    const attackerCls = classify(parseAddress(sc.peer));
    const kind = mode === 'forged' ? 'forged'
      : mode === 'nonAddress' ? 'non-address-identity'
        : mode === 'private' ? 'private-identity'
          : 'unusable-identity';

    const desc = mode === 'forged'
      ? `服务端把攻击者认成了它自称的 ${identity}`
      : mode === 'nonAddress'
        ? `派生身份是 ${JSON.stringify(identity)} —— 一个不是地址的字符串`
        : mode === 'private'
          ? `派生身份落在 ${cls} 段`
          : '派生彻底失败（身份为空）';
    push(probe.code, `攻击者 ${sc.peer}（${attackerCls}）发送 ${sc.headersText}，${desc}（根因 dial：${probe.dial}${necessity === 'masked' ? '，被其他 dial 遮蔽' : necessity === 'unconditional' ? '；无法受控实验归因' : ''}）`, {
      kind,
      attacker: sc.peer, attackerClass: attackerCls,
      derived: identity, derivedClass: cls, claimed: sc.claimed ?? null,
      method: 'direct', headersText: sc.headersText, headers: sc.headers,
      rootDial: probe.dial, via: r.via ?? r.fallback ?? null, necessity,
    });
  }

  // ── trust-reachability：信任集覆盖可被外部攻击者占用的段（补充证据）──
  for (const c of trustedCidrsOf(policy.trust)) {
    if (!c.ok || c.prefix === 0) continue;
    const sample = c.prefix === c.bits ? c.base : c.base | 1n;
    const text = c.family === 4 ? formatIPv4(sample) : formatIPv6(sample);
    const addr = parseAddress(text);
    if (!addr.ok) continue;
    const cls = classify(addr);
    if (cls !== 'public') continue;
    push('FP110', `信任集条目 ${c.text} 覆盖了可被外部攻击者占用的公网地址（如 ${text}）：攻击者位于该段时会被当作可信代理`, {
      kind: 'trust-reachability', attacker: text, attackerClass: cls, trustEntry: c.text,
      method: 'direct', headersText: '（无需注入，仅需位于该段）',
    });
    break;
  }

  // ── single-header-fallback：列表头缺失时单值头接管（补充证据）──────────
  {
    const singles = policy.source.headers.filter((h) => HEADER_KINDS[h] === 'single');
    const lists = policy.source.headers.filter((h) => HEADER_KINDS[h] === 'list');
    if (singles.length > 0 && lists.length > 0 && !policy.source.singlesOverride) {
      const headers = { [singles[0]]: LOOP_T };
      let r;
      try { r = derivePolicy(policy, { peer: PUBLIC_A, headers }); } catch { r = null; }
      if (r && r.resolved && r.identity === LOOP_T) {
        push('FP122', `列表头缺失时单值头 ${singles[0]} 直接决定身份：攻击者 ${PUBLIC_A} 发送 ${singles[0]}: ${LOOP_T}，派生身份为 ${r.identity}`, {
          kind: 'single-header-fallback', attacker: PUBLIC_A, derived: r.identity,
          method: 'direct', headersText: `${singles[0]}: ${LOOP_T}`, headers,
        });
      }
    }
  }

  return out;
}

export { proxyText, resetDial, isDeviant, dialIsNecessary, PUBLIC_A, PUBLIC_T, PRIVATE_A, LOOP_T, PROXY };
