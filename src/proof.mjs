// L2：结构证明 —— 不生成任何具体请求、不 import 求值器（derive / reference）与见证搜索（witness）。
//
// 它只从策略 dial 推导一件事：**攻击者能不能让派生身份变成它并不拥有的地址**。
// 推导只依赖 dial 之间的结构性关系，不做任何地址比较（那属于见证层）。
// 输出 { status: 'sound' | 'unsound' | 'unproven', obligations[] }。
// 与 witness.mjs（具体构造）是两条独立证据；audit.crossCheck 要求两层同向，否则 FP151 弃权。
import { HEADER_KINDS, PRIVATE_POLICIES } from './policy.mjs';
import { parseAddress, formatIPv4, formatIPv6, classify } from './cidr.mjs';

const PUBLIC_TRUST_HINTS = ['0.0.0.0/0', '::/0'];

// 取一个 CIDR 的代表地址（用于分类）。
function formatCidrSample(c) {
  const sample = c.prefix === c.bits ? c.base : c.base | 1n;
  return c.family === 4 ? formatIPv4(sample) : formatIPv6(sample);
}

export function provePolicy(policy) {
  const obligations = [];
  const add = (id, claim, status, detail) => obligations.push({ id, claim, status, detail });

  const singles = policy.source.headers.filter((h) => HEADER_KINDS[h] === 'single');
  const lists = policy.source.headers.filter((h) => HEADER_KINDS[h] === 'list');
  const trust = policy.trust;
  const opaque = [];

  // ── OPAQUE 义务 ───────────────────────────────────────────────
  for (const [key, value] of Object.entries(policy)) {
    if (value === 'opaque') {
      opaque.push(key);
      add(`OPAQUE-${key}`, `${key} 的行为已声明`, 'unproven', `策略把 ${key} 标为 opaque：该处行为未声明，无法证明`);
    }
  }
  if (trust.mode === 'opaque') {
    opaque.push('trust.mode');
    add('OPAQUE-trust.mode', 'trust.mode 的行为已声明', 'unproven', 'trust.mode 标为 opaque：该处行为未声明');
  }
  // parse 下的每一个枚举 dial 都可能被声明成 opaque —— 不能只盯 malformed 一个，
  // 否则 `parse.port: "opaque"` 会被静默当成 strip（漏判 FP150，把「不知道」说成「没问题」）。
  for (const [key, value] of Object.entries(policy.parse)) {
    if (value !== 'opaque') continue;
    opaque.push(`parse.${key}`);
    add(`OPAQUE-parse.${key}`, `parse.${key} 的行为已声明`, 'unproven', `parse.${key} 标为 opaque：该处行为未声明`);
  }

  // ── A1：锚定 —— 派生是否从不可伪造的对端地址出发 ──────────────
  let anchor;
  if (policy.peerMode === 'ignore') {
    anchor = 'unsound';
    add('A1-ANCHOR', '派生链锚定在不可伪造的对端地址上', anchor, 'peerMode=ignore：对端地址从不参与派生，链的起点来自头（任意对端都能注入）');
  } else if (policy.peerMode === 'opaque') {
    anchor = 'unproven';
    add('A1-ANCHOR', '派生链锚定在不可伪造的对端地址上', anchor, 'peerMode 标为 opaque：链起点是否来自对端未声明');
  } else {
    anchor = 'sound';
    add('A1-ANCHOR', '派生链锚定在不可伪造的对端地址上', anchor, 'peerMode=consult：链起点是对端地址，攻击者无法伪造它');
  }

  // ── A2：行走 —— 若身份取自链，是否**只能**停在攻击者无法控制的位置 ──
  // 只有当「链上至少存在一个可信条目被跳过」时，最左条目才可能是攻击者预置值。
  // 这里的推导：leftmost / leftmost-untrusted 在信任集非空时都会走到最远条目。
  let walk;
  if (policy.strategy === 'rightmost') {
    // 取头串最右条目。对端是可信代理时它恰好是真实客户端，但**对端不被信任时**
    // 它就是攻击者自己写的第一个值（正确算法会在对端处停住）。
    // 信任集为空也不能救：链里依然有头条目，`rightmost` 取 chain[1] 而非对端。
    walk = 'unsound';
    add('A2-WALK', '身份不会落在攻击者可控的条目上', walk, 'strategy=rightmost：身份取头串最右条目，该条目完全由攻击者书写（对端未被信任时正确算法会在对端处停住，而它继续往里走）');
  } else if (policy.strategy === 'leftmost' || policy.strategy === 'leftmost-untrusted') {
    const trustEmpty = trust.mode === 'none' || (trust.mode === 'list' && trust.list.length === 0);
    if (trustEmpty) {
      // 信任集为空 → leftmost-untrusted 退化为取最左条目（skip 条件 i>0 && trusted 恒假）
      walk = 'unsound';
      add('A2-WALK', '身份不会落在攻击者可控的远端条目上', walk, `strategy=${policy.strategy} 且信任集为空：行走会直接停在最远条目（最左条目），攻击者预置值即身份`);
    } else if (trust.mode === 'count') {
      walk = 'unsound';
      add('A2-WALK', '身份不会落在攻击者可控的远端条目上', walk, 'strategy 从最远端起走，而 count 模式按跳数信任：攻击者预置的条目位于可信跳之外，会被当成身份');
    } else {
      walk = 'unsound';
      add('A2-WALK', '身份不会落在攻击者可控的远端条目上', walk, `strategy=${policy.strategy}：身份取最远条目，而最远条目正是上游 append 型代理保留下来的攻击者预置值`);
    }
  } else {
    walk = 'sound';
    add('A2-WALK', '身份不会落在攻击者可控的远端条目上', walk, 'strategy=rightmost-untrusted：从近到远走，只在信任集覆盖到的条目上跳过');
  }

  // ── T1：信任集 —— 可信地址段是否**只**包含真正的代理 ──────────
  // 判据（与拓扑无关，只看策略文本即可判定）：信任集里每个条目都必须**恰好是一台主机**
  // （前缀 = 位宽）。只要某个条目覆盖了多于一个地址，落在那段里的任何主机都会被当成可信代理 ——
  // 攻击者只需要位于该段内，无需伪造任何东西。这正是「信任集太宽」的可判定形式。
  let trustObligation;
  if (trust.mode === 'all') {
    trustObligation = 'unsound';
    add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, 'trust.mode=all：任何对端都被信任，攻击者直连即可注入任意值');
  } else if (trust.mode === 'opaque') {
    trustObligation = 'unproven';
    add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, 'trust.mode 标为 opaque：是否信任全部未声明');
  } else if (trust.mode === 'count') {
    if (trust.count >= 8) {
      trustObligation = 'unsound';
      add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, `trust.count=${trust.count}（≥8）：等价于信任全部，链上条目会被一路跳过`);
    } else {
      trustObligation = 'unsound';
      add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, `trust.mode=count（count=${trust.count}）：按跳数信任意味着「链上第 ${trust.count} 项之前的所有地址」都被信任，其中包含攻击者可占据的代理条目（见 FP115）`);
    }
  } else if (trust.mode === 'none') {
    trustObligation = 'sound';
    add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, 'trust.mode=none：不信任任何对端，链永远停在第一跳');
  } else {
    const allSpace = trust.list.some((t) => PUBLIC_TRUST_HINTS.includes(t));
    const wide = trust.cidrs.filter((c) => c.ok && c.prefix !== c.bits);
    const docLike = wide.filter((c) => classify(parseAddress(formatCidrSample(c))) === 'documentation');
    if (allSpace) {
      trustObligation = 'unsound';
      add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, '信任集含 0.0.0.0/0 或 ::/0：覆盖整个地址空间，等价于信任全部');
    } else if (trust.list.length === 0) {
      trustObligation = 'sound';
      add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, '信任集为空：任何条目都不会被跳过，链停在第一跳');
    } else if (wide.length > 0) {
      trustObligation = 'unsound';
      add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, `信任集含**范围**条目（${wide.map((c) => c.text).join('、')}）：段内任何主机都会被当作可信代理，攻击者只需位于该段${docLike.length > 0 ? `（其中 ${docLike.map((c) => c.text).join('、')} 是不可路由的保留段，声称来自该段必属伪造）` : ''}`);
    } else {
      trustObligation = 'sound';
      add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, `信任集为 ${trust.list.join('、')}：每条都恰好是一台主机（前缀 = 位宽），攻击者无法占据其中任何一个`);
    }
  }

  // ── S1：来源 —— 是否存在单值头短路 ─────────────────────────────
  let source;
  if (lists.length === 0 && singles.length > 0) {
    source = 'unsound';
    add('S1-SOURCE', '来源头提供可核对的链式证据', source, `只声明单值头（${singles.join('、')}）：没有链可核对，任何中间层都能直接改写身份`);
  } else if (policy.source.singlesOverride && singles.length > 0) {
    source = 'unsound';
    add('S1-SOURCE', '来源头提供可核对的链式证据', source, `singlesOverride=true：单值头（${singles.join('、')}）优先于列表头，链式证据被短路`);
  } else if (singles.length > 0 && lists.length > 0) {
    source = 'unproven';
    add('S1-SOURCE', '来源头提供可核对的链式证据', source, `同时声明了单值头与列表头（${[...lists, ...singles].join('、')}）：单值头只是回退，但上游未覆盖它时仍可被注入（见 evidence 的 single-header-fallback）`);
  } else {
    source = 'sound';
    add('S1-SOURCE', '来源头提供可核对的链式证据', source, `只声明列表头（${lists.join('、')}）：身份来自链式证据`);
  }

  // ── P1：解析 —— 非法 / 多行条目是否会让身份变成攻击者可控的值 ─────
  // 注意（实测校准，铁律 28/91）：`empty=skip` 与规范算法**等价**（两者都丢弃空条目），
  // `mapped=literal` 也**不会**绕过私网检查（私网判定会在归一后重新折叠该地址）。
  // 把它们写成 unsound 会让一份健全的策略被判成可伪造 —— 判据错了会伪装成「被审对象错了」。
  let parseObligation;
  const bad = [];
  if (policy.parse.malformed === 'accept-raw') bad.push('malformed=accept-raw（非法条目被原样当身份）');
  if (policy.parse.malformed === 'skip') bad.push('malformed=skip（越过非法条目继续往左，采纳攻击者预置的条目）');
  if (policy.parse.multiHeader === 'first') bad.push('multiHeader=first（append 代理写入的那行被丢弃，剩下攻击者预置值）');
  if (bad.length > 0) {
    parseObligation = 'unsound';
    add('P1-PARSE', '非法 / 多行条目不会变成攻击者可控的身份', parseObligation, bad.join('；'));
  } else if (policy.parse.malformed === 'opaque') {
    parseObligation = 'unproven';
    add('P1-PARSE', '非法 / 多行条目不会变成攻击者可控的身份', parseObligation, 'parse.malformed 标为 opaque：非法条目的处理未声明');
  } else {
    parseObligation = 'sound';
    add('P1-PARSE', '非法 / 多行条目不会变成攻击者可控的身份', parseObligation, '非法条目一律终止派生；空条目丢弃与规范算法一致；多行按 RFC 9110 §5.3 合并');
  }

  // ── F1：兜底 —— 派生失败时是否可能返回「让调用方放行」的值 ─────
  let fallback;
  if (policy.fallback === 'none') {
    fallback = 'unsound';
    add('F1-FALLBACK', '派生失败时不会给出让调用方误判的值', fallback, 'fallback=none：返回空值，`if (!clientIp) allow` 的经典失败模式被打开');
  } else if (policy.fallback === 'literal-header') {
    fallback = 'unsound';
    add('F1-FALLBACK', '派生失败时不会给出让调用方误判的值', fallback, 'fallback=literal-header：原始头串被当身份，任意字符串都能成为客户端身份');
  } else if (policy.fallback === 'opaque') {
    fallback = 'unproven';
    add('F1-FALLBACK', '派生失败时不会给出让调用方误判的值', fallback, 'fallback 标为 opaque：失败时的返回值未声明');
  } else {
    fallback = 'sound';
    add('F1-FALLBACK', '派生失败时不会给出让调用方误判的值', fallback, 'fallback=peer：失败时回落到不可伪造的对端地址');
  }

  // ── X1：私网派生身份（与「用客户端 IP 做允许列表」的用法冲突）──
  if (policy.derivedClientPrivate === 'allow') {
    add('X1-PRIVATE', '派生身份不会落在调用方会特殊对待的地址段', 'warning', 'derivedClientPrivate=allow：派生身份允许是私网 / 回环段（若调用方用它做允许列表，127.0.0.1 会命中）');
  } else {
    add('X1-PRIVATE', '派生身份不会落在调用方会特殊对待的地址段', 'sound', 'derivedClientPrivate=reject：派生身份落在私网 / 回环段时派生失败');
  }

  let status = 'sound';
  if (obligations.some((o) => o.status === 'unsound')) status = 'unsound';
  else if (obligations.some((o) => o.status === 'unproven')) status = 'unproven';
  return { status, obligations, opaqueDials: opaque };
}

export { PRIVATE_POLICIES };
