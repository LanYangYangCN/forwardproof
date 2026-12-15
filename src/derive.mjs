// L2：策略求值器 —— 「这份被声明的派生策略实际会给出什么身份」。
//
// 它跟 reference.mjs 是两份独立实现：reference 只按规范算法走、不读策略 dial；
// 本模块只按策略 dial 走（信任集 / 来源头 / 行走策略 / 解析口径 / 兜底），**包括策略自己的 bug**。
// 两者在「全部 dial 取标准值」时必须逐项一致（crosscheck 在生成网格上断言）。
//
// 返回 { resolved, identity, steps, unknownAt }：
//   resolved=false 且 unknownAt 非空 → 走到了 opaque dial：行为未声明（exit 3 的来源）
//   resolved=false 且 unknownAt 为空 → 派生失败（fallback 决定给出什么）

import { parseAddress, stripPort, isObfuscated, isPrivate } from './cidr.mjs';
import { HEADER_KINDS } from './policy.mjs';
import { HEADER_PEER, splitChain, isTrusted, chainFromPeer } from './reference.mjs';

// 从「请求」里取出某个头的全部字段值（多行按顺序）。大小写不敏感。
export function headerValuesOf(headers, name) {
  const out = [];
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() !== name) continue;
    if (Array.isArray(v)) out.push(...v.map(String));
    else out.push(String(v));
  }
  return out;
}

// 把策略声明的信任集展开成 CIDR 集合。
export function trustedCidrsOf(trust) {
  if (!trust) return [];
  if (trust.mode === 'all') return [{ ok: true, family: 4, prefix: 0, base: 0n, mask: 0n, text: '0.0.0.0/0' }, { ok: true, family: 6, prefix: 0, base: 0n, mask: 0n, text: '::/0' }];
  if (trust.mode === 'none') return [];
  return trust.cidrs ?? [];
}

// 条目分类（策略口径；差别只在 port / mapped 两个 dial）。
// `text` 是可能成为 identity 的字符串：port=keep 时保留端口原文（FP133 的构造），
// 否则用剥离后的规范形式。信任判定一律用 `addr`。
function classifyWith(policy, raw) {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return { kind: 'empty', raw, text: '' };
  if (isObfuscated(trimmed)) {
    return { kind: 'obfuscated', raw, text: trimmed, obfuscated: true };
  }
  const keepPort = policy.parse.port === 'keep';
  // parse.mapped=literal：把 `::ffff:10.0.0.1` 当作 IPv6 字面量，不折叠回 IPv4（绕过私网检查）。
  const foldMapped = policy.parse.mapped !== 'literal';
  const addr = parseAddress(keepPort ? trimmed : stripPort(trimmed), { foldMapped });
  if (!addr.ok) {
    // port=keep 且「剥掉端口后是个合法地址」→ 该条目被当成地址，但身份字符串保留端口。
    // 这是 FP133 的构造：身份 `1.2.3.4:1234` 与信任集 / 允许列表逐字比较必然不等。
    if (keepPort) {
      const bare = parseAddress(stripPort(trimmed), { foldMapped });
      if (bare.ok) return { kind: 'address', raw, text: trimmed, addr: bare, source: trimmed, portKept: true };
    }
    return { kind: 'malformed', raw, text: trimmed, obfuscated: isObfuscated(trimmed) };
  }
  return { kind: 'address', raw, text: addr.text, addr, source: keepPort ? trimmed : stripPort(trimmed) };
}

// 把某个头的字段值拆成条目（处理 multiHeader 与 RFC 7239 误解析）。
function elementsOf(policy, headerName, values) {
  let lines = values;
  if (policy.parse.multiHeader === 'last') lines = values.length > 0 ? [values[values.length - 1]] : [];
  else if (policy.parse.multiHeader === 'first') lines = values.length > 0 ? [values[0]] : [];

  if (headerName === 'forwarded') {
    // FP123：把 `Forwarded` 当 `X-Forwarded-For` 解析 —— 语法不同（`for=1.2.3.4;proto=https`），
    // 结果是一段垃圾 token，而它们会被当成身份。
    const out = [];
    for (const line of lines) {
      for (const part of line.split(',')) {
        for (const param of part.split(';')) {
          const t = param.trim();
          if (t.length === 0) { out.push({ kind: 'empty', raw: param, text: '' }); continue; }
          const eq = t.indexOf('=');
          const value = (eq === -1 ? t : t.slice(eq + 1)).replace(/^"|"$/g, '').trim();
          if (value.length === 0) { out.push({ kind: 'empty', raw: param, text: '' }); continue; }
          const addr = parseAddress(policy.parse.port === 'keep' ? value : stripPort(value));
          if (addr.ok) out.push({ kind: 'address', raw: param, text: policy.parse.port === 'keep' ? value : addr.text, addr, source: value });
          else if (isObfuscated(value)) out.push({ kind: 'obfuscated', raw: param, text: value, obfuscated: true });
          else out.push({ kind: 'malformed', raw: param, text: value, obfuscated: isObfuscated(value) });
        }
      }
    }
    return out;
  }
  return splitChain(lines).map((p) => classifyWith(policy, p));
}

/**
 * 策略求值：按 dial 走完整条派生链。
 * @param {object} policy validatePolicy 的输出
 * @param {{peer: string, headers: Record<string,string|string[]>}} input
 */
export function derivePolicy(policy, input) {
  const steps = [];
  const peerAddr = parseAddress(stripPort(input.peer ?? ''));
  const trusted = trustedCidrsOf(policy.trust);
  const done = (resolved, identity, extra = {}) => ({ resolved, identity, steps, ...extra });
  const peerUsable = policy.peerMode === 'consult' && peerAddr.ok;
  const peerText = peerUsable ? peerAddr.text : null;

  // ── 来源头优先级 ──────────────────────────────────────────────
  const singles = policy.source.headers.filter((h) => HEADER_KINDS[h] === 'single');
  const lists = policy.source.headers.filter((h) => HEADER_KINDS[h] === 'list');
  const ordered = policy.source.singlesOverride ? [...singles, ...lists] : [...lists, ...singles];

  const present = [];
  for (const h of ordered) {
    const values = headerValuesOf(input.headers, h);
    if (values.length > 0) present.push({ header: h, kind: HEADER_KINDS[h], values });
  }

  if (present.length === 0) return finishFallback(policy, peerText, steps, 'no-source-header', '');

  const chosen = present[0];
  steps.push({ step: 'source', action: 'selected', header: chosen.header, kind: chosen.kind });
  const elements = elementsOf(policy, chosen.header, chosen.values);
  const rawHeader = chosen.values.join(', '); // fallback=literal-header 时被原样当身份（FP141）

  // ── 单值头：没有链，第一个可用条目就是身份 ────────────────────
  if (chosen.kind === 'single') {
    for (const el of elements) {
      if (el.kind === 'empty') {
        if (policy.parse.empty === 'stop') return finishFallback(policy, peerText, steps, 'empty-element', rawHeader);
        steps.push({ step: 'element', action: 'skipped', reason: 'empty' });
        continue;
      }
      if (el.kind === 'address') {
        steps.push({ step: 'identity', action: 'taken', from: chosen.header, addr: el.text });
        return finishDerived(policy, el.text, steps, 'single', chosen.header, null, peerText);
      }
      if (el.kind === 'obfuscated') {
        steps.push({ step: 'element', action: 'rejected', reason: 'obfuscated', text: el.text });
        return finishFallback(policy, peerText, steps, 'obfuscated', rawHeader);
      }
      // malformed
      steps.push({ step: 'element', action: 'malformed', reason: policy.parse.malformed, text: el.text });
      if (policy.parse.malformed === 'accept-raw') return finishDerived(policy, el.text, steps, 'single-raw', chosen.header, null, peerText);
      if (policy.parse.malformed === 'stop' || policy.parse.malformed === 'reject') {
        return finishFallback(policy, peerText, steps, 'malformed', rawHeader);
      }
      // skip → 继续看下一个条目
    }
    return finishFallback(policy, peerText, steps, 'no-valid-element', rawHeader);
  }

  // ── 列表头：构造地址链（头里最右 = 离服务端最近，故倒序读）────────
  const chain = [];
  if (peerUsable) chain.push({ addr: peerAddr, text: peerAddr.text, from: HEADER_PEER, element: null, index: -1 });
  for (let i = elements.length - 1; i >= 0; i -= 1) {
    const el = elements[i];
    if (el.kind === 'empty') {
      if (policy.parse.empty === 'stop') {
        steps.push({ step: 'element', action: 'stopped', reason: 'empty' });
        return finishFallback(policy, peerText, steps, 'empty-element', rawHeader);
      }
      steps.push({ step: 'element', action: 'skipped', reason: 'empty' });
      continue;
    }
    if (el.kind === 'obfuscated') {
      steps.push({ step: 'element', action: 'rejected', reason: 'obfuscated', text: el.text });
      return finishFallback(policy, peerText, steps, 'obfuscated', rawHeader);
    }
    if (el.kind === 'malformed') {
      steps.push({ step: 'element', action: 'malformed', reason: policy.parse.malformed, text: el.text });
      if (policy.parse.malformed === 'accept-raw') return finishDerived(policy, el.text, steps, 'raw', null, null, peerText);
      if (policy.parse.malformed === 'stop' || policy.parse.malformed === 'reject') {
        return finishFallback(policy, peerText, steps, 'malformed', rawHeader);
      }
      continue; // skip：越过非法条目继续（FP131 的构造）
    }
    chain.push({ addr: el.addr, text: el.text, from: el.text, element: el, index: i });
  }

  if (chain.length === 0) return finishFallback(policy, peerText, steps, 'empty-chain', rawHeader);

  // ── 行走策略 ──────────────────────────────────────────────────
  // chain[0] = 对端（离服务端最近）；chain[last] = 头里最左条目（最远 = 原始客户端）。
  // 「rightmost」指头串里最右的那一项 = chain[1]（最近的代理）；「leftmost」= chain[last]。
  if (policy.strategy === 'rightmost') {
    const pick = chain.length > 1 ? chain[1] : chain[0];
    const idx = chain.length > 1 ? 1 : 0;
    steps.push({ step: 'walk', action: 'rightmost', addr: chain[idx].text, index: idx });
    return finishDerived(policy, chain[idx].text, steps, 'rightmost', null, idx, peerText);
  }
  if (policy.strategy === 'leftmost') {
    const pick = chain[chain.length - 1];
    const idx = chain.length - 1;
    steps.push({ step: 'walk', action: 'leftmost', addr: chain[idx].text, index: idx });
    return finishDerived(policy, chain[idx].text, steps, 'leftmost', null, idx, peerText);
  }
  if (policy.strategy === 'leftmost-untrusted') {
    // 从最远往近走，找最左的不被信任地址（信任判定同样包含对端）。
    for (let i = chain.length - 1; i >= 0; i -= 1) {
      const cur = chain[i];
      const trustedHere = isTrusted(cur.addr, trusted);
      steps.push({ step: 'walk', action: trustedHere ? 'skip' : 'stop', addr: cur.text, index: i });
      if (!trustedHere) return finishDerived(policy, cur.text, steps, 'leftmost-untrusted', null, i, peerText);
    }
    return finishDerived(policy, chain[chain.length - 1].text, steps, 'leftmost-untrusted-all-trusted', null, chain.length - 1, peerText);
  }

  // rightmost-untrusted（标准）：从近到远走，遇到第一个不被信任的地址即身份。
  // 对端自己（index 0）也参与信任判定 —— 这是 proxy-addr 的实测行为。
  const countMode = policy.trust.mode === 'count';
  for (let i = 0; i < chain.length; i += 1) {
    const cur = chain[i];
    const trustedHere = countMode ? i < policy.trust.count : isTrusted(cur.addr, trusted);
    steps.push({ step: 'walk', action: trustedHere ? 'skip' : 'stop', addr: cur.text, index: i, ...(countMode ? { hop: i, count: policy.trust.count } : {}) });
    if (!trustedHere) return finishDerived(policy, cur.text, steps, 'rightmost-untrusted', null, i, peerText);
  }
  return finishDerived(policy, chain[chain.length - 1].text, steps, 'rightmost-untrusted-all-trusted', null, chain.length - 1, peerText);
}

// 派生成功后的收尾：derivedClientPrivate=reject 时，私网身份视为派生失败（回落兜底）。
// `header` 参数只用于标注来源头名，兜底时不再需要原始头串（rawHeader 会以 '' 传入）。
function finishDerived(policy, identity, steps, via, header, chainIndex = null, peerText = null, rawHeader = '') {
  const addr = parseAddress(identity);
  if (policy.derivedClientPrivate === 'reject' && addr.ok && isPrivate(addr)) {
    steps.push({ step: 'policy', action: 'private-rejected', addr: identity });
    return finishFallback(policy, peerText, steps, 'derived-private', rawHeader);
  }
  return { resolved: true, identity, steps, via, chainIndex, ...(header ? { header } : {}) };
}

// 兜底：fallback dial 决定派生失败时给出什么。
// 一律带上 `chainIndex: null` —— 语义是「身份不是从链上取到的，而是兜底值」。
// 见证层用它与规范算法的 `truncatedAt` 比较，判断策略是否停得更近（更保守）。
function finishFallback(policy, peerText, steps, reason, rawHeader = null) {
  steps.push({ step: 'fallback', action: policy.fallback, reason });
  if (policy.fallback === 'peer') {
    if (peerText === null) return { resolved: false, identity: null, steps, fallback: 'peer-unavailable', reason, chainIndex: null };
    return { resolved: true, identity: peerText, steps, fallback: 'peer', reason, chainIndex: null };
  }
  if (policy.fallback === 'literal-header') {
    // FP141：原始头串被当身份 —— 派生「成功」，但身份是调用方给的任意字符串。
    return { resolved: true, identity: rawHeader, steps, fallback: 'literal-header', reason, chainIndex: null, nonAddressFallback: rawHeader !== null };
  }
  return { resolved: false, identity: null, steps, fallback: 'none', reason, chainIndex: null };
}

export { trustedCidrsOf as expandTrust, isTrusted, chainFromPeer };
