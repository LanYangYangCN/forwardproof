// L1：规范算法参考 —— 「一台正确配置的服务器必须派生出的客户端身份」。
//
// 本模块独立于策略求值器（src/derive.mjs）：它**不读任何 dial**（strategy / parse.* / fallback /
// singlesOverride 都不读），只按规范算法走。唯一的外部输入是**信任集** —— 那是配置事实，
// 不是算法选择：没有信任集就不存在「规范算法」这回事。
//
// 语义来源（外部事实，不是我的记忆）：
//   · `proxy-addr@2.0.8`（jshttp，Express `req.ip` 的底座）的 `all()/proxyaddr()` 实测行为；
//   · 其底座 `forwarded@0.2.0` 的解析行为。
//   逐条对账在 scripts/crosscheck.mjs（语料由它运行时生成；外部基准目录用 FORWARDPROOF_ORACLE 指定，默认 /tmp/fp-oracle）。
//
// 规范算法（与 proxy-addr 逐项一致）：
//   chain = [对端地址] ++ 头里条目**反转**后的序列（头里最右 = 离服务端最近）
//     例：XFF: "a, b" → chain = [peer, b, a]
//   从 index 0 开始走，**对端自己也参与信任判定**：
//     for i in 0..n-2:  若 trust(chain[i]) 为真 → 继续；否则在此截断
//   identity = 截断后 chain 的最后一个元素
//   推论：信任集为空 → 对端不被信任 → identity = 对端（最安全）
//         信任集覆盖全部 → 一路走到最远 → identity = 最左头条目（攻击者可控）
//
// 条目级口径（与 proxy-addr 一致，故 crosscheck 能逐条对上）：
//   空条目（OWS 噪音）→ 丢弃，不参与
//   带端口 / IPv4-mapped → 归一后参与信任判定，但**返回的 identity 字符串保留原样**
//   非法 / 混淆标识（`unknown`、`_hidden`）→ 不是合法地址 → 不被信任 → 行走在此截断，
//     且该 token 原样成为 identity（proxy-addr 的行为；这是「身份可能不是地址」的真实风险，
//     记 FP139 警告，但**不算策略缺陷**，因为规范实现就是如此）

import { parseAddress, stripPort, cidrContains, isObfuscated } from './cidr.mjs';

export const HEADER_PEER = '(socket peer)';

// 把多个同名字段值合并成一个条目序列（RFC 9110 §5.3：多个同名字段等价于逗号合并）。
// 每段做 OWS 修剪：`a, b` 的第二段带前导空格，不修剪会让 `text` 与信任判定对不上。
export function splitChain(values) {
  const out = [];
  for (const v of values) {
    if (typeof v !== 'string') continue;
    for (const part of v.split(',')) out.push(part.trim());
  }
  return out;
}

// 条目分类：'address' | 'empty' | 'token'
// `addr` 用于信任判定（带端口的条目先剥离端口）；`text` 是**归一后**的身份字符串。
// 归一（剥离端口、IPv4-mapped 折叠）是刻意与 canonical 的区别：canonical 会把 `1.2.3.4:1234`
// 原样当身份返回，而本项目把「身份必须是地址」作为前置条件 —— crosscheck 会断言两者的
// **信任决策**（停在链上哪一项）逐条一致，并单独记录身份字符串的归一差异。
export function classifyElement(raw) {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return { kind: 'empty', raw, text: '' };
  const addr = parseAddress(stripPort(trimmed));
  if (addr.ok) return { kind: 'address', raw, text: addr.text, addr, source: trimmed, verbatim: trimmed };
  return { kind: 'token', raw, text: trimmed, obfuscated: isObfuscated(trimmed), verbatim: trimmed };
}

// 规范算法的信任判定：地址是否落在信任集内。信任集为空 → 谁都不信。
// token（非地址）一律不被信任。
export function isTrusted(addr, trustedCidrs) {
  if (!addr || !addr.ok) return false;
  for (const c of trustedCidrs) {
    if (cidrContains(c, addr)) return true;
  }
  return false;
}

// 从头里条目构造「从对端出发」的链：头里最右 = 离服务端最近。
// 空条目丢弃；其余（含非法 token）保留。`text` 是归一后的身份，`verbatim` 是原文
// （crosscheck 用它对比 canonical 的「原文身份」行为）。
export function chainFromPeer(peerAddr, elements) {
  const chain = [{ addr: peerAddr, text: peerAddr.text, verbatim: peerAddr.text, from: HEADER_PEER, element: null, index: -1 }];
  for (let i = elements.length - 1; i >= 0; i -= 1) {
    const el = elements[i];
    if (el.kind === 'empty') continue;
    chain.push({ addr: el.addr ?? null, text: el.text, verbatim: el.verbatim ?? el.text, from: el.text, element: el, index: i });
  }
  return chain;
}

/**
 * 规范算法参考求值。
 * @param {{peer: string, headerValues: string[], trustedCidrs: object[]}} input
 *   peer         对端地址（socket 的 remoteAddress）
 *   headerValues 列表头的**全部**字段值（多行按顺序给全，本函数自己合并）
 *   trustedCidrs 信任集（CIDR 对象数组）
 */
export function resolveReference(input) {
  const peerAddr = parseAddress(input.peer ?? '');
  const trusted = input.trustedCidrs ?? [];
  const elements = splitChain(input.headerValues ?? []).map(classifyElement);
  const steps = [];

  if (!peerAddr.ok) {
    return { resolved: false, identity: null, reason: 'peer-unparseable', chain: elements, steps };
  }

  const chain = chainFromPeer(peerAddr, elements);
  const n = chain.length;

  // 走到第一个不被信任的地址为止（对端自己也参与信任判定）。
  let stopAt = n - 1;
  for (let i = 0; i < n - 1; i += 1) {
    const cur = chain[i];
    const trustedHere = isTrusted(cur.addr, trusted);
    steps.push({ index: i, action: trustedHere ? 'skip' : 'stop', addr: cur.text, from: cur.from });
    if (!trustedHere) {
      stopAt = i;
      break;
    }
  }
  if (steps.length === 0) {
    steps.push({ index: 0, action: 'stop', addr: chain[0].text, from: chain[0].from });
  }

  const chosen = chain[stopAt];
  const isAddress = chosen.element === null || chosen.element.kind === 'address';
  return {
    resolved: true,
    identity: chosen.text,
    identityIsAddress: isAddress,
    reason: isAddress ? 'resolved' : 'resolved-to-token',
    truncatedAt: stopAt,
    chain: elements,
    steps,
  };
}