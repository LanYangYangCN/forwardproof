#!/usr/bin/env node
// 门禁④：变异测试 —— 故意把实现改坏，验证测试真的会红（而且红在该红的用例上）。
//
// 每条变异都写清楚：
//   file/find/replace  —— 变异点（铁律 159：find 必须在目标文件里**唯一**，否则会落到别的函数上）
//   why                —— 这条变异模拟的是什么缺陷
//   expect             —— 必须由哪一条用例失败来抓（铁律 129/139：断言必须因果上由该变异直接决定）
//
// 状态：
//   被杀   —— 测试失败且失败集合里含 expect 指定的用例
//   存活   —— 全部用例仍绿（说明断言没覆盖到这条缺陷）
//   指错   —— 测试红了，但 expect 指定的用例没红（变异点或 expect 选错了）
//   无效   —— 变异点在文件里找不到，或出现不止一次
//
// 另外对 scripts/check-rules-sync.mjs 做受控实验（铁律 136）：故意把规则表 / 探针 / README
// 改错，确认同步门禁真的会退出非 0，而不是永远打印「通过」。

import { readFileSync, writeFileSync, mkdirSync, mkdtempSync, cpSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(HERE, '..');

const MUTATIONS = [
  // ── src/cidr.mjs ─────────────────────────────────────────────
  {
    id: 'M001',
    file: 'src/cidr.mjs',
    find: "if (!/^(0|[1-9][0-9]{0,2})$/.test(p)) return null;",
    replace: "if (!/^[0-9]{1,3}$/.test(p)) return null;",
    why: 'IPv4 允许前导零（010.0.0.1 被当十进制接受）',
    expect: 'parseAddress：拒绝前导零（部分栈按八进制读，接受等于埋解析分歧）',
  },
  {
    id: 'M002',
    file: 'src/cidr.mjs',
    find: 'if (n > 255) return null;',
    replace: 'if (n > 256) return null;',
    why: 'IPv4 段值允许 256（越界地址不再被拒）',
    expect: 'parseAddress：越界与畸形一律拒绝',
  },
  {
    id: 'M003',
    file: 'src/cidr.mjs',
    find: 'if (foldMapped && (v6 >> 32n) === MAPPED_HIGH) {',
    replace: 'if (foldMapped && (v6 & 0xffffffffn) === MAPPED_HIGH) {',
    why: 'mapped 判定只看低 32 位（::ffff:10.0.0.1 不再折叠）',
    expect: 'parseAddress：IPv4-mapped IPv6 折叠回 IPv4（它们是同一个地址）',
  },
  {
    id: 'M004',
    file: 'src/cidr.mjs',
    find: 'const foldMapped = options.foldMapped !== false;',
    replace: 'const foldMapped = true;',
    why: 'foldMapped=false 选项被忽略',
    expect: 'parseAddress：foldMapped=false 时保留 IPv6 字面量',
  },
  {
    id: 'M005',
    file: 'src/cidr.mjs',
    find: 'if (total >= 8) return null;',
    replace: 'if (total > 8) return null;',
    why: '带 :: 的 IPv6 允许 8 段显式分组（1:2:3:4:5:6:7::8 被接受，:: 没省掉任何段）',
    expect: 'parseAddress：拒绝双 :: 与段数不足',
  },
  {
    id: 'M006',
    file: 'src/cidr.mjs',
    find: "const tail = hex.slice(bestStart + bestLen).join(':');",
    replace: "const tail = hex.slice(bestStart + bestLen - 1).join(':');",
    why: '零段压缩漏掉一个段（2001:db8::1 变成 2001:db8::0:1）',
    expect: 'formatIPv6：压缩最长的零段',
  },
  {
    id: 'M007',
    file: 'src/cidr.mjs',
    find: 'return close === -1 ? s : s.slice(1, close);',
    replace: 'return close === -1 ? s : s.slice(0, close);',
    why: '方括号 IPv6 剥端口时没去掉左括号',
    expect: 'stripPort：剥离端口，保留无端口原样',
  },
  {
    id: 'M008',
    file: 'src/cidr.mjs',
    find: "if (s.toLowerCase() === 'unknown') return true;",
    replace: "if (s === 'unknown') return true;",
    why: 'unknown 判定区分大小写（UNKNOWN 不再被识别为混淆标识）',
    expect: 'isObfuscated：RFC 7239 的 unknown 与下划线 token',
  },
  {
    id: 'M009',
    file: 'src/cidr.mjs',
    find: 'const base = addr.value & mask;',
    replace: 'const base = addr.value;',
    why: 'CIDR 基址不做掩码（10.1.2.3/8 不归一到 10.0.0.0/8）',
    expect: 'parseCidr：前缀与掩码',
  },
  {
    id: 'M010',
    file: 'src/cidr.mjs',
    find: "if (prefix > maxBits) return { ok: false, reason: 'prefix-out-of-range' };",
    replace: "if (prefix > maxBits + 1) return { ok: false, reason: 'prefix-out-of-range' };",
    why: '前缀上限放宽到 /33（越界前缀不再被拒）',
    expect: 'parseCidr：非法输入',
  },
  {
    id: 'M011',
    file: 'src/cidr.mjs',
    find: 'if (cidr.family !== addr.family) return false;',
    replace: 'if (cidr.family !== addr.family && false) return false;',
    why: '跨族包含判定被去掉（::/0 会覆盖 IPv4 地址）',
    expect: 'cidrContains：跨族一律不包含',
  },
  {
    id: 'M012',
    file: 'src/cidr.mjs',
    find: '    || cidrContains(CGNAT_V4, addr);',
    replace: '    || false;',
    why: 'isPrivate 漏掉 100.64/10（CGNAT 段被当成公网）',
    expect: 'classify：地址分类',
  },
  {
    id: 'M013',
    file: 'src/cidr.mjs',
    find: "if (!addr || !addr.ok) return null;",
    replace: "if (!addr || !addr.ok) return '0:invalid';",
    why: '非法地址的 addressKey 返回非 null 占位串',
    expect: 'addressKey：非法地址返回 null',
  },
  {
    id: 'M014',
    file: 'src/cidr.mjs',
    find: "return [24n, 16n, 8n, 0n].map((sh) => Number((value >> sh) & 0xffn)).join('.');",
    replace: "return [24n, 16n, 8n, 0n].map((sh) => Number((value >> sh) & 0xfffn)).join('.');",
    why: 'formatIPv4 掩码写成 0xfff（高位未截断）',
    expect: 'formatIPv4：与 parse 互为逆运算',
  },
  {
    id: 'M015',
    file: 'src/cidr.mjs',
    find: "if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);",
    replace: "if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1);",
    why: '方括号只剥左半边（[2001:db8::1] 解析失败）',
    expect: 'parseAddress：方括号包裹的 IPv6 被接受',
  },

  // ── src/reference.mjs ────────────────────────────────────────
  {
    id: 'M016',
    file: 'src/reference.mjs',
    find: "for (const part of v.split(',')) out.push(part.trim());",
    replace: "for (const part of v.split(',')) out.push(part);",
    why: 'splitChain 不修剪 OWS（"a, b" 的第二段带前导空格）',
    expect: 'splitChain：多个字段值按 RFC 9110 §5.3 逗号合并',
  },
  {
    id: 'M017',
    file: 'src/reference.mjs',
    find: 'for (let i = elements.length - 1; i >= 0; i -= 1) {',
    replace: 'for (let i = 0; i < elements.length; i += 1) {',
    why: 'chainFromPeer 不反转头条目（最右条目的顺序错位）',
    expect: 'chainFromPeer：头里条目反转（最右 = 离服务端最近）',
  },
  {
    id: 'M018',
    file: 'src/reference.mjs',
    find: 'if (cidrContains(c, addr)) return true;',
    replace: 'if (cidrContains(c, addr)) return false;',
    why: 'isTrusted 永远返回 false（信任集完全失效）',
    expect: 'resolveReference：对端可信 → 走进头里（标准行为）',
  },
  {
    id: 'M019',
    file: 'src/reference.mjs',
    find: '    if (!trustedHere) {\n      stopAt = i;\n      break;\n    }',
    replace: '    if (!trustedHere) {\n      stopAt = i;\n    }',
    why: '遇到不可信条目不 break（截断位置被后面更远的条目覆盖）',
    expect: 'resolveReference：多跳链走到第一个不被信任的地址',
  },
  {
    id: 'M020',
    file: 'src/reference.mjs',
    find: "const isAddress = chosen.element === null || chosen.element.kind === 'address';",
    replace: 'const isAddress = true;',
    why: 'identityIsAddress 恒为 true（非地址 token 被当成地址）',
    expect: 'resolveReference：非地址 token 原样成为身份，且 identityIsAddress=false',
  },
  {
    id: 'M021',
    file: 'src/reference.mjs',
    find: 'const addr = parseAddress(stripPort(trimmed));',
    replace: 'const addr = parseAddress(trimmed);',
    why: 'classifyElement 不剥端口（带端口条目被当成 token）',
    expect: 'classifyElement：三类条目',
  },
  {
    id: 'M022',
    file: 'src/reference.mjs',
    find: "if (el.kind === 'empty') continue;",
    replace: "if (el.kind === 'empty' && false) continue;",
    why: '空条目不再被丢弃（参与链行走）',
    expect: 'chainFromPeer：空条目丢弃，token 保留',
  },
  {
    id: 'M023',
    file: 'src/reference.mjs',
    find: "return { resolved: false, identity: null, reason: 'peer-unparseable', chain: elements, steps };",
    replace: "return { resolved: true, identity: 'nope', reason: 'peer-unparseable', chain: elements, steps };",
    why: '对端不可解析时仍返回 resolved=true',
    expect: 'resolveReference：对端不可解析 → resolved=false',
  },
  {
    id: 'M024',
    file: 'src/reference.mjs',
    find: "steps.push({ index: i, action: trustedHere ? 'skip' : 'stop', addr: cur.text, from: cur.from });",
    replace: "steps.push({ index: i, action: 'stop', addr: cur.text, from: cur.from });",
    why: 'steps 的 action 恒为 stop（行走决策记录错误）',
    expect: 'resolveReference：steps 记录每次行走决策',
  },

  // ── src/derive.mjs ───────────────────────────────────────────
  {
    id: 'M025',
    file: 'src/derive.mjs',
    find: 'if (k.toLowerCase() !== name) continue;',
    replace: 'if (k !== name) continue;',
    why: '头名匹配区分大小写（X-Forwarded-For 不再命中）',
    expect: 'headerValuesOf：大小写不敏感，支持数组',
  },
  {
    id: 'M026',
    file: 'src/derive.mjs',
    find: 'if (Array.isArray(v)) out.push(...v.map(String));',
    replace: 'if (Array.isArray(v)) out.push(String(v));',
    why: '多行头数组被拼成一个字符串（不再逐行展开）',
    expect: 'headerValuesOf：大小写不敏感，支持数组',
  },
  {
    id: 'M027',
    file: 'src/derive.mjs',
    find: "if (trust.mode === 'all') return [{ ok: true, family: 4, prefix: 0, base: 0n, mask: 0n, text: '0.0.0.0/0' }, { ok: true, family: 6, prefix: 0, base: 0n, mask: 0n, text: '::/0' }];",
    replace: "if (trust.mode === 'all') return [{ ok: true, family: 4, prefix: 0, base: 0n, mask: 0n, text: '0.0.0.0/0' }];",
    why: 'trust.mode=all 只展开 IPv4 通配，漏掉 ::/0',
    expect: 'trustedCidrsOf：四种模式',
  },
  {
    id: 'M028',
    file: 'src/derive.mjs',
    find: "const peerUsable = policy.peerMode === 'consult' && peerAddr.ok;",
    replace: 'const peerUsable = peerAddr.ok;',
    why: 'peerMode=ignore 仍把对端放进链',
    expect: 'derive：peerMode=ignore 时链不含对端',
  },
  {
    id: 'M029',
    file: 'src/derive.mjs',
    find: 'const ordered = policy.source.singlesOverride ? [...singles, ...lists] : [...lists, ...singles];',
    replace: 'const ordered = [...lists, ...singles];',
    why: 'singlesOverride 被忽略（单值头不再优先）',
    expect: 'derive：singlesOverride 让单值头优先于列表头',
  },
  {
    id: 'M030',
    file: 'src/derive.mjs',
    find: 'const idx = chain.length > 1 ? 1 : 0;',
    replace: 'const idx = 0;',
    why: 'strategy=rightmost 恒取 chain[0]（对端）',
    expect: 'derive：strategy=rightmost 取头里最右条目',
  },
  {
    id: 'M031',
    file: 'src/derive.mjs',
    find: 'const pick = chain[chain.length - 1];\n    const idx = chain.length - 1;',
    replace: 'const pick = chain[0];\n    const idx = 0;',
    why: 'strategy=leftmost 取了链首（对端）而不是最左条目',
    expect: 'derive：strategy=leftmost 取头里最左条目',
  },
  {
    id: 'M032',
    file: 'src/derive.mjs',
    find: "if (policy.parse.empty === 'stop') {\n        steps.push({ step: 'element', action: 'stopped', reason: 'empty' });",
    replace: "if (false) {\n        steps.push({ step: 'element', action: 'stopped', reason: 'empty' });",
    why: 'parse.empty=stop 在列表链上不生效（空条目被跳过）',
    expect: 'derive：parse.empty=stop 遇空条目即终止',
  },
  {
    id: 'M033',
    file: 'src/derive.mjs',
    find: "if (policy.parse.malformed === 'accept-raw') return finishDerived(policy, el.text, steps, 'raw', null, null, peerText);",
    replace: "if (false) return finishDerived(policy, el.text, steps, 'raw', null, null, peerText);",
    why: 'parse.malformed=accept-raw 不再原样当身份',
    expect: 'derive：parse.malformed=accept-raw 原样当身份',
  },
  {
    id: 'M034',
    file: 'src/derive.mjs',
    find: "const foldMapped = policy.parse.mapped !== 'literal';",
    replace: 'const foldMapped = true;',
    why: 'parse.mapped=literal 仍折叠 mapped 地址',
    expect: 'derive：parse.mapped=literal 不折叠 mapped 地址',
  },
  {
    id: 'M035',
    file: 'src/derive.mjs',
    find: "const keepPort = policy.parse.port === 'keep';",
    replace: 'const keepPort = false;',
    why: 'parse.port=keep 不生效（端口仍被剥掉）',
    expect: 'derive：parse.port=keep 保留端口在身份里',
  },
  {
    id: 'M036',
    file: 'src/derive.mjs',
    find: "else if (policy.parse.multiHeader === 'first') lines = values.length > 0 ? [values[0]] : [];",
    replace: "else if (policy.parse.multiHeader === 'first') lines = values.length > 0 ? [values[values.length - 1]] : [];",
    why: 'multiHeader=first 取成了最后一行',
    expect: 'derive：parse.multiHeader=first 只取第一行',
  },
  {
    id: 'M037',
    file: 'src/derive.mjs',
    find: "if (policy.parse.multiHeader === 'last') lines = values.length > 0 ? [values[values.length - 1]] : [];",
    replace: "if (policy.parse.multiHeader === 'last') lines = values.length > 0 ? [values[0]] : [];",
    why: 'multiHeader=last 取成了第一行',
    expect: 'derive：parse.multiHeader=last 只取最后一行',
  },
  {
    id: 'M038',
    file: 'src/derive.mjs',
    find: "return finishDerived(policy, el.text, steps, 'single', chosen.header, null, peerText);",
    replace: "return finishDerived(policy, el.text, steps, 'list', chosen.header, null, peerText);",
    why: '单值头路径把 via 标成 list（来源形态失真）',
    expect: 'derive：单值头直接决定身份',
  },
  {
    id: 'M039',
    file: 'src/derive.mjs',
    find: "if (policy.derivedClientPrivate === 'reject' && addr.ok && isPrivate(addr)) {",
    replace: "if (policy.derivedClientPrivate === 'reject' && addr.ok && isPrivate(addr) && false) {",
    why: 'derivedClientPrivate=reject 不生效（私网身份被接受）',
    expect: 'derive：derivedClientPrivate=reject 时私网身份被拒并回落',
  },
  {
    id: 'M040',
    file: 'src/derive.mjs',
    find: 'const trustedHere = countMode ? i < policy.trust.count : isTrusted(cur.addr, trusted);',
    replace: 'const trustedHere = countMode ? i < policy.trust.count - 1 : isTrusted(cur.addr, trusted);',
    why: 'trust.mode=count 跳数少算一跳（i < count-1）',
    expect: 'derive：trust.mode=count 按跳数信任',
  },
  {
    id: 'M041',
    file: 'src/derive.mjs',
    find: "return { resolved: true, identity: rawHeader, steps, fallback: 'literal-header', reason, chainIndex: null, nonAddressFallback: rawHeader !== null };",
    replace: "return { resolved: true, identity: peerText, steps, fallback: 'literal-header', reason, chainIndex: null, nonAddressFallback: rawHeader !== null };",
    why: 'fallback=literal-header 返回对端地址而不是原始头串',
    expect: 'derive：fallback=literal-header 把原始头串当身份',
  },
  {
    id: 'M042',
    file: 'src/derive.mjs',
    find: "return { resolved: true, identity: peerText, steps, fallback: 'peer', reason, chainIndex: null };",
    replace: "return { resolved: true, identity: peerText, steps, fallback: 'peer-mutated', reason, chainIndex: null };",
    why: '兜底 peer 的 fallback 标签写错',
    expect: 'derive：无来源头 → 兜底 peer',
  },
  {
    id: 'M043',
    file: 'src/derive.mjs',
    find: "return { resolved: false, identity: null, steps, fallback: 'none', reason, chainIndex: null };",
    replace: "return { resolved: true, identity: null, steps, fallback: 'none', reason, chainIndex: null };",
    why: 'fallback=none 仍报告 resolved=true（调用方误以为派生成功）',
    expect: 'derive：fallback=none 且无来源头 → resolved=false',
  },
  {
    id: 'M044',
    file: 'src/derive.mjs',
    find: 'return { resolved: true, identity, steps, via, chainIndex, ...(header ? { header } : {}) };',
    replace: 'return { resolved: true, identity, steps, via, chainIndex: null, ...(header ? { header } : {}) };',
    why: '派生成功时 chainIndex 恒为 null（无法核对停在链上哪一项）',
    expect: 'derive：标准算法 —— 对端可信则走进头里',
  },

  // ── src/proof.mjs ────────────────────────────────────────────
  {
    id: 'M045',
    file: 'src/proof.mjs',
    find: "if (policy.peerMode === 'ignore') {\n    anchor = 'unsound';",
    replace: "if (policy.peerMode === 'ignore') {\n    anchor = 'sound';",
    why: 'peerMode=ignore 被证明层判成 sound',
    expect: 'provePolicy：A1 锚定 —— peerMode=ignore 不成立',
  },
  {
    id: 'M046',
    file: 'src/proof.mjs',
    find: "if (policy.strategy === 'rightmost') {\n    // 取头串最右条目。",
    replace: "if (policy.strategy === 'rightmost' && false) {\n    // 取头串最右条目。",
    why: 'strategy=rightmost 被证明层判成 sound',
    expect: 'provePolicy：A2 行走 —— rightmost 也不成立（攻击者可写最右条目）',
  },
  {
    id: 'M047',
    file: 'src/proof.mjs',
    find: 'const wide = trust.cidrs.filter((c) => c.ok && c.prefix !== c.bits);',
    replace: 'const wide = trust.cidrs.filter((c) => c.ok && c.prefix !== c.bits && false);',
    why: '范围条目不再被判 unsound（信任集太宽被放过）',
    expect: 'provePolicy：T1 信任集 —— 只有主机条目才成立',
  },
  {
    id: 'M048',
    file: 'src/proof.mjs',
    find: "if (trust.mode === 'all') {\n    trustObligation = 'unsound';",
    replace: "if (trust.mode === 'all') {\n    trustObligation = 'sound';",
    why: 'trust.mode=all 被证明层判成 sound',
    expect: 'provePolicy：T1 信任集 —— trust.mode=all 不成立',
  },
  {
    id: 'M049',
    file: 'src/proof.mjs',
    find: "      trustObligation = 'unsound';\n      add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, `trust.count=${trust.count}（≥8）：等价于信任全部，链上条目会被一路跳过`);",
    replace: "      trustObligation = 'sound';\n      add('T1-TRUST-SET', '信任集只包含真正的代理地址', trustObligation, `trust.count=${trust.count}（≥8）：等价于信任全部，链上条目会被一路跳过`);",
    why: 'count ≥ 8 的分支被写成 sound（跳数无界被放过）',
    expect: 'provePolicy：T1 信任集 —— count 模式一律不成立',
  },
  {
    id: 'M050',
    file: 'src/proof.mjs',
    find: "} else if (policy.source.singlesOverride && singles.length > 0) {\n    source = 'unsound';",
    replace: "} else if (policy.source.singlesOverride && singles.length > 0) {\n    source = 'sound';",
    why: 'singlesOverride=true 被证明层判成 sound',
    expect: 'provePolicy：S1 来源 —— singlesOverride 不成立',
  },
  {
    id: 'M051',
    file: 'src/proof.mjs',
    find: "} else if (singles.length > 0 && lists.length > 0) {\n    source = 'unproven';",
    replace: "} else if (singles.length > 0 && lists.length > 0) {\n    source = 'sound';",
    why: '列表头 + 单值头回退被证明层判成 sound（应未决）',
    expect: 'provePolicy：S1 来源 —— 列表头 + 单值头回退 → 未决（拓扑相关）',
  },
  {
    id: 'M052',
    file: 'src/proof.mjs',
    find: "if (policy.parse.malformed === 'skip') bad.push('malformed=skip（越过非法条目继续往左，采纳攻击者预置的条目）');",
    replace: "if (false) bad.push('malformed=skip（越过非法条目继续往左，采纳攻击者预置的条目）');",
    why: 'malformed=skip 不再被判 unsound',
    expect: 'provePolicy：P1 解析 —— 可归因的三项不成立',
  },
  {
    id: 'M053',
    file: 'src/proof.mjs',
    find: "if (policy.fallback === 'none') {\n    fallback = 'unsound';",
    replace: "if (policy.fallback === 'none') {\n    fallback = 'sound';",
    why: 'fallback=none 被证明层判成 sound',
    expect: 'provePolicy：F1 兜底 —— none 与 literal-header 不成立',
  },
  {
    id: 'M054',
    file: 'src/proof.mjs',
    find: "'warning', 'derivedClientPrivate=allow：派生身份允许是私网 / 回环段",
    replace: "'error', 'derivedClientPrivate=allow：派生身份允许是私网 / 回环段",
    why: 'X1 的 warning 被写成 error（提示升级成会改变结论的严重度）',
    expect: 'provePolicy：X1 私网派生身份 —— reject 成立，allow 是 warning',
  },
  {
    id: 'M055',
    file: 'src/proof.mjs',
    find: "  for (const [key, value] of Object.entries(policy.parse)) {\n    if (value !== 'opaque') continue;\n    opaque.push(`parse.${key}`);",
    replace: "  for (const [key, value] of Object.entries(policy.parse)) {\n    if (value !== 'opaque') continue;\n    if (key !== 'malformed') continue;\n    opaque.push(`parse.${key}`);",
    why: 'OPAQUE 义务只扫 parse.malformed（parse.port 等被漏判）',
    expect: 'provePolicy：嵌套 dial parse.port=opaque 也产生 OPAQUE 义务且整体未决',
  },
  {
    id: 'M056',
    file: 'src/proof.mjs',
    find: "  let status = 'sound';\n  if (obligations.some((o) => o.status === 'unsound')) status = 'unsound';\n  else if (obligations.some((o) => o.status === 'unproven')) status = 'unproven';",
    replace: "  let status = 'sound';\n  if (obligations.some((o) => o.status === 'unproven')) status = 'unproven';\n  else if (obligations.some((o) => o.status === 'unsound')) status = 'unsound';",
    why: '证明状态优先级反转（unproven 压过 unsound）',
    expect: 'provePolicy：unsound 优先于 unproven',
  },
  {
    id: 'M057',
    file: 'src/proof.mjs',
    find: "if (policy.strategy === 'leftmost' || policy.strategy === 'leftmost-untrusted') {",
    replace: "if ((policy.strategy === 'leftmost' || policy.strategy === 'leftmost-untrusted') && false) {",
    why: 'leftmost 系列被证明层判成 sound',
    expect: 'provePolicy：A2 行走 —— leftmost 系列不成立',
  },
  {
    id: 'M058',
    file: 'src/proof.mjs',
    find: "  for (const [key, value] of Object.entries(policy)) {\n    if (value === 'opaque') {\n      opaque.push(key);",
    replace: "  for (const [key, value] of Object.entries(policy)) {\n    if (value === 'opaque') {\n      continue;",
    why: '顶层 opaque dial 不再产生 OPAQUE 义务',
    expect: 'provePolicy：opaque dial 产生 OPAQUE 义务且整体未决',
  },

  // ── src/witness.mjs ──────────────────────────────────────────
  {
    id: 'M059',
    file: 'src/witness.mjs',
    find: "else if (dial === 'strategy') { c.strategy = 'rightmost-untrusted'; }",
    replace: "else if (dial === 'strategy') { c.strategy = 'leftmost'; }",
    why: 'resetDial 把 strategy 重置成 leftmost（受控实验的对照臂选错）',
    expect: 'resetDial：把单个 dial 改回默认值',
  },
  {
    id: 'M060',
    file: 'src/witness.mjs',
    find: "c.parse[dial.slice(6)] = { malformed: 'stop', mapped: 'fold', port: 'strip', multiHeader: 'join', empty: 'skip' }[dial.slice(6)];",
    replace: "c.parse[dial.slice(6)] = { malformed: 'stop', mapped: 'fold', port: 'strip', multiHeader: 'join', empty: 'stop' }[dial.slice(6)];",
    why: 'resetDial 把 parse.empty 的默认值写成 stop',
    expect: 'resetDial：parse.* 恢复对应默认值',
  },
  {
    id: 'M061',
    file: 'src/witness.mjs',
    find: "  c.trust.cidrs = c.trust.mode === 'list'\n    ? c.trust.list.map((t) => parseCidr(t)).filter((x) => x.ok)\n    : c.trust.mode === 'all' ? [parseCidr('0.0.0.0/0'), parseCidr('::/0')] : [];",
    replace: '  c.trust.cidrs = policy.trust.cidrs ?? [];',
    why: 'resetDial 不重建 trust.cidrs（重置后仍用旧信任集）',
    expect: 'resetDial：重建 trust.cidrs（否则重置后仍用旧信任集）',
  },
  {
    id: 'M062',
    file: 'src/witness.mjs',
    find: "case 'strategy': return p.strategy !== 'rightmost-untrusted';",
    replace: "case 'strategy': return p.strategy === 'leftmost';",
    why: 'isDeviant 只把 leftmost 当偏离（strategy=rightmost 不算偏离）',
    expect: '专用探针：FP103 在 {"strategy":"rightmost"} 下被单独触发',
  },
  {
    id: 'M063',
    file: 'src/witness.mjs',
    find: "case 'trust.list': return p.trust.list.length > 0;",
    replace: "case 'trust.list': return false;",
    why: 'isDeviant 认为 trust.list 永远不偏离默认（非空信任集不算偏离）',
    expect: 'isDeviant：识别每个 dial 是否偏离默认',
  },
  {
    id: 'M064',
    file: 'src/witness.mjs',
    find: 'if (isDeviant(p, d)) p = resetDial(p, d);',
    replace: 'if (isDeviant(p, d) && false) p = resetDial(p, d);',
    why: 'isolateDial 不再归零其他偏离项（隔离形同虚设）',
    expect: 'isolateDial：把目标 dial 以外的偏离项全部归零',
  },
  {
    id: 'M065',
    file: 'src/witness.mjs',
    find: "return isPrivate(a) || classify(a) === 'loopback';",
    replace: 'return isPrivate(a);',
    why: 'checkPrivate 漏掉回环段（127.0.0.1 不再算私网身份）',
    expect: '专用探针：FP142 在 {"derivedClientPrivate":"allow"} 下被单独触发',
  },
  {
    id: 'M066',
    file: 'src/witness.mjs',
    find: "if (ri !== null && pi === ri) return { holds: true, direction: 'normalization', refIdentity: ref.identity };",
    replace: 'if (ri !== null && pi === ri) return { holds: false };',
    why: '同位置不同写法（normalization）不再算分歧',
    expect: '专用探针：FP132 在 {"parse":{"mapped":"literal"}} 下被单独触发',
  },
  {
    id: 'M067',
    file: 'src/witness.mjs',
    find: "if (pi === null) return { holds: true, direction: 'conservative', refIdentity: ref.identity };",
    replace: 'if (pi === null) return { holds: false };',
    why: '策略走兜底（更保守）不再算分歧',
    expect: '专用探针：FP143 在 {"parse":{"empty":"stop"}} 下被单独触发',
  },
  {
    id: 'M068',
    file: 'src/witness.mjs',
    find: "if (holds(mode, policy, sc) && !holds(mode, resetDial(policy, dial), sc)) return 'controlled';",
    replace: "if (holds(mode, policy, sc)) return 'controlled';",
    why: '必要性归因不做对照臂（被遮蔽的 dial 被误标成 controlled）',
    expect: '归因：被其他 dial 遮蔽时 → necessity=masked，且复现信息按隔离后策略计算',
  },
  {
    id: 'M069',
    file: 'src/witness.mjs',
    find: "if (unconditional) return holds(mode, policy, sc) ? 'unconditional' : null;",
    replace: "if (unconditional) return holds(mode, policy, sc) ? 'controlled' : null;",
    why: '无法回默认的 dial 被冒充成 controlled（假装做了受控实验）',
    expect: '归因：derivedClientPrivate 是默认值 → necessity=unconditional（无法回默认）',
  },
  {
    id: 'M070',
    file: 'src/witness.mjs',
    find: "P('FP101', 'trust.mode', 'forged', () => policy.trust.mode === 'all'",
    replace: "P('FP101', 'trust.mode', 'forged', () => policy.trust.mode === 'all' && false",
    why: 'FP101 探针永不触发（trust-all 漏报）',
    expect: '专用探针：FP101 在 {"trust":{"mode":"all"}} 下被单独触发',
  },
  {
    id: 'M071',
    file: 'src/witness.mjs',
    find: 'const c = trust.map(parseCidr).find((x) => x.ok && x.prefix > 0 && x.prefix < x.bits && pred(classify(parseAddress(formatCidrSample(x)))));',
    replace: "const c = trust.map(parseCidr).find((x) => x.ok && x.prefix > 0 && x.prefix < x.bits && pred('public'));",
    why: '范围条目的分类恒按 public（回环段 / 保留段被误记成 FP110）',
    expect: '专用探针：FP112 在 {"trust":{"mode":"list","list":["127.0.0.0/8"]}} 下被单独触发',
  },
  {
    id: 'M072',
    file: 'src/witness.mjs',
    find: "P('FP122', 'source.headers', 'forged', () => (lists.length > 0 && singles.length > 0 && !policy.source.singlesOverride)",
    replace: "P('FP122', 'source.headers', 'forged', () => (lists.length > 0 && singles.length > 0 && policy.source.singlesOverride)",
    why: 'FP122 探针条件取反（只在 singlesOverride 时触发，归因错位）',
    expect: '规则表：所有 forge 码在触发时都有对应形态的见证',
  },
  {
    id: 'M073',
    file: 'src/witness.mjs',
    find: "    const kind = mode === 'forged' ? 'forged'\n      : mode === 'nonAddress' ? 'non-address-identity'\n        : mode === 'private' ? 'private-identity'\n          : 'unusable-identity';",
    replace: "    const kind = mode === 'forged' ? 'forged'\n      : mode === 'nonAddress' ? 'non-address-identity'\n        : mode === 'private' ? 'private-identity'\n          : 'non-address-identity';",
    why: 'unusable-identity 被误标成 non-address-identity',
    expect: '见证：FP140 是 unusable-identity（身份为空，不是伪造）',
  },

  // ── src/audit.mjs ────────────────────────────────────────────
  {
    id: 'M074',
    file: 'src/audit.mjs',
    find: 'if (cur && cur.priority >= priority) return;',
    replace: 'if (cur && cur.priority <= priority) return;',
    why: '去重优先级反转（结构证明的说明压过带复现构造的见证）',
    expect: 'audit：带见证的发现必须有 witness 子对象',
  },
  {
    id: 'M075',
    file: 'src/audit.mjs',
    find: 'findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));',
    replace: 'findings.sort((a, b) => (RULE_ORDER.get(b.code) ?? 999) - (RULE_ORDER.get(a.code) ?? 999));',
    why: '发现按规则表逆序排列（可稳定 diff 的契约破坏）',
    expect: 'audit：发现按规则表顺序排列（可稳定 diff）',
  },
  {
    id: 'M076',
    file: 'src/audit.mjs',
    find: "if (o.status === 'unsound' && !allowed.some((c) => witnessCodes.has(c))) {",
    replace: 'if (false) {',
    why: '结构证明 unsound 但零见证时不再报矛盾（FP151 漏判）',
    expect: 'crossCheck：结构证明 unsound 但零见证 → 报矛盾',
  },
  {
    id: 'M077',
    file: 'src/audit.mjs',
    find: 'if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {',
    replace: 'if (false) {',
    why: '规则码要求的见证形态不符时不再报矛盾',
    expect: 'crossCheck：规则码要求特定证据形态，形态不符 → 报矛盾',
  },
  {
    id: 'M078',
    file: 'src/audit.mjs',
    find: "if (forgedCodes.size > 0 && proof.status === 'sound') {",
    replace: 'if (false) {',
    why: '有 forged 见证但证明说 sound 时不再报矛盾',
    expect: 'crossCheck：有 forged 见证但证明说 sound → 报矛盾',
  },
  {
    id: 'M079',
    file: 'src/audit.mjs',
    find: 'const opaque = opaqueDials(policy);',
    replace: 'const opaque = [];',
    why: 'opaqueDials 不再写进审计结果（opaque 段与 FP150 丢失）',
    expect: 'audit：opaque → unproven（不冒充 sound）',
  },
  {
    id: 'M080',
    file: 'src/audit.mjs',
    find: 'verdict: verdictFromFindings(findings),',
    replace: 'verdict: VERDICTS.SOUND,',
    why: '审计结论恒为 sound（不按发现汇总）',
    expect: 'audit：可伪造策略 → forgeable',
  },

  // ── src/verdict.mjs ──────────────────────────────────────────
  {
    id: 'M081',
    file: 'src/verdict.mjs',
    find: "if (severity === 'critical' || severity === 'error') return VERDICTS.FORGEABLE;",
    replace: "if (severity === 'critical' || severity === 'error' || severity === 'warning') return VERDICTS.FORGEABLE;",
    why: 'warning 被当成会改变结论的严重度',
    expect: 'audit：warning 不改变结论（可用性问题不冒充可伪造）',
  },
  {
    id: 'M082',
    file: 'src/verdict.mjs',
    find: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;',
    replace: 'if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.SOUND;',
    why: 'unproven 的退出码折成 0（不冒充 sound 的约定被破坏）',
    expect: 'run：opaque 策略 → 退出码 3（不冒充 0）',
  },
  {
    id: 'M083',
    file: 'src/verdict.mjs',
    find: 'if (forged) return VERDICTS.FORGEABLE;\n  if (unproven) return VERDICTS.UNPROVEN;',
    replace: 'if (unproven) return VERDICTS.UNPROVEN;\n  if (forged) return VERDICTS.FORGEABLE;',
    why: '结论优先级反转（unproven 压过已证实的 forgeable）',
    expect: 'verdictFromFindings：forgeable 优先于 unproven 与 sound',
  },
  {
    id: 'M084',
    file: 'src/verdict.mjs',
    find: "if (statuses.includes('unsound')) return 'unsound';\n  if (statuses.includes('unproven')) return 'unproven';",
    replace: "if (statuses.includes('unproven')) return 'unproven';\n  if (statuses.includes('unsound')) return 'unsound';",
    why: '证明状态合并优先级反转（unproven 压过 unsound）',
    expect: 'combineProofStatuses：unsound 优先于 unproven 与 sound',
  },

  // ── src/rules.mjs ────────────────────────────────────────────
  {
    id: 'M085',
    file: 'src/rules.mjs',
    find: 'if (!rule) throw new Error(`未登记的规则码：${code}`);',
    replace: 'if (!rule) return null;',
    why: '未登记的规则码静默返回 null 而不是抛错',
    expect: 'finding：未登记的规则码直接抛错（不复用 FP 命名空间）',
  },
  {
    id: 'M086',
    file: 'src/rules.mjs',
    find: "RULES.filter((r) => r.forge && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),",
    replace: "RULES.filter((r) => r.forge && r.severity === 'critical').map((r) => r.code),",
    why: 'FORGE_CODES 漏掉 error 级 forge 码（FP103 / FP112 / FP114 / FP115 / FP136）',
    expect: '规则表：FORGE_CODES 恰好是 forge 且会改变结论的规则码',
  },
  {
    id: 'M087',
    file: 'src/rules.mjs',
    find: "return {\n    code,\n    layer: rule.layer,\n    severity: rule.severity,\n    title: rule.title,",
    replace: "return {\n    code,\n    layer: 'meta',\n    severity: rule.severity,\n    title: rule.title,",
    why: 'finding 的 layer 不取自规则表（层级归属失真）',
    expect: 'finding：返回对象字段与规则表一致（code / layer / severity / title）',
  },
  {
    id: 'M088',
    file: 'src/rules.mjs',
    find: "export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];",
    replace: "export const SEVERITIES = ['critical', 'error', 'warning'];",
    why: 'SEVERITIES 漏掉 unproven（规则表里出现但不在合法严重度表）',
    expect: 'index：SEVERITIES 覆盖规则表里出现的每一种严重度，DECIDING_SEVERITIES 是它的子集',
  },

  // ── src/policy.mjs ───────────────────────────────────────────
  {
    id: 'M089',
    file: 'src/policy.mjs',
    find: 'if (raw.schema !== SCHEMA) {',
    replace: 'if (false) {',
    why: 'schema 不符不再被拒（静默接受未知 schema）',
    expect: 'validatePolicy：schema 不符一律拒绝（不静默回落）',
  },
  {
    id: 'M090',
    file: 'src/policy.mjs',
    find: 'if (!allowed.includes(k)) throw new PolicyError(`${where} 里不认识的字段：${k}`);',
    replace: 'if (false) throw new PolicyError(`${where} 里不认识的字段：${k}`);',
    why: '未知字段被静默忽略（拼错的 dial 变成「没设置」）',
    expect: 'validatePolicy：未知字段拒绝（含顶层与嵌套）',
  },
  {
    id: 'M091',
    file: 'src/policy.mjs',
    find: "if (typeof value !== 'string' || !allowed.includes(value)) {",
    replace: "if (typeof value !== 'string') {",
    why: '枚举值不做白名单校验（nope 也能通过）',
    expect: 'validatePolicy：枚举值非法一律拒绝',
  },
  {
    id: 'M092',
    file: 'src/policy.mjs',
    find: "if (raw === undefined) return { mode: 'list', list: [], count: 0, cidrs: [] };",
    replace: "if (raw === undefined) return { mode: 'list', list: [], count: 0 };",
    why: '省略 trust 字段时缺 cidrs（证明层读 trust.cidrs.filter 直接崩）',
    expect: 'validatePolicy：省略 trust 字段时也带 cidrs 数组（回归：曾让 provePolicy 崩溃）',
  },
  {
    id: 'M093',
    file: 'src/policy.mjs',
    find: "  for (const [key, value] of Object.entries(policy.parse)) {\n    if (value === 'opaque') out.push(`parse.${key}`);\n  }",
    replace: "  for (const [key, value] of Object.entries(policy.parse)) {\n    if (value === 'opaque' && key === 'malformed') out.push(`parse.${key}`);\n  }",
    why: 'opaqueDials 只扫 parse.malformed（其余四个 dial 的 opaque 漏判）',
    expect: 'validatePolicy：opaqueDials 覆盖 parse 下全部五个 dial（不只 malformed）',
  },
  {
    id: 'M094',
    file: 'src/policy.mjs',
    find: "if (mode === 'count' && countRaw === 0) {",
    replace: 'if (false) {',
    why: 'mode=count 且 count=0 被接受（与 mode=none 语义重复）',
    expect: 'validatePolicy：mode=count 且 count=0 被拒（与 mode=none 重复）',
  },
  {
    id: 'M095',
    file: 'src/policy.mjs',
    find: 'if (list.includes(c.text)) continue; // 归一后去重，避免同一段写两遍影响计数',
    replace: 'if (list.includes(c.text) && false) continue; // 归一后去重，避免同一段写两遍影响计数',
    why: 'trust.list 掩码后不去重（同一段写两遍影响计数）',
    expect: 'validatePolicy：trust.list 按掩码后形式去重',
  },
  {
    id: 'M096',
    file: 'src/policy.mjs',
    find: 'const lower = h.toLowerCase();',
    replace: 'const lower = h;',
    why: 'source.headers 不做大小写归一（X-Forwarded-For 被当成未知头）',
    expect: 'validatePolicy：source.headers 大小写归一',
  },
  {
    id: 'M097',
    file: 'src/policy.mjs',
    find: 'if (headers.includes(lower)) throw new PolicyError(`source.headers 里 ${lower} 出现了两次`);',
    replace: 'if (false) throw new PolicyError(`source.headers 里 ${lower} 出现了两次`);',
    why: '重复的来源头不再被拒',
    expect: 'validatePolicy：source.headers 必须是已知转发头',
  },
  {
    id: 'M098',
    file: 'src/policy.mjs',
    find: 'if (!Number.isInteger(countRaw) || countRaw < 0) {',
    replace: 'if (!Number.isInteger(countRaw)) {',
    why: 'trust.count 允许负数',
    expect: 'validatePolicy：trust.count 必须是非负整数',
  },
  {
    id: 'M099',
    file: 'src/policy.mjs',
    find: "if (raw.singlesOverride !== undefined && typeof raw.singlesOverride !== 'boolean') {",
    replace: 'if (false) {',
    why: 'singlesOverride 不做布尔校验（"yes" 被当成 true）',
    expect: 'validatePolicy：singlesOverride 必须是布尔值',
  },
  {
    id: 'M100',
    file: 'src/policy.mjs',
    find: "if (typeof name !== 'string' || name.length === 0) throw new PolicyError('name 必须是非空字符串');",
    replace: "if (typeof name !== 'string') throw new PolicyError('name 必须是非空字符串');",
    why: '空字符串 name 被接受',
    expect: 'validatePolicy：name 必须是非空字符串',
  },
  {
    id: 'M101',
    file: 'src/policy.mjs',
    find: "'x-real-ip': 'single',",
    replace: "'x-real-ip': 'list',",
    why: '单值头 x-real-ip 被分类成列表头（来源层判据全部失真）',
    expect: 'HEADER_KINDS：列表头与单值头分类正确',
  },

  // ── src/report.mjs ───────────────────────────────────────────
  {
    id: 'M102',
    file: 'src/report.mjs',
    find: '  const exit = result.verdict === VERDICTS.SOUND ? EXIT_CODES.SOUND\n    : result.verdict === VERDICTS.FORGEABLE ? EXIT_CODES.FORGEABLE : EXIT_CODES.UNPROVEN;',
    replace: '  const exit = result.verdict === VERDICTS.SOUND ? EXIT_CODES.SOUND\n    : result.verdict === VERDICTS.FORGEABLE ? EXIT_CODES.FORGEABLE : EXIT_CODES.SOUND;',
    why: 'unproven 报告的末行退出码写成 0（屏幕上说的与真实退出码不一致）',
    expect: 'renderText：末行退出码与结论一致（sound=0 / forgeable=1 / unproven=3）',
  },
  {
    id: 'M103',
    file: 'src/report.mjs',
    find: "L.push(`── 提示（${hints.length}）· 不改变结论，仅供排查 ${'─'.repeat(16)}`);",
    replace: "L.push(`── 提示（${hints.length}）· 仅供排查 ${'─'.repeat(16)}`);",
    why: '提示分组不再标注「不改变结论」（三态折叠语义丢失）',
    expect: 'renderText：三态折叠 —— 提示单独分组且标注不改变结论',
  },
  {
    id: 'M104',
    file: 'src/report.mjs',
    find: "L.push('未发现任何可被攻击者利用的构造。');",
    replace: "L.push('未发现问题。');",
    why: '健全策略的结论句丢失（屏幕不再明确说「未发现」）',
    expect: 'renderText：健全策略明确说「未发现」',
  },
  {
    id: 'M105',
    file: 'src/report.mjs',
    find: '    exitCode: result.verdict === VERDICTS.SOUND ? EXIT_CODES.SOUND\n      : result.verdict === VERDICTS.FORGEABLE ? EXIT_CODES.FORGEABLE : EXIT_CODES.UNPROVEN,',
    replace: '    exitCode: 0,',
    why: 'JSON 报告的 exitCode 恒为 0（机器可读字段与结论不一致）',
    expect: 'run：json 格式可被 JSON.parse 且含退出码字段',
  },
  {
    id: 'M106',
    file: 'src/report.mjs',
    find: "L.push('无。');",
    replace: "L.push('（无发现）');",
    why: 'Markdown 报告的空发现说明被改名',
    expect: 'renderMarkdown：findings 为空时说明「无」',
  },
  {
    id: 'M107',
    file: 'src/report.mjs',
    find: "  if (format === 'json') return renderJson(result);\n  if (format === 'markdown' || format === 'md') return renderMarkdown(result);\n  return renderText(result, options);",
    replace: "  if (format === 'json') return renderJson(result);\n  if (format === 'markdown' || format === 'md') return renderMarkdown(result);\n  return renderJson(result);",
    why: '未知格式不再回落 text（而是回落 json）',
    expect: 'render：未知格式回落 text',
  },
  {
    id: 'M108',
    file: 'src/report.mjs',
    find: 'L.push(`**结论：${result.verdict}**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);',
    replace: 'L.push(`**结论：sound**（结构证明 ${result.proof.status}，见证 ${result.witnesses.length} 条，发现 ${result.findings.length} 条）`);',
    why: 'Markdown 报告的结论写死成 sound（与 json / text 不一致）',
    expect: 'run：markdown 与 json 的结论一致（同一份输入）',
  },

  // ── src/cli.mjs ──────────────────────────────────────────────
  {
    id: 'M109',
    file: 'src/cli.mjs',
    find: "const v = a === '--format' ? argv[i + 1] : a.slice('--format='.length);",
    replace: 'const v = argv[i + 1];',
    why: '--format=json 的内联写法不再被支持',
    expect: 'parseArgs：--format 两种写法都支持',
  },
  {
    id: 'M110',
    file: 'src/cli.mjs',
    find: "if (!['text', 'json', 'markdown', 'md'].includes(v)) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);",
    replace: "if (false) throw new UsageError(`--format 不支持 ${JSON.stringify(v)}`);",
    why: '非法 --format 不再报用法错误（静默回落 text）',
    expect: 'parseArgs：非法 --format 报用法错误',
  },
  {
    id: 'M111',
    file: 'src/cli.mjs',
    find: "} else if (a.startsWith('-')) {\n      throw new UsageError(`不认识的选项：${a}`);",
    replace: "} else if (a.startsWith('-')) {\n      rest.push(a);",
    why: '未知选项被当成位置参数吞掉',
    expect: 'parseArgs：未知选项报用法错误',
  },
  {
    id: 'M112',
    file: 'src/cli.mjs',
    find: "if (a === '--help' || a === '-h') out.help = true;",
    replace: "if (a === '--help') out.help = true;",
    why: '-h 短选项不再被识别为 help',
    expect: 'parseArgs：--help / --version',
  },
  {
    id: 'M113',
    file: 'src/cli.mjs',
    find: 'if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.USAGE };',
    replace: 'if (args.command === null) return { stdout: USAGE, exitCode: EXIT_CODES.SOUND };',
    why: '无参数时退出码从 2 变成 0（用法错误被当成成功）',
    expect: 'run：无参数 → 打印用法且退出码 2',
  },
  {
    id: 'M114',
    file: 'src/cli.mjs',
    find: 'return { stdout: `结论：${result.verdict}\\n退出码：${code}`, exitCode: code };',
    replace: "return { stdout: '', exitCode: code };",
    why: '--quiet 什么都不打印（调用方拿不到结论）',
    expect: 'run：--quiet 仍打印结论（不能什么都不说）',
  },
  {
    id: 'M115',
    file: 'src/cli.mjs',
    find: 'return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: exitCodeForVerdict(result.verdict) };',
    replace: 'return { stdout: render(result, args.format, { verbose: args.verbose }), exitCode: EXIT_CODES.SOUND };',
    why: 'audit 的退出码恒为 0（可伪造策略被当成通过）',
    expect: 'run：可伪造策略 → 退出码 1',
  },
  {
    id: 'M116',
    file: 'src/cli.mjs',
    find: 'const rule = RULES_BY_CODE.get(args.code.toUpperCase());',
    replace: 'const rule = RULES_BY_CODE.get(args.code);',
    why: 'explain 不再把规则码转大写（小写码识别失败）',
    expect: 'run：explain 小写码也能识别',
  },
  {
    id: 'M117',
    file: 'src/cli.mjs',
    find: 'if (!rule) throw new UsageError(`未登记的规则码：${args.code}（可用 forwardproof rules 查看全部）`);',
    replace: "if (!rule) return { stdout: '', exitCode: EXIT_CODES.USAGE };",
    why: 'explain 未知码不再报用法错误（静默退出 2）',
    expect: 'run：explain 未知码 → UsageError',
  },
  {
    id: 'M118',
    file: 'src/cli.mjs',
    find: 'throw new PolicyError(`策略文件不是合法 JSON：${e.message}`);',
    replace: 'throw new UsageError(`策略文件不是合法 JSON：${e.message}`);',
    why: 'JSON 语法错误被归成 UsageError 而不是 PolicyError',
    expect: 'run：JSON 语法错误 → PolicyError',
  },
  {
    id: 'M119',
    file: 'src/cli.mjs',
    find: 'throw new UsageError(`读不到策略文件 ${path}：${e.message}`);',
    replace: 'throw new PolicyError(`读不到策略文件 ${path}：${e.message}`);',
    why: '文件不存在被归成 PolicyError 而不是 UsageError',
    expect: 'run：文件不存在 → UsageError',
  },
  {
    id: 'M120',
    file: 'src/cli.mjs',
    find: 'L.push(`共 ${rules.length} 条规则码。`);',
    replace: 'L.push(`共 ${rules.length} 条。`);',
    why: '规则总表末行丢失「规则码」单位（输出契约破坏）',
    expect: 'run：rules 列出全部规则码',
  },
  {
    id: 'M121',
    file: 'src/cli.mjs',
    find: "    '判据：',",
    replace: "    '依据：',",
    why: 'explain 输出的「判据：」小节被改名',
    expect: 'run：explain 解释单条规则码',
  },
  {
    id: 'M122',
    file: 'src/cli.mjs',
    find: 'if (args.version) return { stdout: `forwardproof ${VERSION}`, exitCode: EXIT_CODES.SOUND };',
    replace: 'if (args.version) return { stdout: VERSION, exitCode: EXIT_CODES.SOUND };',
    why: '--version 只打印版本号，丢了程序名（输出契约破坏）',
    expect: 'run：--version → 版本号',
  },

  // ── src/errors.mjs / version.mjs / index.mjs ─────────────────
  {
    id: 'M123',
    file: 'src/errors.mjs',
    find: "    super(message);\n    this.name = 'PolicyError';",
    replace: "    super('');\n    this.name = 'PolicyError';",
    why: 'PolicyError 丢弃 message（错误原因不再可见）',
    expect: 'validatePolicy：未知字段拒绝（含顶层与嵌套）',
  },
  {
    id: 'M124',
    file: 'src/errors.mjs',
    find: "    super(message);\n    this.name = 'UsageError';\n    this.code = 'ERR_USAGE';",
    replace: "    super(message);\n    this.name = 'UsageError';\n    this.code = 'ERR_POLICY';",
    why: 'UsageError 的机器码与 PolicyError 混用',
    expect: '错误类型：三类错误各有独立 name 与机器码（不复用 FP 命名空间）',
  },
  {
    id: 'M125',
    file: 'src/version.mjs',
    find: "export const VERSION = '0.1.0';",
    replace: "export const VERSION = '0.1.1';",
    why: '版本号漂移（VERSION 与 package.json 不一致）',
    expect: 'version：VERSION 与 package.json 的 version 一致',
  },
  {
    id: 'M126',
    file: 'src/index.mjs',
    find: "export { RULES, RULES_BY_CODE, RULE_ORDER, FORGE_CODES, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding } from './rules.mjs';",
    replace: "export { RULES, RULES_BY_CODE, RULE_ORDER, FORGE_CODES, LAYERS, LAYER_LABELS, DECIDING_SEVERITIES, finding } from './rules.mjs';",
    why: '包入口漏导出 SEVERITIES（公开 API 清单被破坏）',
    expect: 'index：公开 API 的导出集合与清单逐项一致（回归：曾导出不存在的 SEVERITIES）',
  },
];

// ── 对账脚本自身的受控实验（铁律 136）─────────────────────────────
// 规则同步门禁如果永远打印「通过」，那它就不是门禁。这里故意把四处对账对象改错。
const SYNC_EXPERIMENTS = [
  {
    id: 'S01',
    why: '把 witness.mjs 的 FP101 探针改成 FP999（规则表声明 fixture 却找不到探针）',
    file: 'src/witness.mjs',
    find: "P('FP101', 'trust.mode', 'forged', () => policy.trust.mode === 'all'",
    replace: "P('FP999', 'trust.mode', 'forged', () => policy.trust.mode === 'all'",
  },
  {
    id: 'S02',
    why: '在 audit.mjs 里引用一个未登记的规则码 FP999',
    file: 'src/audit.mjs',
    find: 'const OBLIGATION_CODES = {',
    replace: "const _UNREGISTERED = 'FP999';\nconst OBLIGATION_CODES = {",
  },
  {
    id: 'S03',
    why: '规则表把 FP151 改名成 FP159（README / 探针里的 FP151 变成已删除码）',
    file: 'src/rules.mjs',
    find: "{ code: 'FP151', layer: 'meta',",
    replace: "{ code: 'FP159', layer: 'meta',",
  },
  {
    id: 'S04',
    why: 'README 里多写一个不存在的规则码 FP999',
    file: 'README.md',
    find: '## 许可',
    replace: '## 许可\n\n另见 FP999。',
  },
  {
    id: 'S05',
    why: '把 LAYER_LABELS 的 anchor 键改成 anchors（层级标签缺失）',
    file: 'src/rules.mjs',
    find: "  anchor: '锚定层 —— 派生链是否锚定在不可伪造的对端地址上，还是直接信任头里的值',",
    replace: "  anchors: '锚定层 —— 派生链是否锚定在不可伪造的对端地址上，还是直接信任头里的值',",
  },
  {
    id: 'S06',
    why: '把 FP103 的 witnessKind 删掉（forge 码没有证据形态，交叉核对无法验形态）',
    file: 'src/rules.mjs',
    find: "witness: 'fixture', forge: true, witnessKind: 'forged' },\n  { code: 'FP104'",
    replace: "witness: 'fixture', forge: true },\n  { code: 'FP104'",
  },
  {
    id: 'S07',
    why: '让 proof.mjs（L2）import 上层的 witness.mjs（L3）—— 结构证明与见证搜索的独立边界被打破',
    file: 'src/proof.mjs',
    find: "import { HEADER_KINDS, PRIVATE_POLICIES } from './policy.mjs';",
    replace: "import { HEADER_KINDS, PRIVATE_POLICIES } from './policy.mjs';\nimport { collectWitnesses } from './witness.mjs';",
  },
];

function cleanEnv() {
  const env = { ...process.env };
  delete env.NODE_TEST_CONTEXT;
  return env;
}

function runTests(dir) {
  const r = spawnSync(process.execPath, ['--test'], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  const text = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
  const failed = [...text.matchAll(/^not ok \d+ - (.+)$/gm)].map((m) => m[1].trim());
  const total = Number((/# tests (\d+)/.exec(text) ?? [])[1] ?? -1);
  const pass = Number((/# pass (\d+)/.exec(text) ?? [])[1] ?? -1);
  return { status: r.status, failed, total, pass, text };
}

const countOf = (haystack, needle) => haystack.split(needle).length - 1;

// ── 基线 ────────────────────────────────────────────────────────
const base = runTests(ROOT);
if (base.status !== 0 || base.failed.length > 0) {
  process.stderr.write(`基线不是全绿（${base.pass}/${base.total}），变异测试无意义：\n${base.failed.join('\n')}\n`);
  process.exit(2);
}

// 变异点唯一性自检（铁律 159）：find 必须在目标文件里恰好出现一次。
const sourceCache = new Map();
for (const m of MUTATIONS) {
  if (!sourceCache.has(m.file)) sourceCache.set(m.file, readFileSync(join(ROOT, m.file), 'utf8'));
}

const work = mkdtempSync(join(tmpdir(), 'forwardproof-mutate-'));
const rows = [];
let survived = 0;
let misdirected = 0;

try {
  for (const m of MUTATIONS) {
    const dir = join(work, m.id);
    mkdirSync(dir, { recursive: true });
    for (const sub of ['src', 'test', 'examples', 'bin']) {
      cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
    }
    cpSync(join(ROOT, 'package.json'), join(dir, 'package.json'));

    const target = join(dir, m.file);
    const before = readFileSync(target, 'utf8');
    const n = countOf(before, m.find);
    if (n !== 1) {
      rows.push({ id: m.id, state: '无效', detail: `变异点在 ${m.file} 里出现 ${n} 次（必须恰好 1 次）：${m.find.slice(0, 48)}` });
      misdirected += 1;
      continue;
    }
    writeFileSync(target, before.replace(m.find, () => m.replace));
    const r = runTests(dir);
    writeFileSync(target, before);

    if (r.status === 0) {
      rows.push({ id: m.id, state: '存活', detail: `${m.why}（${r.pass}/${r.total} 仍全绿）` });
      survived += 1;
      continue;
    }
    const hit = r.failed.some((name) => name === m.expect);
    if (!hit) {
      rows.push({ id: m.id, state: '指错', detail: `${m.why} → 红在：${r.failed.slice(0, 2).join(' / ') || '（未捕获）'}；期望 ${m.expect}` });
      misdirected += 1;
      continue;
    }
    rows.push({ id: m.id, state: '被杀', detail: `${m.why} → ${r.failed.length} 条红，含预期用例` });
  }
} finally {
  rmSync(work, { recursive: true, force: true });
}

// ── 对账脚本受控实验 ────────────────────────────────────────────
function runSync(dir) {
  const r = spawnSync(process.execPath, ['scripts/check-rules-sync.mjs'], {
    cwd: dir,
    encoding: 'utf8',
    env: cleanEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  return { status: r.status, out: `${r.stdout ?? ''}${r.stderr ?? ''}` };
}

const syncRows = [];
let syncMissed = 0;
const work2 = mkdtempSync(join(tmpdir(), 'forwardproof-sync-'));
try {
  for (const e of SYNC_EXPERIMENTS) {
    const dir = join(work2, e.id);
    mkdirSync(dir, { recursive: true });
    for (const sub of ['src', 'scripts', 'test', 'examples', 'bin']) {
      cpSync(join(ROOT, sub), join(dir, sub), { recursive: true });
    }
    for (const f of ['package.json', 'README.md', 'ARCHITECTURE.md']) {
      if (existsSync(join(ROOT, f))) cpSync(join(ROOT, f), join(dir, f));
    }
    const target = join(dir, e.file);
    const before = readFileSync(target, 'utf8');
    const n = countOf(before, e.find);
    if (n !== 1) {
      syncRows.push({ id: e.id, state: '无效', detail: `实验点在 ${e.file} 里出现 ${n} 次（必须恰好 1 次）：${e.find.slice(0, 40)}` });
      syncMissed += 1;
      continue;
    }
    writeFileSync(target, before.replace(e.find, () => e.replace));
    const r = runSync(dir);
    writeFileSync(target, before);
    if (r.status === 0) {
      syncRows.push({ id: e.id, state: '漏检', detail: `${e.why}（sync 仍然退出 0）` });
      syncMissed += 1;
    } else {
      const firstFail = (r.out.match(/· (.+)/) ?? [])[1] ?? '（有失败但没印原因）';
      syncRows.push({ id: e.id, state: '被抓', detail: `${e.why} → ${firstFail}` });
    }
  }
} finally {
  rmSync(work2, { recursive: true, force: true });
}

const out = [];
out.push('forwardproof · 变异测试');
out.push('');
out.push(`基线 ${base.pass}/${base.total} 全绿，变异 ${MUTATIONS.length} 条，对账受控实验 ${SYNC_EXPERIMENTS.length} 条`);
out.push('');
out.push('【源码变异】');
for (const row of rows) {
  out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
}
out.push('');
out.push('【对账脚本受控实验】');
for (const row of syncRows) {
  out.push(`  ${row.id}  ${row.state.padEnd(2, '　')}  ${row.detail}`);
}
out.push('');
out.push(`被杀 ${rows.filter((r) => r.state === '被杀').length} / 存活 ${survived} / 指错 ${misdirected}`
  + ` / 对账漏检 ${syncMissed}`);
const ok = survived === 0 && misdirected === 0 && syncMissed === 0;
out.push(ok ? '结论 全部变异被杀，对账脚本的每条断言都能被证伪' : '结论 有变异存活、expect 指错或对账漏检');
out.push(`退出码 ${ok ? 0 : 1}`);
process.stdout.write(`${out.join('\n')}\n`);
process.exitCode = ok ? 0 : 1;
