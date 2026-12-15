// L4：审计编排 —— 把「结构证明」与「见证搜索」两层独立证据合成一份发现清单。
//
// ── 两层证据为什么必须独立 ────────────────────────────────────
//   结构证明（proof.mjs）只看 dial 之间的结构性关系，不生成任何请求；
//   见证搜索（witness.mjs）构造具体请求、真的跑求值器。
//   两者同向 → 结论可信；两者矛盾 → FP151 弃权（unproven），绝不冒充 sound。
//   这是本项目相对「一个布尔开关」式工具的核心差异：证据无效与行为有问题分开报告。

import { provePolicy } from './proof.mjs';
import { collectWitnesses } from './witness.mjs';
import { finding, FORGE_CODES, RULE_ORDER, RULES_BY_CODE } from './rules.mjs';
import { verdictFromFindings, VERDICTS } from './verdict.mjs';
import { opaqueDials } from './policy.mjs';

// 结构证明里每条 unsound 义务 → **可接受的**规则码集合（witness 的专用探针一一对应）。
// 一个义务可能由多条规则码说明（如「信任集太宽」可以是 trust-all / 公网段 / 回环段 / 跳数过大），
// 所以这里用集合而不是单值；审计优先采用见证层实际发射的那一个（更具体）。
const OBLIGATION_CODES = {
  'A1-ANCHOR': ['FP104'],
  'A2-WALK': ['FP102', 'FP103'],
  'T1-TRUST-SET': ['FP101', 'FP110', 'FP111', 'FP112', 'FP113', 'FP114', 'FP115'],
  'S1-SOURCE': ['FP120', 'FP121', 'FP122'],
  'P1-PARSE': ['FP130', 'FP131', 'FP136'],
  'F1-FALLBACK': ['FP140', 'FP141'],
};

export function auditPolicy(policy) {
  const proof = provePolicy(policy);
  const witnesses = collectWitnesses(policy);
  // 一个规则码只出一条发现：见证层带可复现构造，优先；没有见证才用结构证明的说明。
  const byCode = new Map();
  const add = (f, priority) => {
    const cur = byCode.get(f.code);
    if (cur && cur.priority >= priority) return;
    byCode.set(f.code, { finding: f, priority });
  };

  // ── 1. 结构证明的未决义务 → 发现（优先级 1）─────────────────────
  // 优先采用见证层**实际发射**的那个更具体的规则码；见证层没发才回落到义务的首个码。
  const witnessCodesNow = new Set(witnesses.map((w) => w.code));
  for (const o of proof.obligations) {
    if (o.status === 'unsound') {
      const allowed = OBLIGATION_CODES[o.id] ?? ['FP151'];
      const code = allowed.find((c) => witnessCodesNow.has(c)) ?? allowed[0];
      add(finding(code, o.id, o.detail), 1);
    } else if (o.status === 'unproven') {
      add(finding('FP150', o.id, o.detail), 1);
    }
  }

  // ── 2. 见证 → 发现（优先级 2：可复现构造胜过结构性说明）──────────
  for (const w of witnesses) {
    add(finding(w.code, w.witness.rootDial ?? w.witness.kind, w.message, w.witness), 2);
  }

  // ── 3. 交叉核对：两层证据必须同向（FP151）────────────────────
  const contradiction = crossCheck(proof, witnesses, [...byCode.values()].map((x) => x.finding));
  if (contradiction) add(finding('FP151', 'crosscheck', contradiction), 3);

  // ── 4. opaque dial 单独登记（FP150）──────────────────────────
  const opaque = opaqueDials(policy);
  if (opaque.length > 0) {
    add(finding('FP150', 'policy', `策略声明了模型外行为：${opaque.join('、')}`), 3);
  }

  const findings = [...byCode.values()].map((x) => x.finding);
  findings.sort((a, b) => (RULE_ORDER.get(a.code) ?? 999) - (RULE_ORDER.get(b.code) ?? 999));

  return {
    policy: policy.name,
    proof: { status: proof.status, obligations: proof.obligations },
    witnesses,
    findings,
    opaqueDials: opaque,
    verdict: verdictFromFindings(findings),
  };
}

// 两层证据的矛盾检测。返回矛盾说明字符串，或 null。
export function crossCheck(proof, witnesses, findings) {
  const codes = new Set(findings.map((f) => f.code));
  const witnessCodes = new Set(witnesses.map((w) => w.code));
  // 注意：collectWitnesses 的产物是 { code, message, witness }，kind 在 witness 里（不是顶层）。
  const forgedCodes = new Set(witnesses.filter((w) => w.witness?.kind === 'forged').map((w) => w.code));

  // ① 结构证明说 unsound，但对应 dial 一条见证都造不出来 → 证明过宽（或探针缺失）。
  for (const [obligation, allowed] of Object.entries(OBLIGATION_CODES)) {
    const o = proof.obligations.find((x) => x.id === obligation);
    if (!o) continue;
    if (o.status === 'unsound' && !allowed.some((c) => witnessCodes.has(c))) {
      return `结构证明判定 ${obligation} 不成立（应发 ${allowed.join(' / ')} 之一），但见证搜索未能构造出任何复现：两层证据矛盾`;
    }
  }

  // ② 每条「有证据形态要求」的规则码，必须存在一条该形态的见证。
  //    这是比「必须 forged」更准确的判据：兜底层给出空值 / 原文，本来就**不是**伪造构造，
  //    它有害是因为调用方会误判，所以要求的是 unusable / non-address 形态的见证。
  for (const code of codes) {
    const rule = RULES_BY_CODE.get(code);
    if (!rule?.witnessKind) continue;
    const ws = witnesses.filter((w) => w.code === code);
    if (ws.length === 0) {
      return `${code} 被判为缺陷（${rule.title}），但见证搜索未构造出任何复现`;
    }
    if (!ws.some((w) => w.witness?.kind === rule.witnessKind)) {
      const got = [...new Set(ws.map((w) => w.witness?.kind))].join('、');
      return `${code}（${rule.title}）要求 ${rule.witnessKind} 形态的见证，实际只有 ${got}：两层证据形态不一致`;
    }
  }

  // ③ 见证搜索构造出了 forged 构造，但结构证明说 sound → 证明漏了。
  //    （`strategy=rightmost` 正是这种情况：结构证明认为「取最近条目」无害，
  //      但当对端本身不被信任时，那个「最近条目」就是攻击者自称的地址。）
  if (forgedCodes.size > 0 && proof.status === 'sound') {
    return `见证搜索构造出了可复现的伪造（${[...forgedCodes].join('、')}），但结构证明判定 sound：两层证据矛盾`;
  }

  return null;
}

export { VERDICTS };
