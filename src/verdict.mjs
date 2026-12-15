// 纯叶子模块：结论、退出码、严重度 → 结论的映射。零内部 import。

export const VERDICTS = {
  SOUND: 'sound',
  FORGEABLE: 'forgeable',
  UNPROVEN: 'unproven',
};

export const EXIT_CODES = {
  SOUND: 0,
  FORGEABLE: 1,
  USAGE: 2,
  UNPROVEN: 3,
};

export const VERDICT_LABELS = {
  sound: '攻击者无论怎么构造转发头，派生出的客户端身份都只能是它自己（身份像为单点）',
  forgeable: '至少存在一条可复现的构造：攻击者能让服务端把客户端身份派生为它并不拥有的地址（或非地址值）',
  unproven: '策略声明了模型外（opaque）行为，或结构证明与可达身份集互相矛盾；不冒充 sound',
};

// 严重度 → 结论的映射。**只有会改变结论的档位**参与：
//   critical / error → forgeable；unproven → unproven；warning → null（只进报告，不改结论）。
// 把 warning 也算进结论会让「可用性问题」把一份健全的策略判成可伪造（铁律 28/91）。
export function effectOfSeverity(severity) {
  if (severity === 'critical' || severity === 'error') return VERDICTS.FORGEABLE;
  if (severity === 'unproven') return VERDICTS.UNPROVEN;
  return null;
}

// 优先级：forgeable > unproven > sound。一个已证实的伪造构造不能被「还有没查清的部分」冲淡。
export function verdictFromFindings(findings) {
  let forged = false;
  let unproven = false;
  for (const f of findings) {
    const eff = effectOfSeverity(f.severity);
    if (eff === VERDICTS.FORGEABLE) forged = true;
    else if (eff === VERDICTS.UNPROVEN) unproven = true;
  }
  if (forged) return VERDICTS.FORGEABLE;
  if (unproven) return VERDICTS.UNPROVEN;
  return VERDICTS.SOUND;
}

export function exitCodeForVerdict(verdict) {
  if (verdict === VERDICTS.SOUND) return EXIT_CODES.SOUND;
  if (verdict === VERDICTS.FORGEABLE) return EXIT_CODES.FORGEABLE;
  if (verdict === VERDICTS.UNPROVEN) return EXIT_CODES.UNPROVEN;
  return EXIT_CODES.USAGE;
}

export function combineProofStatuses(statuses) {
  if (statuses.includes('unsound')) return 'unsound';
  if (statuses.includes('unproven')) return 'unproven';
  return 'sound';
}
