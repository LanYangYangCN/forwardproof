// 演示：一条命令看完 forwardproof 能回答的五个问题。node examples/demo.mjs
//   1. sound.json                     —— 标准配置（信任集只列具体代理主机 + rightmost-untrusted）→ sound
//   2. derived-private-allowed.json   —— 只有提示（FP142）时结论仍是 sound：warning 不改变结论
//   3. forgeable.json                 —— 信任整个私网段 + 取最左条目叠加 → forgeable（可复现构造）
//   4. multi-bug.json                 —— 多处偏离叠加，发现按规则顺序排列 → forgeable
//   5. opaque-parse.json              —— parse.port=opaque：行为不在模型内 → unproven，不冒充 sound
//
// 每个场景都断言「结论 + 退出码」，对不上就以退出码 1 结束 —— 演示本身也是一次端到端校验。

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { auditPolicy, validatePolicy, render, exitCodeForVerdict, EXIT_CODES } from '../src/index.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FIX = (name) => JSON.parse(readFileSync(join(HERE, 'fixtures', name), 'utf8'));

const SCENARIOS = [
  { file: 'sound.json', verdict: 'sound', exit: EXIT_CODES.SOUND, note: '标准算法：身份锚定在不可伪造的对端地址上' },
  { file: 'derived-private-allowed.json', verdict: 'sound', exit: EXIT_CODES.SOUND, note: '只有提示（FP142）：warning 不改变结论' },
  { file: 'forgeable.json', verdict: 'forgeable', exit: EXIT_CODES.FORGEABLE, note: '信任整个私网段 + 取最左条目：攻击者一条头就换掉身份' },
  { file: 'multi-bug.json', verdict: 'forgeable', exit: EXIT_CODES.FORGEABLE, note: '多处偏离叠加，发现按规则顺序排列' },
  { file: 'opaque-parse.json', verdict: 'unproven', exit: EXIT_CODES.UNPROVEN, note: 'parse.port=opaque：不知道就是不知道，不冒充 sound' },
];

const out = [];
const rows = [];
let failures = 0;

for (const sc of SCENARIOS) {
  const result = auditPolicy(validatePolicy(FIX(sc.file)));
  const code = exitCodeForVerdict(result.verdict);
  const ok = result.verdict === sc.verdict && code === sc.exit;
  if (!ok) failures += 1;
  rows.push({ file: sc.file, verdict: result.verdict, exit: code, expectVerdict: sc.verdict, expectExit: sc.exit, ok, note: sc.note });
  out.push(render(result, 'text'));
}

const lines = [];
lines.push('forwardproof 演示：五个策略，五种结论（全部离线，零网络）');
lines.push('');
lines.push(out.join('\n\n'));
lines.push('');
lines.push('── 场景小结 ──────────────────────────────────────────');
for (const r of rows) {
  const mark = r.ok ? '✔' : '✘';
  const expect = r.ok ? '' : `（期望 ${r.expectVerdict} / 退出码 ${r.expectExit}）`;
  lines.push(`  ${mark} ${r.file.padEnd(30)} ${r.verdict.padEnd(10)} 退出码 ${r.exit}  ${r.note}${expect}`);
}
lines.push(failures === 0 ? `${SCENARIOS.length} 个场景全过` : `${failures} 个场景不符（共 ${SCENARIOS.length} 个）`);
lines.push(`退出码 ${failures === 0 ? 0 : 1}`);

process.stdout.write(`${lines.join('\n')}\n`);
process.exitCode = failures === 0 ? 0 : 1;
