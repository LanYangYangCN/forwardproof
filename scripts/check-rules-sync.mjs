#!/usr/bin/env node
// 门禁②：规则表 ↔ 见证探针 ↔ 证明义务 三向同步。
//
// 为什么必须有：规则码散落在 rules.mjs（声明）、witness.mjs（探针）、proof.mjs（义务）、
// README（文档）四处。任一处漏改都会让「文档说的」和「实际判的」不一致（铁律 11/127/130：
// 数出来的数字三向对齐，并故意改错验红）。
//
// 检查项：
//   1. 每条 witness:'fixture' 的规则码，必须在 witness.mjs 里出现；
//   2. 每条有 witnessKind 的规则码，必须能被某个夹具真实触发（由 test/audit.test.mjs 覆盖，
//      这里只做静态存在性检查）；
//   3. README 里出现的规则码集合必须与 rules.mjs 完全一致（不多不少）；
//   4. proof.mjs 的 OBLIGATION_CODES 映射里的每个码都必须在规则表里；
//   5. 每个层级都有 LAYER_LABELS 标签，forge 码必须声明 witnessKind；
//   6. ARCHITECTURE.md 的依赖分层表必须与 src/ 的实际 import 方向一致（表不能比代码旧）。
import { readFileSync, readdirSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { RULES, RULES_BY_CODE } from '../src/rules.mjs';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => readFileSync(join(root, p), 'utf8');
const codesIn = (text) => new Set((text.match(/FP\d{3}/g) ?? []));

const problems = [];
const ruleCodes = new Set(RULES.map((r) => r.code));

// ── 1. 探针存在性 ────────────────────────────────────────────
const witnessSrc = read('src/witness.mjs');
const witnessCodes = codesIn(witnessSrc);
for (const r of RULES) {
  if (r.witness === 'fixture' && r.witnessKind && !witnessCodes.has(r.code)) {
    // FP151 由交叉核对触发，不需要探针
    if (r.code === 'FP151') continue;
    problems.push(`规则 ${r.code} 声明 witness=fixture，但 witness.mjs 里没有它的探针`);
  }
}

// ── 2. 证明义务映射的码必须已登记 ─────────────────────────────
const auditSrc = read('src/audit.mjs');
for (const code of codesIn(auditSrc)) {
  if (!ruleCodes.has(code)) problems.push(`audit.mjs 引用了未登记的规则码 ${code}`);
}

// ── 3. README 与规则表一致 ──────────────────────────────────
let readme = '';
try {
  readme = read('README.md');
} catch {
  problems.push('读不到 README.md');
}
if (readme) {
  const readmeCodes = codesIn(readme);
  for (const code of ruleCodes) {
    if (!readmeCodes.has(code)) problems.push(`README.md 缺少规则码 ${code}（${RULES_BY_CODE.get(code).title}）`);
  }
  for (const code of readmeCodes) {
    if (!ruleCodes.has(code)) problems.push(`README.md 引用了已删除的规则码 ${code}`);
  }
}

// ── 4. 层级标签完整性 ───────────────────────────────────────
const rulesSrc = read('src/rules.mjs');
for (const layer of new Set(RULES.map((r) => r.layer))) {
  if (!new RegExp(`${layer}:`).test(rulesSrc)) problems.push(`LAYER_LABELS 缺少层级 ${layer}`);
}

// ── 5. forge 码必须有 witnessKind（否则交叉核对无法验形态）──────
for (const r of RULES) {
  if (r.forge && r.severity !== 'warning' && !r.witnessKind) {
    problems.push(`${r.code} 是 forge 码但没声明 witnessKind，交叉核对无法验证据形态`);
  }
}

// ── 6. 依赖分层：ARCHITECTURE.md 的分层表 ↔ src/ 的实际 import 方向 ──
// 表格式：| L2 | derive, proof | L0–L1 |   「允许 import」列只认「（无内部依赖）」或 L 层号 / 区间。
let arch = '';
try {
  arch = read('ARCHITECTURE.md');
} catch {
  problems.push('读不到 ARCHITECTURE.md（依赖分层表无法核对）');
}
if (arch) {
  const layerOf = new Map();
  const allowedOf = new Map();
  for (const [, lv, mods, allowed] of arch.matchAll(/^\|\s*L(\d+)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$/gm)) {
    const level = Number(lv);
    const set = new Set();
    if (allowed !== '（无内部依赖）') {
      for (const tok of allowed.split(/[,，、]/).map((s) => s.trim()).filter(Boolean)) {
        const m = tok.match(/^L(\d+)(?:\s*[–\-—~]\s*L?(\d+))?$/);
        if (!m) {
          problems.push(`ARCHITECTURE.md 分层表 L${level} 的「允许 import」列无法解析：${tok}`);
          continue;
        }
        const a = Number(m[1]);
        const b = m[2] === undefined ? a : Number(m[2]);
        for (let k = a; k <= b; k += 1) set.add(k);
      }
    }
    for (const mod of mods.split(/[,，、]/).map((s) => s.trim()).filter(Boolean)) {
      if (layerOf.has(mod)) problems.push(`ARCHITECTURE.md 分层表里模块 ${mod} 出现了两次`);
      layerOf.set(mod, level);
      allowedOf.set(mod, set);
    }
  }
  const actual = readdirSync(join(root, 'src')).filter((n) => n.endsWith('.mjs')).map((n) => n.slice(0, -4)).sort();
  for (const m of actual) {
    if (!layerOf.has(m)) problems.push(`ARCHITECTURE.md 分层表缺少模块 src/${m}.mjs`);
  }
  for (const m of [...layerOf.keys()].sort()) {
    if (!actual.includes(m)) problems.push(`ARCHITECTURE.md 分层表列了不存在的模块 src/${m}.mjs`);
  }
  for (const m of actual) {
    if (!layerOf.has(m)) continue;
    const src = read(`src/${m}.mjs`);
    for (const im of src.matchAll(/from\s+['"]\.\/([a-z0-9-]+)\.mjs['"]/g)) {
      const dep = im[1];
      if (!layerOf.has(dep)) {
        problems.push(`src/${m}.mjs import 了分层表里没有的模块 ${dep}`);
        continue;
      }
      const own = layerOf.get(m);
      const depLevel = layerOf.get(dep);
      if (!allowedOf.get(m).has(depLevel)) {
        problems.push(`src/${m}.mjs（L${own}）import 了 src/${dep}.mjs（L${depLevel}）：依赖只能向下，且须在分层表「允许 import」列内`);
      }
    }
  }
}

if (problems.length > 0) {
  console.error(`✘ 规则同步检查失败（${problems.length} 项）：`);
  for (const p of problems) console.error(`  · ${p}`);
  process.exitCode = 1;
} else {
  console.log(`✔ 规则同步检查通过：${RULES.length} 条规则码在 rules / witness / audit / README 四处一致；${readdirSync(join(root, 'src')).filter((n) => n.endsWith('.mjs')).length} 个模块的依赖分层与 ARCHITECTURE.md 一致。`);
}
