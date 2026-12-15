# forwardproof 架构

## 一句话

`forwardproof` 不替你解析请求、不代理流量、不改策略文件。它只回答一个问题：
**这份「客户端身份派生策略」在攻击者完全控制转发头时，能否被伪造出一个不属于攻击者的身份？**
能 → 给出一个可复现的构造；不能 → 由结构证明负责；策略把某处行为声明为 `opaque`（不在模型内）→ 弃权（`unproven`），不猜。

## 判什么 / 不判什么

- **判**：给定一份声明式策略 `forwardproof.policy.v1`（14 个 dial：信任集、来源头、行走策略、解析口径、兜底值、私网派生、对端参与），输出三值结论之一（`sound` / `forgeable` / `unproven`）；给出结构证明义务、发现列表（24 条规则码，6 层）、以及可复现的见证（对端地址 + 头串 + 派生身份）。
- **不判**：不验证上游代理是否真的覆写 / 追加了转发头；不检查限流 / 鉴权逻辑本身是否正确；不声称见证搜索覆盖全部输入 —— `sound` 由结构证明 + 交叉核对负责，见证搜索是有限的探针集合；不把「策略没声明」的 dial 猜成标准行为。

## 攻击者能力模型（所有判定的前提）

| 攻击者能做 | 攻击者不能做 |
|---|---|
| 完全控制自己发出的请求头：任意名字、任意行数、任意条目（合法地址 / 非法 token / 带端口 / IPv4-mapped / 空条目） | 伪造自己的对端地址（socket 的 `remoteAddress`）—— 那由 TCP 连接决定 |

所有「可伪造」结论都建立在这个模型上：见证里的 `attacker` 字段就是攻击者**真实**的对端地址，`claimed` / `derived` 是它想冒充的身份。对端地址不可伪造，所以「链锚定在对端上」是 sound 的根据；「身份落在头里的某个条目上」则是可伪造的候选。

## 策略 dial（`src/policy.mjs`）

策略就是审计对象。缺省值即「保守的标准口径」；每一个非默认取值都是一条被声明的偏离。任一枚举值可写成 `"opaque"` —— 该处行为不在模型内，结论为 `unproven`（`FP150`）。

| dial | 取值 | 默认 | 相关规则码 |
|---|---|---|---|
| `trust.mode` | `list` / `all` / `count` / `none` | `list` | `FP101` `FP114` `FP115` |
| `trust.list` | CIDR 数组 | `[]` | `FP110` `FP111` `FP112` `FP113` |
| `trust.count` | 非负整数 | `0` | `FP114` `FP115` |
| `source.headers` | 头名数组（按优先级；12 种已知头） | `["x-forwarded-for"]` | `FP120` `FP121` `FP122` |
| `source.singlesOverride` | 布尔 | `false` | `FP120` `FP122` |
| `strategy` | `rightmost-untrusted` / `leftmost-untrusted` / `leftmost` / `rightmost` | `rightmost-untrusted` | `FP102` `FP103` |
| `parse.malformed` | `stop` / `skip` / `accept-raw` / `reject` | `stop` | `FP130` `FP131` |
| `parse.mapped` | `fold` / `literal` | `fold` | `FP132` |
| `parse.port` | `strip` / `keep` | `strip` | `FP133` |
| `parse.multiHeader` | `join` / `last` / `first` | `join` | `FP136` |
| `parse.empty` | `skip` / `stop` | `skip` | `FP143` |
| `fallback` | `peer` / `none` / `literal-header` | `peer` | `FP140` `FP141` |
| `derivedClientPrivate` | `allow` / `reject` | `allow` | `FP142` |
| `peerMode` | `consult` / `ignore` | `consult` | `FP104` |

未知字段、非法枚举、类型不符一律 `PolicyError`（退出码 2），不静默回落缺省值。`trust.list` 的每个条目在归一阶段解析为 CIDR（`0.0.0.0/0` 合法，记 `FP111`；`proxy-addr` 的 `parseipNotation` 反而拒绝 `/0` —— 这是刻意差异，见 `crosscheck` 的差异分类）。

## 两条独立证据 + 交叉核对

| 路径 | 怎么做 | 用途 |
|---|---|---|
| `provePolicy`（结构证明，`src/proof.mjs`） | **只看 dial 的结构关系，不生成任何请求、不 import 求值器 / 参考实现 / 见证** | 给出 sound 的依据；被 opaque dial 阻断的义务记 `unproven` |
| `collectWitnesses`（见证搜索，`src/witness.mjs`） | 构造具体请求（对端 + 头串），**真的跑** `derivePolicy` 与 `resolveReference`，再做必要性受控实验 | 找到就给出可复现的构造；找不到不代表 sound |
| `crossCheck`（`src/audit.mjs`） | 两层证据必须同向，否则发 `FP151`（`unproven`）弃权 | 防止「证明说 sound 却有伪造见证」这类自相矛盾 |

### 结构证明的义务

| 义务 id | 主张 | 违反时发射 |
|---|---|---|
| `OPAQUE-<dial>` | 该 dial 的行为已声明（每个 opaque dial 一条） | `FP150`（`unproven`） |
| `A1-ANCHOR` | 派生链锚定在不可伪造的对端地址上 | `FP104` |
| `A2-WALK` | 身份不会落在攻击者可控的条目上 | `FP102` / `FP103` |
| `T1-TRUST-SET` | 信任集只包含真正的代理地址 | `FP101` `FP110`–`FP115` |
| `S1-SOURCE` | 来源头提供可核对的链式证据 | `FP120` `FP121` `FP122` |
| `P1-PARSE` | 非法 / 多行条目不会变成攻击者可控的身份 | `FP130` `FP131` `FP136` |
| `F1-FALLBACK` | 派生失败时不会给出让调用方误判的值 | `FP140` `FP141` |
| `X1-PRIVATE` | 派生身份不会落在调用方会特殊对待的地址段 | `FP142`（`warning`，不改变结论） |

义务状态只有 `sound` / `unsound` / `unproven`（`X1` 违反时记 `warning`，只进报告）。`proof.status` 汇总：任一 `unsound` → `unsound`；否则任一 `unproven` → `unproven`；否则 `sound`。

`proof.mjs` 只依赖 `policy.mjs` 与 `cidr.mjs` —— **不 import `derive` / `reference` / `witness` / `audit`**，这条边界由下面的分层表断言（`npm run sync`）。

### 见证搜索与必要性受控实验

- **22 条专用探针**（`P(code, dial, kind, build)`）：每条规则码一个探针，构造一个具体请求并真跑 `derivePolicy`；命中后还要过**必要性受控实验**才发射。
- **8 种见证形态**（`WITNESS_KINDS`）：`forged` / `divergence-normalization` / `divergence-conservative` / `non-address-identity` / `private-identity` / `unusable-identity` / `trust-reachability` / `single-header-fallback`。
- **2 条补充证据**：`FP110`（信任集条目覆盖可被外部占用的地址 → `trust-reachability`）、`FP122`（列表头缺失时单值头接管 → `single-header-fallback`）。
- **14 个 dial 都能单独回默认**（`ALL_DIALS` / `resetDial` / `isDeviant`）。必要性三级归因（`necessityOf`）：
  - `controlled` —— 只把该 dial 改回默认值，这类见证消失（真正由该 dial 引起）；
  - `masked` —— 被其他 dial 遮蔽（例如 `strategy=leftmost` 时信任集完全不起作用）：用 `isolateDial` 把其余 dial 先归位后仍能独立造出见证，才记 `masked`；
  - `unconditional` —— 有害值即默认值（`derivedClientPrivate=allow`、`parse.mapped=literal`），无法回默认；**降级为 `warning`**，不改变结论。
- 探针只能证明「这条 dial 有害」；`sound` 不靠探针穷举，而靠结构证明 + 交叉核对。

### 交叉核对的三条判据（`crossCheck`）

1. 结构证明判某义务 `unsound`，但对应规则码一条见证都造不出来 → `FP151`（证明过宽或探针缺失）；
2. 某规则码被判为缺陷、且声明了 `witnessKind`，但见证层没有该形态的见证 → `FP151`（两层证据形态不一致）；
3. 见证层造出了 `forged` 构造，但结构证明判 `sound` → `FP151`（证明漏了；`strategy=rightmost` 正是这种情况）。

### 审计编排（`auditPolicy`）

```
provePolicy(policy)        ──► { status, obligations[], opaqueDials }
collectWitnesses(policy)   ──► [{ code, message, witness }]
   ① 结构证明 unsound 义务 → 发现（优先采用见证层实际发射的那个更具体的码，否则取义务的首个码）
   ② 见证 → 发现（可复现构造胜过结构性说明；同一规则码只出一条）
   ③ crossCheck(proof, witnesses, findings) → 矛盾则 FP151
   ④ opaqueDials → FP150
   ⑤ findings 按 RULE_ORDER（规则表顺序）排序
   ▼
verdictFromFindings：forgeable（有 critical/error）> unproven（有 unproven）> sound
```

同一规则码只出一条发现：见证层（带可复现构造）优先于结构证明的说明。

## 严重度 → 结论 → 退出码

| 严重度 | 对结论的作用 |
|---|---|
| `critical` / `error` | `forgeable` |
| `unproven` | `unproven` |
| `warning` | 不改变结论，只进报告「提示」分组 |

| 结论 | 退出码 |
|---|---|
| `sound` | 0 |
| `forgeable` | 1 |
| （用法 / 策略错误） | 2 |
| `unproven` | 3 |

退出码行由渲染器 / CLI 统一追加为输出的最后一行（`--quiet` 也保留），屏幕说的退出码与进程真实退出码一致。

## 依赖分层

| 层 | 模块 | 允许 import |
|---|---|---|
| L0 | cidr, errors, rules, verdict, version | （无内部依赖） |
| L1 | policy, reference | L0 |
| L2 | derive, proof | L0–L1 |
| L3 | witness | L0–L2 |
| L4 | audit | L0–L3 |
| L5 | report | L0–L4 |
| L6 | cli | L0–L5 |
| L7 | index | L0–L6 |

规则：**静态 import / re-export 只能向下**（被依赖模块的层号严格更小）。`scripts/check-rules-sync.mjs` 解析本表并逐条断言：

- 表里的模块集合必须与 `src/*.mjs` 的实际文件集合完全一致（表不能比代码旧，也不能比代码多）；
- 每个模块的 `from './xxx.mjs'` 目标层号必须小于自己；
- 违反时 `npm run sync` 直接红（变异测试里有一条受控实验专门把 `proof.mjs` 指向上层 `witness.mjs` 来验证它真的会红）。

## 数据流

```
policy.json
   │
   ├─ validatePolicy ──► 结构不合法 / 未知字段 / 非法枚举 ──► PolicyError（CLI 退出 2）
   │
   ├─ provePolicy(policy)          ──► { status, obligations, opaqueDials }   只看 dial
   ├─ collectWitnesses(policy)     ──► 构造请求 → derivePolicy（按 dial）↔ resolveReference（规范算法）
   │                                    → 必要性受控实验 → 见证（kind / rootDial / necessity）
   ├─ crossCheck(proof, witnesses) ──► 两层证据矛盾 → FP151
   ├─ opaqueDials(policy)          ──► 每个 opaque dial → FP150
   ▼
 verdictFromFindings → render（text / json / markdown）→ CLI 退出码 0 / 1 / 3
```

规范算法参考 `resolveReference`（`src/reference.mjs`）**不读任何 dial**：`chain = [对端] ++ 头里条目反转`，从 index 0 开始走、对端自己也参与信任判定，遇到第一个不被信任的条目就在此截断，`identity = chain[stopAt]`。语义与 `proxy-addr@2.0.8` 同口径，由 `scripts/crosscheck.mjs` 在网格上逐格对账。

## 确定性约定（`npm run stress` 逐字节验证）

- 输出里没有时间戳、没有临时路径、没有 `Math.random`、不依赖 `Object.keys` / `Set` / `Map` 的偶然顺序；
- 发现按规则表顺序（`RULE_ORDER`）排序；见证按探针声明顺序；
- 同一份策略在任意 cwd / `TMPDIR` 下输出逐字节相同；
- 库级 API 两次调用的投影必须相同（`auditPolicy` / `renderText` / `renderJson` / `renderMarkdown` / `renderRules` / `renderExplain`）。

## 门禁（`npm run gates` 七道）

| # | 命令 | 脚本 | 检查什么 |
|---|---|---|---|
| ① | `npm test` | `node --test` | 224 个用例（10 个文件），含受控实验归因、canonical 一致性网格、渲染级字段契约 |
| ② | `npm run sync` | `scripts/check-rules-sync.mjs` | 24 条规则码在 rules / witness / audit / README 四处一致 + 依赖分层表与代码一致 |
| ③ | `npm run check:readme` | `scripts/check-readme-commands.mjs` | README 的 4 段 `console` 块逐字节复现、末行退出码一致、用例数三向对齐（文档 = 静态 `test(` 计数 = 实跑 `# tests`）、项目树 sha256 前后一致 |
| ④ | `npm run mutate` | `scripts/mutate.mjs` | 126 条源码变异（每条 `find` 必须在目标文件里恰好出现 1 次）全部被杀、expect 指错为 0；7 条对账脚本受控实验全部被抓 |
| ⑤ | `npm run stress` | `scripts/stress.mjs` | 114 条命令 × 3 轮 stdout + stderr + 退出码逐字节相同；库级重跑 35 项一致；比对器自测 + 换 cwd/TMPDIR 不变 |
| ⑥ | `npm run crosscheck` | `scripts/crosscheck.mjs` | 独立重实现 + A–O 网格对账；外部基准 `proxy-addr@2.0.8` 实测 480 格逐格一致 |
| ⑦ | `npm run demo` | `examples/demo.mjs` | 5 个场景（sound / 仅提示 / forgeable / 多缺陷 / opaque）逐个断言结论与退出码 |

变异测试的状态机：`被杀`（失败集合含 `expect` 用例）/ `存活`（仍全绿）/ `指错`（红了但 `expect` 用例没红）/ `无效`（`find` 出现次数 ≠ 1，变异落到了别处）。任何非「被杀」都让门禁退出 1。

## 测试结构（10 个文件 · 224 条用例）

| 文件 | 用例 | 盯什么 |
|---|---|---|
| `test/cidr.test.mjs` | 21 | IP / CIDR 解析、IPv6 归一、端口剥离、分类 |
| `test/policy.test.mjs` | 19 | schema 校验、缺省值、opaque 扫描（含嵌套 `parse.*`） |
| `test/reference.test.mjs` | 16 | 规范算法参考（截断、对端参与信任判定、token 身份） |
| `test/derive.test.mjs` | 32 | 策略求值器逐 dial 行为（含策略自己的 bug） |
| `test/proof.test.mjs` | 24 | 结构证明义务逐条状态 |
| `test/witness.test.mjs` | 47 | 23 条正探针 + 4 条反向对照 + 必要性归因 + 见证形态 |
| `test/audit.test.mjs` | 18 | 编排去重、规则顺序、交叉核对、渲染字段契约 |
| `test/cli.test.mjs` | 34 | 参数解析、退出码、三种格式、三态折叠渲染 |
| `test/verdict.test.mjs` | 10 | 三值结论 / 退出码 / 严重度映射 / 规则表与错误类型 |
| `test/index.test.mjs` | 3 | 公开导出集合逐项一致、缺省 trust、严重度表 |

## 已知边界（诚实披露）

1. 见证搜索是有限探针集合，`sound` 的依据是结构证明 + 交叉核对，不是「探针没找到」。
2. `derivedClientPrivate` 与 `parse.mapped` 的有害值就是默认值，无法做受控实验归因 → 显式 `unconditional`，降级为提示。
3. 身份字符串归一（剥端口、mapped 折叠、IPv6 多写法归一）是与 canonical 的刻意差异；`crosscheck` 单独记录该差异，同时断言两者的**信任决策**（停在链上哪一项）逐格一致。
4. `parse.multiHeader=last` 与 `parse.empty=stop` 不单独收录规则码：在 append 型代理拓扑下它们与规范算法等价，只能造出「更保守」的分歧 → 统一记 `FP143`。
5. `scripts/crosscheck.mjs` 的外部基准目录由 `FORWARDPROOF_ORACLE` 指定（默认 `/tmp/fp-oracle`，需装 `proxy-addr@2.0.8`）。基准是可选的：未安装时 O 项明确标注「未安装（… 不可用）—— 跳过实测对账，以独立重实现为准」，不假装跑过；A–H 项的独立重实现是常驻基准。
