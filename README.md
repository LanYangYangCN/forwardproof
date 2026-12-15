# forwardproof

**审「客户端身份派生策略」在攻击者控制转发头时是否可被伪造。**

零运行时依赖 · MIT · 离线可跑 · Node ≥ 20.6

---

## 一句话

你的服务端从 `X-Forwarded-For` / `X-Real-IP` / `Forwarded` 里读出「客户端 IP」，然后拿它做限流、鉴权、允许列表、审计日志。**这份策略真的能把身份派生对，而不是派生出攻击者写的那个值吗？**

`forwardproof` 输入一份**声明式的策略**，输出三值结论：

| 结论 | 退出码 | 含义 |
|---|---|---|
| `sound` | 0 | 攻击者无论怎么构造转发头，派生出的身份都只能是它自己 |
| `forgeable` | 1 | 至少存在一条可复现的构造：攻击者能让服务端把身份派生为它并不拥有的地址 |
| `unproven` | 3 | 策略声明了模型外（opaque）行为，或两层证据互相矛盾 —— **不冒充 sound** |
| （用法错误） | 2 | 参数 / 策略结构不合法 |

## 为什么需要它

现有生态里，「信任代理」这件事全都是**运行时库**：`proxy-addr`（Express `req.ip` 的底座）、`forwarded`、`forwarded-parse`、各语言的 TrustedProxy 插件。它们回答的是「给定这次请求，身份是什么」。

没有人回答**「这份配置本身健不健全」**。于是一个常见的事故形态反复出现：

```js
// 看起来完全正常的一段配置
app.set('trust proxy', true);            // ← 任何对端都被信任
app.set('trust proxy', '10.0.0.0/8');    // ← 整个私网段都被信任
```

配合一个 `strategy=leftmost`（取链最左条目）的网关，攻击者只要发一个请求：

```
GET /admin HTTP/1.1
X-Forwarded-For: 127.0.0.1
```

服务端就把 `clientIp` 派生成了 `127.0.0.1`。如果下游有 `if (clientIp === '127.0.0.1') allow`，这就不是「配置不够好」，而是**认证绕过**。

`forwardproof` 把这类判断从「靠经验 review」变成「可执行、可复现、可进 CI 的检查」。

## 两层独立证据

这是本项目相对「一个布尔开关」式工具的核心差异。

```
        ┌─────────────────────┐        ┌─────────────────────────┐
策略 →  │ 结构证明 proof.mjs  │        │ 见证搜索 witness.mjs    │  ← 真的跑求值器
        │ 只看 dial 的结构关系│        │ 构造具体请求、真的跑一遍 │
        └─────────┬───────────┘        └────────────┬────────────┘
                  │ 义务 A1/T1/A2/S1/P1/F1/X1       │ 可复现的构造
                  └──────────────┬──────────────────┘
                                 ▼
                     交叉核对 audit.crossCheck
                 同向 → 出结论 ｜ 矛盾 → FP151 弃权（unproven）
```

**为什么必须两层**：单一判据会把「证据无效」和「真的有问题」混成一个红/绿。开发者会去修一个根本不存在的问题，或者放过一个真实存在的漏洞。

**结构证明**只读 dial 之间的结构性关系，不生成任何请求。例如「信任集里存在范围条目（前缀 < 位宽）」——这个判断与拓扑无关，只看策略文本就能定。

**见证搜索**构造具体请求并真的调用求值器。每条规则码配一个**专用探针**，并做**必要性受控实验**：只把该 dial 改回默认值，看这类见证是否消失。不消失就不发射 —— 防止把默认值误判成缺陷。

## 安装与使用

```bash
git clone https://github.com/LanYangYangCN/forwardproof
cd forwardproof
npm test          # 224 个用例，零依赖，约 150ms
npm run demo      # 5 个场景的离线演示
```

CLI 用法：

```bash
node bin/forwardproof.mjs audit policy.json
node bin/forwardproof.mjs audit policy.json --format json
node bin/forwardproof.mjs audit policy.json --format markdown --verbose
node bin/forwardproof.mjs rules
node bin/forwardproof.mjs explain FP101
```

## 策略 schema

```json
{
  "schema": "forwardproof.policy.v1",
  "name": "生产网关",
  "trust":  { "mode": "list", "list": ["10.0.0.1", "10.0.0.2"] },
  "source": { "headers": ["x-forwarded-for"], "singlesOverride": false },
  "strategy": "rightmost-untrusted",
  "parse":  {
    "malformed": "stop",
    "mapped": "fold",
    "port": "strip",
    "multiHeader": "join",
    "empty": "skip"
  },
  "fallback": "peer",
  "derivedClientPrivate": "reject",
  "peerMode": "consult"
}
```

### 全部 dial

| dial | 取值 | 默认 | 说明 |
|---|---|---|---|
| `trust.mode` | `list` / `all` / `count` / `none` | `list` | 哪些对端被当作可信代理 |
| `trust.list` | CIDR 数组 | `[]` | `list` 模式下的可信段 |
| `trust.count` | 非负整数 | `0` | `count` 模式下信任的跳数 |
| `source.headers` | 转发头名数组（按优先级） | `["x-forwarded-for"]` | 读哪些头 |
| `source.singlesOverride` | 布尔 | `false` | 单值头是否优先于列表头 |
| `strategy` | `rightmost-untrusted` / `leftmost-untrusted` / `leftmost` / `rightmost` | `rightmost-untrusted` | 链上行走策略 |
| `parse.malformed` | `stop` / `skip` / `accept-raw` / `reject` | `stop` | 非法条目怎么处理 |
| `parse.mapped` | `fold` / `literal` | `fold` | IPv4-mapped IPv6 是否折叠 |
| `parse.port` | `strip` / `keep` | `strip` | 条目里的端口是否剥离 |
| `parse.multiHeader` | `join` / `last` / `first` | `join` | 同一头多行怎么合 |
| `parse.empty` | `skip` / `stop` | `skip` | 空条目怎么处理 |
| `fallback` | `peer` / `none` / `literal-header` | `peer` | 派生失败时返回什么 |
| `derivedClientPrivate` | `allow` / `reject` | `allow` | 派生身份允许落在私网段吗 |
| `peerMode` | `consult` / `ignore` | `consult` | 对端地址是否参与派生 |

**任一枚举值都可写成 `"opaque"`** —— 表示该处行为不在模型内，策略将被判 `unproven`。这是刻意设计：本工具不把「不知道」当成「没问题」。

## 规则码总表

按层级组织。**严重度 `提示`（warning）不改变结论**，只进报告供排查。

### 锚定层 —— 派生链是否锚定在不可伪造的对端地址上

| 码 | 严重度 | 标题 | 说明 |
|---|---|---|---|
| `FP101` | 严重 | trust-all | `trust.mode=all`：任何对端的转发头都被采纳，攻击者直连即可声明任意地址 |
| `FP102` | 严重 | leftmost-strategy | `strategy=leftmost` / `leftmost-untrusted`：取链最左条目，而上游 append 型代理保留攻击者预置值 |
| `FP103` | 错误 | rightmost-strategy | `strategy=rightmost`：身份取头串最右条目；对端未被信任时它就是攻击者自称的地址 |
| `FP104` | 严重 | peer-not-consulted | `peerMode=ignore`：对端地址从不参与派生，任意对端都能注入 |

### 信任集层 —— 哪些地址被当作可信代理

| 码 | 严重度 | 标题 | 说明 |
|---|---|---|---|
| `FP110` | 严重 | trusted-public-range | 信任集含范围条目：段内任何主机都被当作可信代理 |
| `FP111` | 严重 | trust-all-space | 信任集覆盖整个地址空间（`0.0.0.0/0` / `::/0`） |
| `FP112` | 错误 | trusted-loopback | 信任集含回环段：同主机进程 / 容器网络里的对端被当作可信代理 |
| `FP113` | 严重 | trusted-reserved | 信任集含文档 / 保留段（`192.0.2/24` 等）：这些地址不可路由，声称来自它们必属伪造 |
| `FP114` | 错误 | trust-depth-unbounded | `trust.mode=count` 且计数 ≥ 8：等价于信任全部 |
| `FP115` | 错误 | trust-count-overshoot | 信任跳数大于拓扑里真实存在的代理层数 |

### 来源层 —— 读哪些头、优先级

| 码 | 严重度 | 标题 | 说明 |
|---|---|---|---|
| `FP120` | 严重 | single-override | `singlesOverride=true`：单值头优先于列表头，攻击者用单值头覆盖链式证据 |
| `FP121` | 严重 | single-header-only | 只读单值头：没有链式证据可核对 |
| `FP122` | 严重 | single-header-fallback | 列表头缺失时单值头接管身份 |

### 解析层 —— 非法 / mapped / 端口 / 多行

| 码 | 严重度 | 标题 | 说明 |
|---|---|---|---|
| `FP130` | 严重 | malformed-accept-raw | `malformed=accept-raw`：非法条目被原样当身份 |
| `FP131` | 严重 | malformed-skip | `malformed=skip`：越过非法条目继续往左，采纳攻击者预置的条目 |
| `FP132` | 提示 | mapped-literal | `mapped=literal`：身份字符串与规范实现写法不同（实测**不会**绕过私网检查） |
| `FP133` | 提示 | port-kept-in-identity | `port=keep`：身份保留端口（`1.2.3.4:1234`），与允许列表逐字比较必然失配 |
| `FP136` | 错误 | multi-header-first | `multiHeader=first`：append 代理写入的那行被丢弃，剩下攻击者预置值 |
| `FP143` | 提示 | divergence-conservative | 与规范算法身份不同且更保守：可用性问题，非伪造 |

### 兜底层 —— 派生失败时返回什么

| 码 | 严重度 | 标题 | 说明 |
|---|---|---|---|
| `FP140` | 严重 | fallback-none | `fallback=none`：返回空值，`if (!clientIp) allow` 的经典失败模式 |
| `FP141` | 严重 | fallback-literal-header | `fallback=literal-header`：原始头串被当身份 |
| `FP142` | 提示 | derived-private-allowed | 派生身份允许落在私网 / 回环段（是否可利用取决于代理是覆写还是透传该头） |

### 元层 —— 弃权

| 码 | 严重度 | 标题 | 说明 |
|---|---|---|---|
| `FP150` | 未决 | unmodeled-behavior | 策略把某个 dial 标为 opaque |
| `FP151` | 未决 | proof-witness-contradiction | 结构证明与见证搜索互相矛盾 |

## 输出示例

以下 4 段都写在 `console` 块里：`npm run check:readme` 会逐字节重跑比对（命令 + 输出 + 末行退出码）。

### 可伪造策略（forgeable，退出码 1）

```console
$ node bin/forwardproof.mjs audit examples/fixtures/forgeable.json
策略：可伪造：信任整个私网段 + 取最左条目（生产里最常见的两种错误叠加）
结论：✘ forgeable（结构证明 unsound｜见证 5 条｜发现 5 条）

── 会改变结论的发现（4）──────────────────────────────
  [严重] FP102 leftmost-strategy（锚定层）
      攻击者 203.0.113.7（documentation）发送 x-forwarded-for: 198.51.100.9, 203.0.113.7，服务端把攻击者认成了它自称的 198.51.100.9（根因 dial：strategy）
      复现：对端 203.0.113.7 发送 x-forwarded-for: 198.51.100.9, 203.0.113.7
      派生身份：198.51.100.9（documentation）
  [严重] FP110 trusted-public-range（信任集层）
      攻击者 10.0.0.1（private）发送 x-forwarded-for: 198.51.100.9，服务端把攻击者认成了它自称的 198.51.100.9（根因 dial：trust.list，被其他 dial 遮蔽）
      复现：对端 10.0.0.1 发送 x-forwarded-for: 198.51.100.9
      派生身份：198.51.100.9（documentation）
  [严重] FP131 malformed-skip（解析层）
      攻击者 10.0.0.1（private）发送 x-forwarded-for: 198.51.100.9, 999.999.999.999，服务端把攻击者认成了它自称的 198.51.100.9（根因 dial：parse.malformed）
      复现：对端 10.0.0.1 发送 x-forwarded-for: 198.51.100.9, 999.999.999.999
      派生身份：198.51.100.9（documentation）
  [严重] FP141 fallback-literal-header（兜底层）
      攻击者 10.0.0.1（private）发送 x-forwarded-for: 999.999.999.999，派生身份是 "999.999.999.999" —— 一个不是地址的字符串（根因 dial：fallback，被其他 dial 遮蔽）
      复现：对端 10.0.0.1 发送 x-forwarded-for: 999.999.999.999
      派生身份：999.999.999.999（non-address）

── 提示（1）· 不改变结论，仅供排查 ────────────────
  [提示] FP142 derived-private-allowed（兜底层）
      攻击者 10.0.0.1（private）发送 x-forwarded-for: 127.0.0.1，派生身份落在 loopback 段（根因 dial：derivedClientPrivate；无法受控实验归因）
      复现：对端 10.0.0.1 发送 x-forwarded-for: 127.0.0.1
      派生身份：127.0.0.1（loopback）
      归因：无法用受控实验归因（有害值即默认值）——已降级为提示

退出码：1
```

### 健全策略（sound，退出码 0）

```console
$ node bin/forwardproof.mjs audit examples/fixtures/sound.json
策略：健全网关：信任集只列具体代理主机，走标准算法
结论：✔ sound（结构证明 sound｜见证 0 条｜发现 0 条）

未发现任何可被攻击者利用的构造。
结构证明的每条义务都成立，见证搜索也未能构造出反例。
退出码：0
```

### 声明了模型外行为的策略（unproven，退出码 3 —— 不冒充 sound）

```console
$ node bin/forwardproof.mjs audit examples/fixtures/opaque-parse.json
策略：嵌套 dial 弃权：parse.port 写成 opaque（不能静默当成 strip）
结论：？ unproven（结构证明 unproven｜见证 0 条｜发现 1 条）

── 会改变结论的发现（1）──────────────────────────────
  [未决] FP150 unmodeled-behavior（元层）
      策略声明了模型外行为：parse.port

── 模型外行为（1）────────────────────────────────
  parse.port 被声明为 opaque：这些地方的行为无法从策略文本判读。
  结论为 unproven —— 本工具不把「不知道」当成「没问题」。

退出码：3
```

### `--quiet`：只留结论与退出码

```console
$ node bin/forwardproof.mjs audit examples/fixtures/forgeable.json --quiet
结论：forgeable
退出码：1
```

## 门禁

```bash
npm run gates     # 七道门禁一次跑完
```

| 门禁 | 命令 | 检查什么 |
|---|---|---|
| 测试 | `npm test` | 224 个用例，含受控实验归因与 canonical 一致性网格 |
| 规则同步 | `npm run sync` | 24 条规则码在 rules / witness / audit / README 四处一致 + 14 个模块的依赖分层与 ARCHITECTURE.md 一致 |
| README 命令 | `npm run check:readme` | 4 段 console 逐字节复现、用例数三向对齐、项目树 sha256 前后一致 |
| 变异 | `npm run mutate` | 126 条源码变异全部被杀 + 7 条对账脚本受控实验全部被抓 |
| 压力 | `npm run stress` | 114 条命令 × 3 轮逐字节相同 + 库级重跑 35 项 + 受控实验 5 项 |
| 外部对账 | `npm run crosscheck` | 独立重实现 A–H 网格逐格对账 + O 项实测 `proxy-addr@2.0.8`（未装基准时明确标注跳过，见下） |
| 演示 | `npm run demo` | 5 个场景全过 |

外部对账的 O 项用真实的 `proxy-addr@2.0.8`（Express `req.ip` 的底座）实测，可以先把基准装好：

```bash
mkdir -p /tmp/fp-oracle && cd /tmp/fp-oracle && npm i proxy-addr@2.0.8 forwarded@0.2.0
# 或者用环境变量指向已有基准目录：FORWARDPROOF_ORACLE=/path/to/dir npm run crosscheck
```

基准是可选的：没装时 O 项会明确打印「未安装（… 不可用）—— 跳过实测对账，以独立重实现为准」，不会假装跑过；
A–H 项的独立重实现是常驻基准，不依赖任何外部包。

## 设计取舍（诚实披露）

1. **`parse.multiHeader=last` 与 `parse.empty=stop` 不单独收录规则码。** 实测在 append 型代理拓扑下它们与规范算法等价，只能造出「更保守」的分歧 —— 统一记 `FP143`。宁可少一条规则，也不要一条会误报的规则。

2. **`parse.mapped=literal` 不会绕过私网检查。** 实测确认：私网判定会在归一后重新折叠该地址。故只作字符串形态提示（`FP132`，warning）。

3. **`derivedClientPrivate` 与 `parse.mapped` 无法用受控实验归因。** 它们的有害值就是默认值（铁律：等价变异必然存活）。工具显式标注 `necessity: 'unconditional'` 并降级为提示，而不是假装做了受控实验。

4. **「被遮蔽的缺陷」仍会报出。** 当 `strategy=leftmost` 存在时，信任集完全不起作用 —— 单点回默认看不出必要性。工具改用「隔离该 dial 后重跑见证搜索」的判据，并在报告里标注 `necessity: 'masked'`。

5. **身份归一化与 canonical 有刻意差异。** `proxy-addr` 会把 `203.0.113.7:1234` 原样当身份返回；本项目以「身份必须是地址」为前置条件，故归一掉端口。`crosscheck` 单独记录该差异，同时断言两者的**信任决策**（停在链上哪一项）逐条一致。

## 目录结构

```
src/
  cidr.mjs        纯叶子：IP / CIDR 解析、归一、分类（IPv4-mapped 折叠、IPv6 多写法归一）
  errors.mjs      纯叶子：UsageError / PolicyError / ChainError
  verdict.mjs     纯叶子：三值结论、退出码、严重度 → 结论映射
  rules.mjs       纯叶子：规则表 + 发现构造函数
  version.mjs     纯叶子：版本号（与 package.json 一致）
  policy.mjs      L1：策略校验与归一
  reference.mjs   L1：规范算法参考（与 proxy-addr 同口径，不读任何 dial）
  derive.mjs      L2：策略求值器（只按 dial 走，包括策略自己的 bug）
  proof.mjs       L2：结构证明（只看 dial 的结构关系）
  witness.mjs     L3：见证搜索（构造具体请求、真的跑求值器）
  audit.mjs       L4：审计编排 + 两层证据交叉核对
  report.mjs      L5：text / json / markdown 渲染
  cli.mjs         L6：参数解析、退出码
  index.mjs       公开 API
bin/forwardproof.mjs   CLI 入口
examples/
  demo.mjs        5 个场景的离线演示（每个场景都断言结论与退出码）
  fixtures/       30 个合法策略 + 2 个非法策略
scripts/
  check-rules-sync.mjs       门禁②：规则码在 rules / witness / proof / README 四处一致
  check-readme-commands.mjs  门禁③：console 块逐字节复现 + 用例数三向对齐 + 项目树 sha256
  mutate.mjs                 门禁④：126 条源码变异 + 7 条对账脚本受控实验
  stress.mjs                 门禁⑤：114 条命令 × 3 轮逐字节相同 + 库级重跑 + 受控实验
  crosscheck.mjs             门禁⑥：与 proxy-addr@2.0.8 逐条对账
test/             10 个测试文件，224 个用例（node:test，零运行时依赖）
```

分层依赖见 [ARCHITECTURE.md](ARCHITECTURE.md)。

## 许可

MIT
