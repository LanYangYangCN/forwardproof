// 纯叶子模块：规则表 + 发现构造函数。零内部 import。
//
// ── 收录纪律（铁律 24/83/160/161）──────────────────────────────
//   ① 每条规则码必须配一个**能把它单独隔离出来**的探针：只把该 dial 改回默认值，
//      这类见证必须消失（必要性受控实验，见 src/witness.mjs 的 dialIsNecessary）。
//   ② 严重度只有两档会改变结论：`critical` / `error`。`warning` 是**提示**，
//      不改变结论（否则可用性问题会把 sound 的策略误判成 forgeable，铁律 28/91）。
//   ③ 故意**不收**的观察（无法隔离 → 会误报）：
//      · `parse.multiHeader=last` / `parse.empty=stop`：在 append 型代理拓扑下与规范算法
//        等价，只能造出「更保守」的分歧 → 统一记 FP143；
//      · 把 RFC 7239 `Forwarded` 当 XFF 解析：结果与 FP130/FP131 同源，无法独立隔离；
//      · `parse.mapped=literal` 绕过私网检查：**实测不成立** —— 私网判定会在归一后
//        重新折叠该地址，故只作为字符串形态提示（FP132）。

export const LAYERS = ['anchor', 'trust', 'source', 'parse', 'fallback', 'meta'];

export const LAYER_LABELS = {
  anchor: '锚定层 —— 派生链是否锚定在不可伪造的对端地址上，还是直接信任头里的值',
  trust: '信任集层 —— 哪些地址被当作可信代理；这一层决定「攻击者注入的条目会不会被采纳」',
  source: '来源层 —— 读哪些头、单值头是否覆盖列表头、优先级顺序',
  parse: '解析层 —— 非法条目 / IPv4-mapped / 端口 / 多行头的处理',
  fallback: '兜底层 —— 全部来源都用不上时返回什么（对端 / 空 / 原文）',
  meta: '元层 —— 模型外（opaque）行为或两层证据矛盾时弃权',
};

// 全部合法严重度（含不改变结论的 warning）。index.mjs 对外导出这个表，测试里逐项断言。
export const SEVERITIES = ['critical', 'error', 'warning', 'unproven'];

// 会改变结论的严重度。warning 只进报告、不进结论。
export const DECIDING_SEVERITIES = ['critical', 'error', 'unproven'];

// witness: 'fixture' = 必须被夹具矩阵真实触发；'mutation' = 防御性分支，只在变异 / 注入测试里触发。
// forge: true 表示这条规则本身说明「攻击者能派生出一个不是自己的身份」（可伪造性）。
export const RULES = [
  // ── 锚定层 ────────────────────────────────────────────────────
  { code: 'FP101', layer: 'anchor', severity: 'critical', title: 'trust-all', summary: 'trust.mode=all：任何对端的转发头都被采纳，攻击者直连即可声明任意地址（Express `trust proxy: true` 的等价物）', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP102', layer: 'anchor', severity: 'critical', title: 'leftmost-strategy', summary: 'strategy=leftmost / leftmost-untrusted：身份取转发链最左条目，而上游 append 型代理保留攻击者预置值，身份完全可控', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP103', layer: 'anchor', severity: 'error', title: 'rightmost-strategy', summary: 'strategy=rightmost：身份取头串最右条目。对端是可信代理时它恰好等于真实客户端，但对端未被信任时它就是攻击者自称的地址（正确算法会在对端处停住）', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP104', layer: 'anchor', severity: 'critical', title: 'peer-not-consulted', summary: '对端地址从不参与派生：信任集判定与链起点都来自头，任意对端都能注入', witness: 'fixture', forge: true, witnessKind: 'forged' },

  // ── 信任集层 ──────────────────────────────────────────────────
  { code: 'FP110', layer: 'trust', severity: 'critical', title: 'trusted-public-range', summary: '信任集含公开地址段：攻击者只要位于该段内，其真实地址就被当作可信代理，注入条目被采纳', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP111', layer: 'trust', severity: 'critical', title: 'trust-all-space', summary: '信任集覆盖整个地址空间（0.0.0.0/0 或 ::/0）：等价于信任全部，链上任何条目都会被跳过', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP112', layer: 'trust', severity: 'error', title: 'trusted-loopback', summary: '信任集含回环段：同主机进程或容器网络里的对端会被当作可信代理，其注入条目被采纳', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP113', layer: 'trust', severity: 'critical', title: 'trusted-reserved', summary: '信任集含文档 / 保留段（192.0.2/24 等）：这些地址不可路由，任何声称来自它们的请求都是伪造', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP114', layer: 'trust', severity: 'error', title: 'trust-depth-unbounded', summary: 'trust.mode=count 且计数过大（≥8）：等价于信任全部，链上条目会被一路跳过', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP115', layer: 'trust', severity: 'error', title: 'trust-count-overshoot', summary: '信任跳数大于拓扑里真实存在的代理层数（2–7 跳）：多出来的那一跳落在攻击者可控区域', witness: 'fixture', forge: true, witnessKind: 'forged' },

  // ── 来源层 ────────────────────────────────────────────────────
  { code: 'FP120', layer: 'source', severity: 'critical', title: 'single-override', summary: 'source.singlesOverride=true：单值头（X-Real-IP 等）优先于列表头，攻击者用单值头覆盖掉链式证据', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP121', layer: 'source', severity: 'critical', title: 'single-header-only', summary: '只读单值头：没有链式证据可核对，任何中间层都能直接改写身份', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP122', layer: 'source', severity: 'critical', title: 'single-header-fallback', summary: '列表头缺失时单值头接管身份：上游未覆盖该头时，攻击者直接发送它即可决定身份', witness: 'fixture', forge: true, witnessKind: 'forged' },

  // ── 解析层 ────────────────────────────────────────────────────
  { code: 'FP130', layer: 'parse', severity: 'critical', title: 'malformed-accept-raw', summary: 'parse.malformed=accept-raw：非法条目被原样当身份（`unknown` / `999.999.999.999` 都能成为客户端身份）', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP131', layer: 'parse', severity: 'critical', title: 'malformed-skip', summary: 'parse.malformed=skip：非法条目被跳过而非终止，行走越过它继续往左，最终采纳攻击者预置的条目', witness: 'fixture', forge: true, witnessKind: 'forged' },
  { code: 'FP132', layer: 'parse', severity: 'warning', title: 'mapped-literal', summary: 'parse.mapped=literal：`::ffff:10.0.0.9` 不被折叠，身份字符串与规范实现给出的写法不同（实测**不会**绕过私网检查，故只作提示。**不适用受控实验归因**：折叠与否都会与规范写法不同）', witness: 'fixture', forge: false, witnessKind: 'divergence-normalization' },
  { code: 'FP133', layer: 'parse', severity: 'warning', title: 'port-kept-in-identity', summary: 'parse.port=keep：身份字符串保留端口（`1.2.3.4:1234`）。规范实现同样保留原样，但把它当地址与允许列表比较必然失配', witness: 'fixture', forge: false, witnessKind: 'non-address-identity' },
  { code: 'FP136', layer: 'parse', severity: 'error', title: 'multi-header-first', summary: 'parse.multiHeader=first：只取第一行，append 型代理写入的那一行被丢弃，剩下的正是攻击者预置值', witness: 'fixture', forge: true, witnessKind: 'forged' },

  // ── 兜底层 ────────────────────────────────────────────────────
  { code: 'FP140', layer: 'fallback', severity: 'critical', title: 'fallback-none', summary: 'fallback=none：派生失败返回空值，调用方 `if (!clientIp) allow` 的经典失败模式被打开', witness: 'fixture', forge: true, witnessKind: 'unusable-identity' },
  { code: 'FP141', layer: 'fallback', severity: 'critical', title: 'fallback-literal-header', summary: 'fallback=literal-header：把原始头串原样当身份，等于允许任意字符串成为客户端身份', witness: 'fixture', forge: true, witnessKind: 'non-address-identity' },
  { code: 'FP142', layer: 'fallback', severity: 'warning', title: 'derived-private-allowed', summary: '派生身份允许落在私网 / 回环段：若调用方用身份做「仅内网可访问」式允许列表，`X-Forwarded-For: 127.0.0.1` 会命中。**是否可被外部利用取决于可信代理是覆写还是透传该头**，故只作提示', witness: 'fixture', forge: false, witnessKind: 'private-identity' },
  { code: 'FP143', layer: 'parse', severity: 'warning', title: 'divergence-conservative', summary: '与规范算法在同一请求上给出**不同且更保守**的身份（规范算法能派生的地址被丢弃 / 退化为兜底）：可用性问题，非伪造', witness: 'fixture', forge: false, witnessKind: 'divergence-conservative' },

  // ── 元层 ──────────────────────────────────────────────────────
  { code: 'FP150', layer: 'meta', severity: 'unproven', title: 'unmodeled-behavior', summary: '策略把某个 dial 标为 opaque：该处行为未声明，无法判定（弃权）', witness: 'fixture', forge: false },
  { code: 'FP151', layer: 'meta', severity: 'unproven', title: 'proof-witness-contradiction', summary: '结构证明与见证搜索互相矛盾，或未决义务没有说明原因', witness: 'mutation', forge: false },
];

export const RULES_BY_CODE = new Map(RULES.map((r) => [r.code, r]));
export const RULE_ORDER = new Map(RULES.map((r, i) => [r.code, i]));

// 说明「攻击者能派生出一个不是自己的身份」的规则码。
// 只含**会改变结论**且 forge=true 的码：这些码出现时必须伴随一条 forged 见证，否则两层证据矛盾（FP151）。
export const FORGE_CODES = new Set(
  RULES.filter((r) => r.forge && (r.severity === 'critical' || r.severity === 'error')).map((r) => r.code),
);

export function finding(code, subject, message, witness = null) {
  const rule = RULES_BY_CODE.get(code);
  if (!rule) throw new Error(`未登记的规则码：${code}`);
  return {
    code,
    layer: rule.layer,
    severity: rule.severity,
    title: rule.title,
    subject,
    message,
    ...(witness ? { witness } : {}),
  };
}
