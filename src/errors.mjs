// 纯叶子模块：三类可区分的错误。零内部 import。
// UsageError  → CLI 退出 2（参数 / 输入文件 / JSON 形状问题）
// PolicyError → CLI 退出 2（策略结构不合法：未知字段、枚举值不对、CIDR 写不出来）
// ChainError  → 由调用方决定（头链本身形状不合法，且策略声明 malformed=reject）
//
// 机器码一律走 ERR_USAGE / ERR_POLICY，不复用 FPxxx 规则码命名空间（铁律 148）。

export class UsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'UsageError';
    this.code = 'ERR_USAGE';
  }
}

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
    this.code = 'ERR_POLICY';
  }
}

export class ChainError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ChainError';
    this.code = 'ERR_CHAIN';
  }
}
