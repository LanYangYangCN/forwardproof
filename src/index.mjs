// 公开 API 入口。零运行时依赖。
export { VERSION } from './version.mjs';
export { parseAddress, parseCidr, cidrContains, stripPort, isObfuscated, classify, isPrivate, isLoopback, isLinkLocal, isDocumentation, formatIPv4, formatIPv6, addressKey, sameAddress } from './cidr.mjs';
export { validatePolicy, opaqueDials, SCHEMA, HEADER_KINDS, STRATEGIES, TRUST_MODES, FALLBACKS, PEER_MODES } from './policy.mjs';
export { derivePolicy, trustedCidrsOf, headerValuesOf } from './derive.mjs';
export { resolveReference, classifyElement, chainFromPeer, splitChain, HEADER_PEER } from './reference.mjs';
export { provePolicy } from './proof.mjs';
export { collectWitnesses, WITNESS_KINDS, proxyText, resetDial, isDeviant, dialIsNecessary } from './witness.mjs';
export { auditPolicy, crossCheck } from './audit.mjs';
export { render, renderText, renderJson, renderMarkdown, severityTag, VERDICT_MARK } from './report.mjs';
export { run, parseArgs, loadPolicy, renderRules, renderExplain, USAGE } from './cli.mjs';
export { RULES, RULES_BY_CODE, RULE_ORDER, FORGE_CODES, LAYERS, LAYER_LABELS, SEVERITIES, DECIDING_SEVERITIES, finding } from './rules.mjs';
export { VERDICTS, EXIT_CODES, VERDICT_LABELS, effectOfSeverity, verdictFromFindings, exitCodeForVerdict, combineProofStatuses } from './verdict.mjs';
export { UsageError, PolicyError, ChainError } from './errors.mjs';
