#!/usr/bin/env node
// CLI 入口：把 run() 的结果落到 stdout / stderr，并设置退出码。
// 用 process.exitCode 而不是 process.exit()（铁律 4-9）：管道场景下 process.exit()
// 可能丢掉尚未 flush 的 stdout，CI 会读到半截报告。
import { run } from '../src/cli.mjs';
import { UsageError, PolicyError } from '../src/errors.mjs';
import { EXIT_CODES } from '../src/verdict.mjs';

try {
  const { stdout, exitCode } = run(process.argv.slice(2));
  process.stdout.write(`${stdout}\n`);
  process.exitCode = exitCode;
} catch (e) {
  if (e instanceof UsageError || e instanceof PolicyError) {
    process.stderr.write(`错误：${e.message}\n`);
    process.exitCode = e.code === 'ERR_POLICY' ? EXIT_CODES.USAGE : EXIT_CODES.USAGE;
  } else {
    process.stderr.write(`内部错误：${e?.stack ?? e}\n`);
    process.exitCode = EXIT_CODES.USAGE;
  }
}
