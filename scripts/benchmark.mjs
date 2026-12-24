#!/usr/bin/env node
/**
 * Deterministic & multi-run statistical benchmark for doppo-harness.
 *
 * Usage:
 *   npm run build
 *   node scripts/benchmark.mjs --mock                           # Single-run mock self-check
 *   node scripts/benchmark.mjs --mock --pilot --runs 5          # Multi-run mock pilot (mechanism check)
 *   node scripts/benchmark.mjs --mock --runs 5 --out before.json
 *   node scripts/benchmark.mjs --mock --runs 5 --compare before.json
 *   DOPPO_BENCH_RUN=1 node scripts/benchmark.mjs --pilot --runs 5  # Live API pilot (final gate only)
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { DEFAULT_SETTINGS } from "../dist/config/settings.js";
import { runAgentLoop } from "../dist/core/agent-loop.js";
import { ContextManager } from "../dist/core/context-manager.js";
import { createAiSdkLlmClient } from "../dist/core/llm-client.js";
import { detectModelFamily, getModelProfile } from "../dist/core/model-adapter.js";
import { Session } from "../dist/core/session.js";
import { summarizeAdaptiveMetrics } from "../dist/observability/adaptive-metrics.js";
import {
  buildBenchmarkRunResult,
  buildBenchmarkSuiteReport,
  computePilotVariancePlan,
  computeTokenBreakdown,
  DEFAULT_ALPHA,
  DEFAULT_MDE_RELATIVE_PCT,
  DEFAULT_MDE_SUCCESS_PT,
  DEFAULT_MIN_RUNS_FOR_VERDICT,
  DEFAULT_POWER,
  evaluateBenchmarkGate,
  formatGateResultMarkdown,
  formatPilotPlanMarkdown,
  parseBenchmarkReport,
  redactEndpointForDisplay,
  resolveLiveBenchmarkSettings,
} from "../dist/observability/bench-eval.js";
import { resolvePackageRoot } from "../dist/server/bootstrap.js";
import { createDefaultRegistry } from "../dist/tools/index.js";

function parseArgs(argv) {
  const opts = {
    mock: false,
    pilot: false,
    verbose: false,
    runs: undefined,
    minRuns: DEFAULT_MIN_RUNS_FOR_VERDICT,
    alpha: DEFAULT_ALPHA,
    power: DEFAULT_POWER,
    mdeSuccessPt: DEFAULT_MDE_SUCCESS_PT,
    mdeTokensPct: DEFAULT_MDE_RELATIVE_PCT,
    mdeTurnsPct: DEFAULT_MDE_RELATIVE_PCT,
    provider: undefined,
    model: undefined,
    out: undefined,
    compare: undefined,
    maxSteps: 12,
    maxToolChars: undefined,
    mockScenario: "standard",
    editFormat: "all",
  };
  const VALUE_FLAGS = new Set([
    "--provider",
    "--model",
    "--out",
    "--compare",
    "--max-steps",
    "--max-tool-chars",
    "--mock-scenario",
    "--edit-format",
    "--runs",
    "--min-runs",
    "--alpha",
    "--power",
    "--mde-success",
    "--mde-tokens-pct",
    "--mde-turns-pct",
  ]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--mock") {
      opts.mock = true;
      continue;
    }
    if (a === "--pilot") {
      opts.pilot = true;
      continue;
    }
    if (a === "--verbose") {
      opts.verbose = true;
      continue;
    }
    if (VALUE_FLAGS.has(a)) {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`missing value for ${a}`);
      }
      i += 1;
      if (a === "--provider") {
        opts.provider = value;
      } else if (a === "--model") {
        opts.model = value;
      } else if (a === "--out") {
        opts.out = value;
      } else if (a === "--compare") {
        opts.compare = value;
      } else if (a === "--mock-scenario") {
        if (
          ![
            "standard",
            "deepseek-indent",
            "large-file",
            "edit-verify-baseline",
            "edit-verify-reuse",
            "verified-selection",
          ].includes(value)
        ) {
          throw new Error(
            `--mock-scenario must be standard|deepseek-indent|large-file|edit-verify-baseline|edit-verify-reuse|verified-selection (got: ${value})`,
          );
        }
        opts.mockScenario = value;
      } else if (a === "--edit-format") {
        if (!["all", "edit_file", "edit_range"].includes(value)) {
          throw new Error(
            `--edit-format must be all|edit_file|edit_range (got: ${value})`,
          );
        }
        opts.editFormat = value;
      } else if (a === "--runs") {
        const n = Number(value);
        if (!Number.isInteger(n) || n < 1 || n > 100) {
          throw new Error(`--runs must be an integer in 1..100 (got: ${value})`);
        }
        opts.runs = n;
      } else if (a === "--min-runs") {
        const n = Number(value);
        if (!Number.isInteger(n) || n < 2 || n > 100) {
          throw new Error(
            `--min-runs must be an integer in 2..100 (single-run verdicts are forbidden; got: ${value})`,
          );
        }
        opts.minRuns = n;
      } else if (a === "--alpha") {
        const n = Number(value);
        if (!Number.isFinite(n) || n <= 0.001 || n >= 0.5) {
          throw new Error(`--alpha must be in (0.001, 0.5) (got: ${value})`);
        }
        opts.alpha = n;
      } else if (a === "--power") {
        const n = Number(value);
        if (!Number.isFinite(n) || n <= 0.5 || n >= 0.999) {
          throw new Error(`--power must be in (0.5, 0.999) (got: ${value})`);
        }
        opts.power = n;
      } else if (a === "--mde-success") {
        const n = Number(value);
        if (!Number.isFinite(n) || n <= 0 || n > 100) {
          throw new Error(`--mde-success must be in (0, 100] (got: ${value})`);
        }
        opts.mdeSuccessPt = n;
      } else if (a === "--mde-tokens-pct") {
        const n = Number(value);
        if (!Number.isFinite(n) || n <= 0 || n > 100) {
          throw new Error(`--mde-tokens-pct must be in (0, 100] (got: ${value})`);
        }
        opts.mdeTokensPct = n;
      } else if (a === "--mde-turns-pct") {
        const n = Number(value);
        if (!Number.isFinite(n) || n <= 0 || n > 100) {
          throw new Error(`--mde-turns-pct must be in (0, 100] (got: ${value})`);
        }
        opts.mdeTurnsPct = n;
      } else if (a === "--max-tool-chars") {
        const n = Number(value);
        if (!Number.isInteger(n) || n < 500 || n > 200_000) {
          throw new Error(
            `--max-tool-chars must be an integer in 500..200000 (got: ${value})`,
          );
        }
        opts.maxToolChars = n;
      } else {
        const n = Number(value);
        if (!Number.isInteger(n) || n < 1 || n > 100) {
          throw new Error(`--max-steps must be an integer in 1..100 (got: ${value})`);
        }
        opts.maxSteps = n;
      }
      continue;
    }
    throw new Error(`unknown option: ${a}`);
  }
  return opts;
}

const TASKS = [
  {
    id: "01-read-constant",
    prompt: "config.json の apiVersion の値だけを回答してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "config.json"), JSON.stringify({ apiVersion: "v2.4.1" }, null, 2));
    },
    verify(_dir, answer) {
      return answer.includes("v2.4.1");
    },
    mockScript: [
      { tool: "read_file", args: { path: "config.json" } },
      { final: "v2.4.1" },
    ],
  },
  {
    id: "02-find-file",
    prompt: "src 配下にある target-needle.txt の相対パスを探して回答してください。",
    setup(dir) {
      fs.mkdirSync(path.join(dir, "src", "deep", "nested"), { recursive: true });
      fs.writeFileSync(path.join(dir, "src", "deep", "nested", "target-needle.txt"), "found\n");
    },
    verify(_dir, answer) {
      return answer.replace(/\\/g, "/").includes("src/deep/nested/target-needle.txt");
    },
    mockScript: [
      { tool: "find_files", args: { pattern: "*target-needle*" } },
      { final: "src/deep/nested/target-needle.txt" },
    ],
  },
  {
    id: "03-grep-symbol",
    prompt: "関数 computeTax が定義されているファイル名を回答してください。",
    setup(dir) {
      fs.mkdirSync(path.join(dir, "lib"), { recursive: true });
      fs.writeFileSync(path.join(dir, "lib", "billing.mjs"), "export function computeTax(n) { return n * 0.1; }\n");
      fs.writeFileSync(path.join(dir, "lib", "other.mjs"), "export const x = 1;\n");
    },
    verify(_dir, answer) {
      return answer.includes("billing.mjs");
    },
    mockScript: [
      { tool: "grep_search", args: { pattern: "computeTax" } },
      { final: "lib/billing.mjs" },
    ],
  },
  {
    id: "04-edit-offbyone",
    prompt: "sum.mjs の sumTo(n) が 1..n の合計を返すように off-by-one バグを修正してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "sum.mjs"),
        "export function sumTo(n) {\n  let s = 0;\n  for (let i = 1; i < n; i++) s += i;\n  return s;\n}\n",
      );
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "sum.mjs"), "utf8");
      return code.includes("i <= n");
    },
    mockScript: [
      { tool: "read_file", args: { path: "sum.mjs" } },
      {
        tool: "edit_file",
        args: {
          path: "sum.mjs",
          search: "for (let i = 1; i < n; i++) s += i;",
          replace: "for (let i = 1; i <= n; i++) s += i;",
        },
      },
      { final: "修正しました。" },
    ],
  },
  {
    id: "05-edit-typo",
    prompt: "greet.mjs の 'Helo' を 'Hello' に修正してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "greet.mjs"), "export const greet = (name) => `Helo, ${name}!`;\n");
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "greet.mjs"), "utf8");
      return code.includes("Hello, ${name}!") && !code.includes("Helo");
    },
    mockScript: [
      { tool: "read_file", args: { path: "greet.mjs" } },
      {
        tool: "edit_file",
        args: {
          path: "greet.mjs",
          search: "Helo, ${name}!",
          replace: "Hello, ${name}!",
        },
      },
      { final: "修正しました。" },
    ],
  },
  {
    id: "06-write-new-file",
    prompt: "hello.txt を作成し、内容を 'hello doppo' にしてください。",
    setup() {},
    verify(dir) {
      const p = path.join(dir, "hello.txt");
      return fs.existsSync(p) && fs.readFileSync(p, "utf8").trim() === "hello doppo";
    },
    mockScript: [
      { tool: "write_file", args: { path: "hello.txt", content: "hello doppo\n" } },
      { final: "作成しました。" },
    ],
  },
  {
    id: "07-edit-json",
    prompt: "pkg.json の version を 1.1.0 に更新してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "pkg.json"), JSON.stringify({ name: "demo", version: "1.0.0" }, null, 2) + "\n");
    },
    verify(dir) {
      try {
        const j = JSON.parse(fs.readFileSync(path.join(dir, "pkg.json"), "utf8"));
        return j.version === "1.1.0";
      } catch {
        return false;
      }
    },
    mockScript: [
      { tool: "read_file", args: { path: "pkg.json" } },
      {
        tool: "edit_file",
        args: {
          path: "pkg.json",
          search: '"version": "1.0.0"',
          replace: '"version": "1.1.0"',
        },
      },
      { final: "更新しました。" },
    ],
  },
  {
    id: "08-multi-file-rename",
    prompt: "calc.mjs と index.mjs の関数名 oldCalc を newCalc にリネームしてください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "calc.mjs"), "export function oldCalc(a, b) { return a + b; }\n");
      fs.writeFileSync(path.join(dir, "index.mjs"), "import { oldCalc } from './calc.mjs';\nexport const res = oldCalc(2, 3);\n");
    },
    verify(dir) {
      const a = fs.readFileSync(path.join(dir, "calc.mjs"), "utf8");
      const b = fs.readFileSync(path.join(dir, "index.mjs"), "utf8");
      return a.includes("function newCalc") && b.includes("newCalc(2, 3)") && !a.includes("oldCalc") && !b.includes("oldCalc");
    },
    mockScript: [
      { tool: "read_files", args: { paths: ["calc.mjs", "index.mjs"] } },
      {
        tool: "edit_file",
        args: { path: "calc.mjs", search: "oldCalc", replace: "newCalc" },
      },
      {
        tool: "edit_file",
        args: { path: "index.mjs", search: "oldCalc", replace: "newCalc", replace_all: true },
      },
      { final: "リネームしました。" },
    ],
  },
  {
    id: "09-fix-div-zero",
    prompt: "math.mjs の divide(a, b) で b === 0 のとき null を返すように修正してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "math.mjs"), "export function divide(a, b) {\n  return a / b;\n}\n");
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "math.mjs"), "utf8");
      return code.includes("b === 0") && code.includes("null");
    },
    mockScript: [
      { tool: "read_file", args: { path: "math.mjs" } },
      {
        tool: "edit_file",
        args: {
          path: "math.mjs",
          search: "  return a / b;",
          replace: "  if (b === 0) return null;\n  return a / b;",
        },
      },
      { final: "修正しました。" },
    ],
  },
  {
    id: "10-delete-dead-line",
    prompt: "flags.mjs から DEBUG_FLAG の行を削除してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "flags.mjs"),
        "export const PROD = true;\nexport const DEBUG_FLAG = true;\nexport const VERSION = 1;\n",
      );
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "flags.mjs"), "utf8");
      return !code.includes("DEBUG_FLAG") && code.includes("PROD") && code.includes("VERSION");
    },
    mockScript: [
      { tool: "read_file", args: { path: "flags.mjs" } },
      {
        tool: "edit_file",
        args: {
          path: "flags.mjs",
          search: "export const DEBUG_FLAG = true;\n",
          replace: "",
        },
      },
      { final: "削除しました。" },
    ],
  },
  {
    id: "11-add-helper",
    prompt: "utils.mjs に export function isEven(n) を追加してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "utils.mjs"), "export function isOdd(n) { return n % 2 !== 0; }\n");
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "utils.mjs"), "utf8");
      return code.includes("export function isEven") && code.includes("isOdd");
    },
    mockScript: [
      { tool: "read_file", args: { path: "utils.mjs" } },
      {
        tool: "edit_file",
        args: {
          path: "utils.mjs",
          search: "export function isOdd(n) { return n % 2 !== 0; }",
          replace:
            "export function isOdd(n) { return n % 2 !== 0; }\nexport function isEven(n) { return n % 2 === 0; }",
        },
      },
      { final: "追加しました。" },
    ],
  },
  {
    id: "12-fix-and-verify-test",
    prompt: "double.mjs のバグを修正し、node test.mjs が成功することを確認してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "double.mjs"), "export function double(x) { return x + 1; }\n");
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './double.mjs';\nassert.equal(double(5), 10);\nassert.equal(double(0), 0);\nconsole.log('OK');\n",
      );
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "test.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("OK");
      } catch {
        return false;
      }
    },
    mockScript: [
      { tool: "read_file", args: { path: "double.mjs" } },
      {
        tool: "edit_file",
        args: {
          path: "double.mjs",
          search: "return x + 1;",
          replace: "return x * 2;",
        },
      },
      { final: "修正して確認しました。" },
    ],
  },
];

const DEEPSEEK_INDENT_TASKS = [
  {
    id: "ds-01-indent-spaces-4vs2",
    prompt: "service.ts の return count; を return count + 1; に修正してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "service.ts"),
        [
          "export function nextCount(items: string[]): number {",
          "  const count = items.length;",
          "  if (count > 0) {",
          "    return count;",
          "  }",
          "  return 0;",
          "}",
          "",
        ].join("\n"),
      );
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "service.ts"), "utf8");
      return code.includes("  if (count > 0) {\n    return count + 1;\n  }");
    },
    mockScript: [
      { tool: "read_file", args: { path: "service.ts" } },
      {
        tool: "edit_file",
        args: {
          path: "service.ts",
          // DeepSeek-style wrong indentation (4 spaces instead of 2)
          search: "    if (count > 0) {\n        return count;\n    }",
          replace: "    if (count > 0) {\n        return count + 1;\n    }",
        },
      },
      { final: "修正しました。" },
    ],
  },
  {
    id: "ds-02-indent-tabs-vs-spaces",
    prompt: "tabbed.ts の label を 'ready' に変更してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "tabbed.ts"),
        "export function status() {\n\tconst label = 'init';\n\treturn label;\n}\n",
      );
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "tabbed.ts"), "utf8");
      return code.includes("\tconst label = 'ready';\n\treturn label;");
    },
    mockScript: [
      { tool: "read_file", args: { path: "tabbed.ts" } },
      {
        tool: "edit_file",
        args: {
          path: "tabbed.ts",
          search: "  const label = 'init';\n  return label;",
          replace: "  const label = 'ready';\n  return label;",
        },
      },
      { final: "ready" },
    ],
  },
  {
    id: "ds-03-concise-answer-after-read",
    prompt: "meta.json の tag を回答してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "meta.json"), JSON.stringify({ tag: "alpha-9" }, null, 2));
    },
    verify(_dir, answer) {
      return answer.includes("alpha-9");
    },
    mockScript: [
      { tool: "read_file", args: { path: "meta.json" } },
      { final: "alpha-9" },
    ],
  },
];

const LARGE_FILE_TASKS = [
  {
    id: "lf-01-mid-file-edit",
    prompt: "big.ts の中盤にある TARGET_VALUE を 999 に修正してください。",
    setup(dir) {
      // ~201 lines (~12.8k chars): fits intact under 16,000 chars, but gets
      // middle-truncated under 8,000 chars so the model must issue a range read.
      const lines = [];
      for (let i = 1; i <= 100; i++) {
        lines.push(`export const padBefore_${i} = "${"x".repeat(28)}_${i}";`);
      }
      lines.push("export const TARGET_VALUE = 123;");
      for (let i = 1; i <= 100; i++) {
        lines.push(`export const padAfter_${i} = "${"y".repeat(28)}_${i}";`);
      }
      fs.writeFileSync(path.join(dir, "big.ts"), lines.join("\n") + "\n");
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "big.ts"), "utf8");
      return code.includes("export const TARGET_VALUE = 999;");
    },
    adaptiveMock: true,
  },
];

const EDIT_VERIFY_SPECS = [
  {
    id: "ev-01-double-bug",
    prompt: "double.mjs のバグを修正し、node test.mjs が成功することを確認してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "double.mjs"), "export function double(x) { return x + 1; }\n");
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './double.mjs';\nassert.equal(double(5), 10);\nassert.equal(double(0), 0);\nconsole.log('OK');\n",
      );
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "test.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("OK");
      } catch {
        return false;
      }
    },
    readPath: "double.mjs",
    editArgs: { path: "double.mjs", search: "return x + 1;", replace: "return x * 2;" },
    verifyCommand: "node test.mjs",
  },
  {
    id: "ev-02-sum-offbyone",
    prompt: "sum.mjs の off-by-one バグを修正し、node check.mjs で検証してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "sum.mjs"),
        "export function sumTo(n) {\n  let s = 0;\n  for (let i = 1; i < n; i++) s += i;\n  return s;\n}\n",
      );
      fs.writeFileSync(
        path.join(dir, "check.mjs"),
        "import assert from 'node:assert/strict';\nimport { sumTo } from './sum.mjs';\nassert.equal(sumTo(5), 15);\nassert.equal(sumTo(1), 1);\nconsole.log('SUM_OK');\n",
      );
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "check.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("SUM_OK");
      } catch {
        return false;
      }
    },
    readPath: "sum.mjs",
    editArgs: {
      path: "sum.mjs",
      search: "for (let i = 1; i < n; i++) s += i;",
      replace: "for (let i = 1; i <= n; i++) s += i;",
    },
    verifyCommand: "node check.mjs",
  },
  {
    id: "ev-03-clamp-bounds",
    prompt: "clamp.mjs の上限処理を修正し、node verify.mjs が通ることを確認してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "clamp.mjs"),
        "export function clamp(v, lo, hi) {\n  if (v < lo) return lo;\n  if (v > hi) return lo;\n  return v;\n}\n",
      );
      fs.writeFileSync(
        path.join(dir, "verify.mjs"),
        "import assert from 'node:assert/strict';\nimport { clamp } from './clamp.mjs';\nassert.equal(clamp(15, 0, 10), 10);\nassert.equal(clamp(-3, 0, 10), 0);\nassert.equal(clamp(4, 0, 10), 4);\nconsole.log('CLAMP_OK');\n",
      );
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "verify.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("CLAMP_OK");
      } catch {
        return false;
      }
    },
    readPath: "clamp.mjs",
    editArgs: {
      path: "clamp.mjs",
      search: "  if (v > hi) return lo;",
      replace: "  if (v > hi) return hi;",
    },
    verifyCommand: "node verify.mjs",
  },
  {
    id: "ev-04-div-zero-guard",
    prompt: "math.mjs のゼロ除算ガードを追加し、node test.mjs で検証してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "math.mjs"), "export function divide(a, b) {\n  return a / b;\n}\n");
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { divide } from './math.mjs';\nassert.equal(divide(6, 2), 3);\nassert.equal(divide(6, 0), null);\nconsole.log('DIV_OK');\n",
      );
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "test.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("DIV_OK");
      } catch {
        return false;
      }
    },
    readPath: "math.mjs",
    editArgs: {
      path: "math.mjs",
      search: "  return a / b;",
      replace: "  if (b === 0) return null;\n  return a / b;",
    },
    verifyCommand: "node test.mjs",
  },
  {
    id: "ev-05-parse-trim",
    prompt: "parse.mjs の空白トリム漏れを修正し、node test.mjs で検証してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "parse.mjs"),
        "export function parseList(raw) {\n  return raw.split(',').filter(Boolean);\n}\n",
      );
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { parseList } from './parse.mjs';\nassert.deepEqual(parseList(' a , b , '), ['a', 'b']);\nconsole.log('PARSE_OK');\n",
      );
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "test.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("PARSE_OK");
      } catch {
        return false;
      }
    },
    readPath: "parse.mjs",
    editArgs: {
      path: "parse.mjs",
      search: "  return raw.split(',').filter(Boolean);",
      replace: "  return raw.split(',').map((s) => s.trim()).filter(Boolean);",
    },
    verifyCommand: "node test.mjs",
  },
  {
    id: "ev-06-json-bump",
    prompt: "pkg.json の version を 2.0.0 に更新し、node check.mjs で検証してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "pkg.json"),
        JSON.stringify({ name: "demo", version: "1.9.0" }, null, 2) + "\n",
      );
      fs.writeFileSync(
        path.join(dir, "check.mjs"),
        "import fs from 'node:fs';\nimport assert from 'node:assert/strict';\nconst pkg = JSON.parse(fs.readFileSync('pkg.json', 'utf8'));\nassert.equal(pkg.version, '2.0.0');\nconsole.log('PKG_OK');\n",
      );
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "check.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("PKG_OK");
      } catch {
        return false;
      }
    },
    readPath: "pkg.json",
    editArgs: {
      path: "pkg.json",
      search: '"version": "1.9.0"',
      replace: '"version": "2.0.0"',
    },
    verifyCommand: "node check.mjs",
  },
];

function buildEditVerifyTasks(withReuse) {
  return EDIT_VERIFY_SPECS.map((spec) => ({
    id: spec.id,
    prompt: spec.prompt,
    setup: spec.setup,
    verify: spec.verify,
    mockScript: withReuse
      ? [
          { tool: "read_file", args: { path: spec.readPath } },
          {
            tool: "edit_file",
            args: {
              ...spec.editArgs,
              verify_on_success: { command: spec.verifyCommand },
            },
          },
          { final: "修正して検証コマンドの成功を確認しました。" },
        ]
      : [
          { tool: "read_file", args: { path: spec.readPath } },
          { tool: "edit_file", args: spec.editArgs },
          { tool: "bash", args: { command: spec.verifyCommand } },
          { final: "修正して検証コマンドの成功を確認しました。" },
        ],
  }));
}

const VERIFIED_SELECTION_TASKS = [
  {
    id: "vs-01-exact-block",
    prompt: "sum.mjs の sumTo(n) を修正してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "sum.mjs"),
        "export function sumTo(n) {\n  let s = 0;\n  for (let i = 1; i < n; i++) s += i;\n  return s;\n}\n",
      );
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "sum.mjs"), "utf8");
      return code.includes("i <= n");
    },
    mockScript: [
      { tool: "read_file", args: { path: "sum.mjs" } },
      {
        tool: "edit_range",
        args: {
          path: "sum.mjs",
          start_line: 2,
          end_line: 4,
          start_text: "  let s = 0;",
          end_text: "  return s;",
          new_content: "  let s = 0;\n  for (let i = 1; i <= n; i++) s += i;\n  return s;",
        },
      },
      { final: "修正しました。" },
    ],
  },
  {
    id: "vs-02-shift-absorbed",
    prompt: "calc.mjs の multiply を修正してください。",
    setup(dir) {
      fs.writeFileSync(
        path.join(dir, "calc.mjs"),
        [
          "// header 1",
          "// header 2",
          "export function multiply(a, b) {",
          "  const res = a + b;",
          "  return res;",
          "}",
          "",
        ].join("\n"),
      );
    },
    verify(dir) {
      const code = fs.readFileSync(path.join(dir, "calc.mjs"), "utf8");
      return code.includes("a * b");
    },
    mockScript: [
      { tool: "read_file", args: { path: "calc.mjs" } },
      {
        tool: "edit_range",
        args: {
          path: "calc.mjs",
          // Shifted by -2 (actual range is L3-L6, within ±3 tolerance)
          start_line: 1,
          end_line: 4,
          start_text: "export function multiply(a, b) {",
          end_text: "}",
          new_content: "export function multiply(a, b) {\n  const res = a * b;\n  return res;\n}",
        },
      },
      { final: "修正しました。" },
    ],
  },
  {
    id: "vs-03-batch-multi-file",
    prompt: "a.mjs と b.mjs を同時に更新してください。",
    setup(dir) {
      fs.writeFileSync(path.join(dir, "a.mjs"), "export const oldName = 1;\n");
      fs.writeFileSync(path.join(dir, "b.mjs"), "import { oldName } from './a.mjs';\nexport const val = oldName + 1;\n");
    },
    verify(dir) {
      const a = fs.readFileSync(path.join(dir, "a.mjs"), "utf8");
      const b = fs.readFileSync(path.join(dir, "b.mjs"), "utf8");
      return a.includes("newName") && b.includes("newName") && !a.includes("oldName") && !b.includes("oldName");
    },
    mockScript: [
      { tool: "read_files", args: { paths: ["a.mjs", "b.mjs"] } },
      {
        tool: "edit_range",
        args: {
          edits: [
            {
              path: "a.mjs",
              start_line: 1,
              end_line: 1,
              start_text: "export const oldName = 1;",
              end_text: "export const oldName = 1;",
              new_content: "export const newName = 1;",
            },
            {
              path: "b.mjs",
              start_line: 1,
              end_line: 2,
              start_text: "import { oldName } from './a.mjs';",
              end_text: "export const val = oldName + 1;",
              new_content: "import { newName } from './a.mjs';\nexport const val = newName + 1;",
            },
          ],
        },
      },
      { final: "一括更新しました。" },
    ],
  },
];

function createAdaptiveLargeFileMock() {
  let step = 0;
  return {
    async streamTurn(req, onDelta) {
      step += 1;
      const toolTexts = req.messages
        .filter((m) => m.role === "tool")
        .map((m) => (typeof m.output === "string" ? m.output : JSON.stringify(m)));
      const sawTarget = toolTexts.some((t) => t.includes("TARGET_VALUE = 123"));
      const didEdit = toolTexts.some((t) => t.includes("edited ") && t.includes("big.ts"));
      const approxIn = Math.round(JSON.stringify(req.messages).length / 4);
      if (didEdit) {
        onDelta("TARGET_VALUE を 999 に更新しました。");
        return {
          text: "TARGET_VALUE を 999 に更新しました。",
          toolCalls: [],
          usage: {
            inputTokens: approxIn,
            outputTokens: 20,
            totalTokens: approxIn + 20,
            cachedInputTokens: Math.floor(approxIn * 0.6),
          },
        };
      }
      if (step === 1) {
        return {
          text: "",
          toolCalls: [
            { id: "lf_1", name: "read_file", arguments: JSON.stringify({ path: "big.ts" }) },
          ],
          usage: { inputTokens: approxIn, outputTokens: 20, totalTokens: approxIn + 20, cachedInputTokens: 0 },
        };
      }
      if (!sawTarget) {
        // Middle of file was truncated out: model must spend an extra turn reading offset 95..110.
        return {
          text: "",
          toolCalls: [
            {
              id: `lf_${step}`,
              name: "read_file",
              arguments: JSON.stringify({ path: "big.ts", offset: 95, limit: 20 }),
            },
          ],
          usage: {
            inputTokens: approxIn,
            outputTokens: 20,
            totalTokens: approxIn + 20,
            cachedInputTokens: Math.floor(approxIn * 0.5),
          },
        };
      }
      return {
        text: "",
        toolCalls: [
          {
            id: `lf_${step}`,
            name: "edit_file",
            arguments: JSON.stringify({
              path: "big.ts",
              search: "export const TARGET_VALUE = 123;",
              replace: "export const TARGET_VALUE = 999;",
            }),
          },
        ],
        usage: {
          inputTokens: approxIn,
          outputTokens: 25,
          totalTokens: approxIn + 25,
          cachedInputTokens: Math.floor(approxIn * 0.6),
        },
      };
    },
  };
}

function createMockLlm(script) {
  let step = 0;
  return {
    async streamTurn(_req, onDelta) {
      const current = script[step++] ?? { final: "done" };
      if (current.tool) {
        return {
          text: "",
          toolCalls: [
            {
              id: `bench_call_${step}`,
              name: current.tool,
              arguments: JSON.stringify(current.args),
            },
          ],
          usage: { inputTokens: 120, outputTokens: 25, totalTokens: 145, cachedInputTokens: 60 },
        };
      }
      onDelta(current.final);
      return {
        text: current.final,
        toolCalls: [],
        usage: { inputTokens: 150, outputTokens: 20, totalTokens: 170, cachedInputTokens: 90 },
      };
    },
  };
}

function formatFailureCategories(counts) {
  const entries = Object.entries(counts || {}).filter(([, n]) => typeof n === "number" && n > 0);
  if (entries.length === 0) return "none";
  return entries.map(([k, n]) => `${k}:${n}`).join(", ");
}

async function runSingleSuitePass({
  runIndex,
  activeTasks,
  baseSettings,
  modelFamily,
  opts,
  noopLogger,
  allMetrics,
}) {
  const startedAtIso = new Date().toISOString();
  const runMetrics = [];
  const taskResults = [];

  for (const task of activeTasks) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), `doppo-bench-r${runIndex}-${task.id}-`));
    const startedAt = Date.now();
    const taskMetrics = [];
    const taskMetricsWriter = {
      filePath: "",
      async write(entry) {
        taskMetrics.push(entry);
        runMetrics.push(entry);
        allMetrics.push(entry);
      },
    };
    let toolCalls = 0;
    let toolErrors = 0;
    let circuitTrips = 0;
    let answer = "";

    try {
      task.setup(dir);
      const session = new Session();
      session.push({ role: "user", content: task.prompt });
      const registry = createDefaultRegistry();
      const llmClient = opts.mock
        ? task.adaptiveMock
          ? createAdaptiveLargeFileMock()
          : createMockLlm(task.mockScript)
        : createAiSdkLlmClient(baseSettings);

      const loopResult = await runAgentLoop({
        session,
        settings: baseSettings,
        rootDir: dir,
        llmClient,
        registry,
        contextManager: new ContextManager(),
        logger: noopLogger,
        adaptiveMetrics: taskMetricsWriter,
        ...(opts.maxToolChars !== undefined
          ? { maxToolOutputCharsOverride: opts.maxToolChars }
          : {}),
        ...(opts.editFormat !== "all" ? { editFormat: opts.editFormat } : {}),
        abortSignal: new AbortController().signal,
        enableModelAdaptation: !opts.mock || opts.provider !== undefined || opts.model !== undefined,
        // Benchmark runs inside isolated throwaway temp dirs.
        requestBashApproval: async () => ({ approved: true }),
        emit(ev) {
          if (ev.type === "delta") answer += ev.text;
          else if (ev.type === "tool-start") toolCalls += 1;
          else if (ev.type === "tool-end" && ev.ok === false) toolErrors += 1;
          else if (ev.type === "circuit-status" && ev.state === "tripped") circuitTrips += 1;
        },
      });

      const passed = Boolean(task.verify(dir, answer));
      const taskFamilySummary = summarizeAdaptiveMetrics(taskMetrics)[modelFamily];
      const failureError = !passed
        ? loopResult.error || `verification failed (endReason=${loopResult.endReason})`
        : undefined;
      taskResults.push({
        id: task.id,
        passed,
        endReason: loopResult.endReason,
        turns: loopResult.totalTurns,
        skippedModelCalls: loopResult.skippedModelCalls ?? 0,
        toolCalls,
        toolErrors,
        failureCounts: taskFamilySummary?.failureCounts ?? {},
        circuitTrips,
        tokens: computeTokenBreakdown(loopResult.usage),
        elapsedMs: Date.now() - startedAt,
        ...(failureError ? { error: failureError } : {}),
      });
    } catch (err) {
      // One task failing (setup throw, loop crash, verify crash) records a
      // failed result instead of aborting the whole benchmark run.
      const taskFamilySummary = summarizeAdaptiveMetrics(taskMetrics)[modelFamily];
      taskResults.push({
        id: task.id,
        passed: false,
        endReason: "error",
        turns: 0,
        skippedModelCalls: 0,
        toolCalls,
        toolErrors,
        failureCounts: taskFamilySummary?.failureCounts ?? {},
        circuitTrips,
        tokens: computeTokenBreakdown(undefined),
        elapsedMs: Date.now() - startedAt,
        error: err instanceof Error ? err.message : String(err),
      });
    } finally {
      fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  }

  const runFamilySummary = summarizeAdaptiveMetrics(runMetrics)[modelFamily];
  return buildBenchmarkRunResult({
    runIndex,
    startedAt: startedAtIso,
    tasks: taskResults,
    indentAbsorptions: runFamilySummary?.indentAbsorptions ?? 0,
  });
}

async function runBenchmark() {
  const opts = parseArgs(process.argv.slice(2));
  const effectiveRuns = opts.runs ?? (opts.pilot ? 5 : 1);

  if (!opts.mock && process.env.DOPPO_BENCH_RUN !== "1") {
    console.error(
      "Refusing to make live API calls without DOPPO_BENCH_RUN=1. Pass --mock for a zero-cost self-check.",
    );
    process.exit(2);
  }

  let baseSettings = { ...DEFAULT_SETTINGS, max_steps: opts.maxSteps };
  let liveConfigInfo = null;
  if (!opts.mock) {
    const resolved = resolveLiveBenchmarkSettings({
      maxSteps: opts.maxSteps,
      packageRoot: resolvePackageRoot(),
      ...(opts.provider !== undefined ? { provider: opts.provider } : {}),
      ...(opts.model !== undefined ? { model: opts.model } : {}),
    });
    baseSettings = resolved.settings;
    liveConfigInfo = {
      configPath: resolved.configPath,
      endpoint: redactEndpointForDisplay(baseSettings.endpoint_url),
      hasApiKey: resolved.hasApiKey,
    };
  } else {
    if (opts.provider) baseSettings.provider = opts.provider;
    if (opts.model) baseSettings.model = opts.model;
  }

  const activeTasks =
    opts.mock && opts.mockScenario === "deepseek-indent"
      ? DEEPSEEK_INDENT_TASKS
      : opts.mock && opts.mockScenario === "large-file"
        ? LARGE_FILE_TASKS
        : opts.mock && opts.mockScenario === "edit-verify-baseline"
          ? buildEditVerifyTasks(false)
          : opts.mock && opts.mockScenario === "edit-verify-reuse"
            ? buildEditVerifyTasks(true)
            : opts.mock && opts.mockScenario === "verified-selection"
              ? VERIFIED_SELECTION_TASKS
              : TASKS;

  const modelFamily = detectModelFamily(baseSettings);
  const modelProfile = getModelProfile(baseSettings);
  const effectiveMaxToolChars = opts.maxToolChars ?? modelProfile.maxToolOutputChars;
  const noopLogger = { filePath: "", async write() {} };

  const allMetrics = [];
  const runs = [];
  for (let runIndex = 1; runIndex <= effectiveRuns; runIndex++) {
    const runResult = await runSingleSuitePass({
      runIndex,
      activeTasks,
      baseSettings,
      modelFamily,
      opts,
      noopLogger,
      allMetrics,
    });
    runs.push(runResult);
  }

  const report = buildBenchmarkSuiteReport({
    mode: opts.mock ? "mock" : "live",
    scenario: opts.mock ? opts.mockScenario : "live",
    provider: baseSettings.provider,
    model: baseSettings.model,
    modelFamily,
    maxToolOutputChars: effectiveMaxToolChars,
    taskIds: activeTasks.map((t) => t.id),
    runs,
  });
  const agg = report.aggregate;
  const editFormatLabel = opts.editFormat !== "all" ? `, editFormat=${opts.editFormat}` : "";

  console.log(
    `\n# doppo-harness benchmark (${report.mode}/${report.scenario}: ${report.provider}/${report.model}, family=${report.modelFamily}, maxToolChars=${report.maxToolOutputChars}${editFormatLabel}, runs=${report.runCount})\n`,
  );
  if (liveConfigInfo) {
    console.log(
      `Config: ${liveConfigInfo.configPath} | endpoint=${liveConfigInfo.endpoint} | apiKey=${liveConfigInfo.hasApiKey ? "configured" : "not-required"}\n`,
    );
  }

  if (report.runCount === 1) {
    const run = report.runs[0];
    console.log("| Task | Pass | Turns | Skipped | Tools | Errors | Uncached | Cached | Out | Total Tok | Time |");
    console.log("| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |");
    for (const r of run.tasks) {
      console.log(
        `| ${r.id} | ${r.passed ? "PASS" : "FAIL"} | ${r.turns} | ${r.skippedModelCalls} | ${r.toolCalls} | ${r.toolErrors} | ${r.tokens.uncachedInputTokens} | ${r.tokens.cachedInputTokens} | ${r.tokens.outputTokens} | ${r.tokens.totalTokens} | ${r.elapsedMs}ms |` +
          (r.error ? ` — error: ${r.error}` : ""),
      );
    }
    console.log(
      `\nSummary: ${run.passedTasks}/${run.totalTasks} (${run.successRate}%) | turns=${run.totalTurns} (avg=${run.avgTurns}) | skippedModelCalls=${run.skippedModelCalls} | tools=${run.totalToolCalls} | errors=${run.totalToolErrors} | indentAbsorbed=${run.indentAbsorptions} | tokens=${run.tokens.totalTokens} (uncached=${run.tokens.uncachedInputTokens}, cached=${run.tokens.cachedInputTokens}, out=${run.tokens.outputTokens}, avg=${run.avgTokens}) | time=${run.elapsedMs}ms\n`,
    );
  } else {
    // Quiet on success: compact 1-line-per-run table by default.
    console.log("| Run | Pass | Rate | Turns | Skipped | Uncached | Cached | Out | Total Tok | Errors | Failure Categories | Time |");
    console.log("| ---: | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |");
    for (const run of report.runs) {
      console.log(
        `| ${run.runIndex} | ${run.passedTasks}/${run.totalTasks} | ${run.successRate}% | ${run.totalTurns} | ${run.skippedModelCalls} | ${run.tokens.uncachedInputTokens} | ${run.tokens.cachedInputTokens} | ${run.tokens.outputTokens} | ${run.tokens.totalTokens} | ${run.totalToolErrors} | ${formatFailureCategories(run.failureCounts)} | ${run.elapsedMs}ms |`,
      );
      if (opts.verbose) {
        for (const t of run.tasks) {
          console.log(
            `  - [run ${run.runIndex}] ${t.id}: ${t.passed ? "PASS" : "FAIL"} turns=${t.turns} tok=${t.tokens.totalTokens} err=${t.toolErrors}`,
          );
        }
      }
    }
    const pass3Label = agg.passPow3 === null ? "N/A (<3 runs)" : `${agg.passPow3}%`;
    const sdRateLabel = agg.sdSuccessRate === null ? "N/A" : `${agg.sdSuccessRate}pt`;
    const sdTokLabel = agg.sdTokens === null ? "N/A" : String(agg.sdTokens);
    const sdTurnLabel = agg.sdTurns === null ? "N/A" : String(agg.sdTurns);
    console.log("");
    console.log(
      `Aggregate (${report.runCount} runs, ${agg.totalTasks} tasks/run): meanSuccessRate=${agg.meanSuccessRate}% (σ=${sdRateLabel}) | pass^3=${pass3Label} | allRunsPass=${agg.allRunsPassRate}% | medianTurns=${agg.medianTurns} (mean=${agg.meanTurns}, σ=${sdTurnLabel}) | medianTokens=${agg.medianTokens} (mean=${agg.meanTokens}, σ=${sdTokLabel}; med uncached=${agg.medianUncachedInputTokens}, cached=${agg.medianCachedInputTokens}, out=${agg.medianOutputTokens}) | skippedModelCalls=${agg.totalSkippedModelCalls} (avg=${agg.meanSkippedModelCalls}/run) | failureCategories=${formatFailureCategories(agg.failureCounts)} | failedRuns=${agg.failedRunCount}/${report.runCount}\n`,
    );
  }

  const allFamilySummary = summarizeAdaptiveMetrics(allMetrics)[modelFamily];
  const editToolEntries = Object.entries(allFamilySummary?.editTools ?? {});
  if (editToolEntries.length > 0) {
    console.log("### Edit Tool Metrics (adaptive-metrics)\n");
    console.log("| Edit Tool | Calls | 1st-Attempt Success | Match Modes | Failure Categories |");
    console.log("| --- | ---: | ---: | --- | --- |");
    for (const [toolName, stat] of editToolEntries) {
      const firstRate =
        stat.firstAttemptSuccessRate === null
          ? "N/A"
          : `${stat.firstAttemptSuccesses}/${stat.firstAttempts} (${stat.firstAttemptSuccessRate}%)`;
      const modes = formatFailureCategories(stat.matchModes);
      const failures = formatFailureCategories(stat.failureCounts);
      console.log(`| ${toolName} | ${stat.calls} | ${firstRate} | ${modes} | ${failures} |`);
    }
    console.log("");
  }

  // Detailed on failure: emit per-task breakdown only for failed runs.
  const failedRuns = report.runs.filter((r) => r.failures.length > 0);
  if (failedRuns.length > 0) {
    console.log("### Failed Run Details\n");
    for (const run of failedRuns) {
      for (const f of run.failures) {
        console.log(
          `- Run #${run.runIndex} | task=${f.taskId} | endReason=${f.endReason} | categories=${formatFailureCategories(f.failureCategories)}` +
            (f.error ? ` | error=${f.error}` : ""),
        );
      }
    }
    console.log("");
  }

  if (opts.pilot || report.runCount >= 2) {
    const plan = computePilotVariancePlan(report, {
      alpha: opts.alpha,
      power: opts.power,
      mdeSuccessPt: opts.mdeSuccessPt,
      mdeTokensPct: opts.mdeTokensPct,
      mdeTurnsPct: opts.mdeTurnsPct,
      minFloor: opts.minRuns,
    });
    console.log(formatPilotPlanMarkdown(plan));
  }

  let gateResult = null;
  if (opts.compare) {
    let rawBefore;
    try {
      rawBefore = JSON.parse(fs.readFileSync(opts.compare, "utf8"));
    } catch (err) {
      throw new Error(
        `Failed to read/parse --compare file "${opts.compare}": ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    const beforeReport = parseBenchmarkReport(rawBefore);
    gateResult = evaluateBenchmarkGate(beforeReport, report, {
      minRuns: opts.minRuns,
      alpha: opts.alpha,
    });
    console.log(formatGateResultMarkdown(gateResult, opts.compare));
  }

  if (opts.out) {
    fs.writeFileSync(opts.out, JSON.stringify(report, null, 2) + "\n", {
      encoding: "utf8",
      mode: 0o600,
    });
    console.log(`Wrote local JSON report (schema v${report.schemaVersion}) to ${opts.out}`);
  }

  if (gateResult) {
    if (gateResult.verdict === "regressed" || gateResult.verdict === "invalid_comparison") {
      process.exit(1);
    }
    return;
  }

  if (agg.failedRunCount > 0 && !opts.pilot) {
    process.exit(1);
  }
}

runBenchmark().catch((err) => {
  console.error(err);
  process.exit(1);
});
