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
import { runSubagent } from "../dist/core/subagent.js";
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
import { HARD_DEV_TASKS, HARD_EVAL_TASKS } from "./bench-hard-tasks.mjs";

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
    maxStepsExplicit: false,
    maxToolChars: undefined,
    mockScenario: "standard",
    suite: "standard",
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
    "--suite",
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
      } else if (a === "--suite") {
        if (
          !["standard", "long", "all", "hard-dev", "hard-eval"].includes(value)
        ) {
          throw new Error(
            `--suite must be standard|long|all|hard-dev|hard-eval (got: ${value})`,
          );
        }
        opts.suite = value;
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
        opts.maxStepsExplicit = true;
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

function writeFiles(dir, files) {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
}

function buildNoisyLog(runLabel, totalLines, markers) {
  const lines = [];
  for (let i = 1; i <= totalLines; i++) {
    const ts = `2026-12-20T0${Math.floor(i / 60)}:${String(i % 60).padStart(2, "0")}:00.000Z`;
    if (markers[i]) {
      lines.push(`${ts} ${markers[i]}`);
    } else {
      lines.push(
        `${ts} INFO [worker-${runLabel}] seq=${i} tenant=t${(i % 7) + 1} job=sync-metrics durationMs=${12 + (i % 40)} status=200 payloadBytes=${256 + (i % 512)}`,
      );
    }
  }
  return lines.join("\n") + "\n";
}

const LONG_HORIZON_TASKS = [
  {
    id: "13-long-multi-module-bugfix",
    maxSteps: 30,
    prompt:
      "注文計算モジュール群のテスト（node tests/checkout.test.mjs）が複数のバグで失敗しています。関連モジュールを調査し、すべてのテストが通るように修正して検証してください。",
    setup(dir) {
      writeFiles(dir, {
        "config/rates.mjs": [
          "export const TAX_RATE = 0.10;",
          "export const VIP_DISCOUNT_RATE = 0.10;",
          "export const FREE_SHIPPING_THRESHOLD = 5000;",
          "export const STANDARD_SHIPPING_FEE = 500;",
          "",
        ].join("\n"),
        "utils/currency.mjs": [
          "export function floorYen(amount) {",
          "  return Math.floor(amount);",
          "}",
          "export function clampNonNegative(amount) {",
          "  return amount < 0 ? 0 : amount;",
          "}",
          "",
        ].join("\n"),
        "services/discount.mjs": [
          "import { VIP_DISCOUNT_RATE } from '../config/rates.mjs';",
          "import { floorYen } from '../utils/currency.mjs';",
          "",
          "// Spec: apply VIP 10% discount first (floored), then subtract fixed couponAmount, clamped to >= 0.",
          "export function applyDiscounts(subtotal, options = {}) {",
          "  const coupon = options.couponAmount ?? 0;",
          "  let amount = subtotal - coupon;",
          "  if (options.isVip) {",
          "    amount = floorYen(amount * (1 - VIP_DISCOUNT_RATE));",
          "  }",
          "  return amount;",
          "}",
          "",
        ].join("\n"),
        "services/tax.mjs": [
          "import { TAX_RATE } from '../config/rates.mjs';",
          "",
          "// Spec: exclude exempt items, apply proportional discount ratio, then Math.floor(taxable * TAX_RATE).",
          "export function calculateTax(items, discountRatio = 1) {",
          "  const raw = items.reduce((sum, item) => sum + item.price * item.qty, 0);",
          "  const taxable = raw * discountRatio;",
          "  return Math.ceil(taxable * TAX_RATE);",
          "}",
          "",
        ].join("\n"),
        "services/shipping.mjs": [
          "import { FREE_SHIPPING_THRESHOLD, STANDARD_SHIPPING_FEE } from '../config/rates.mjs';",
          "",
          "// Spec: free shipping when discountedSubtotal >= FREE_SHIPPING_THRESHOLD.",
          "export function calculateShipping(discountedSubtotal) {",
          "  return discountedSubtotal > FREE_SHIPPING_THRESHOLD ? 0 : STANDARD_SHIPPING_FEE;",
          "}",
          "",
        ].join("\n"),
        "services/checkout.mjs": [
          "import { applyDiscounts } from './discount.mjs';",
          "import { calculateTax } from './tax.mjs';",
          "import { calculateShipping } from './shipping.mjs';",
          "",
          "export function calculateCheckout(items, options = {}) {",
          "  const rawSubtotal = items.reduce((sum, item) => sum + item.price * item.qty, 0);",
          "  const discountedSubtotal = applyDiscounts(rawSubtotal, options);",
          "  const discountRatio = rawSubtotal > 0 ? discountedSubtotal / rawSubtotal : 0;",
          "  const tax = calculateTax(items, discountRatio);",
          "  const shipping = calculateShipping(discountedSubtotal);",
          "  return {",
          "    rawSubtotal,",
          "    discountedSubtotal,",
          "    tax,",
          "    shipping,",
          "    total: discountedSubtotal + tax + shipping,",
          "  };",
          "}",
          "",
        ].join("\n"),
        "tests/checkout.test.mjs": [
          "import assert from 'node:assert/strict';",
          "import { calculateCheckout } from '../services/checkout.mjs';",
          "",
          "// 1. Standard order",
          "assert.deepEqual(",
          "  calculateCheckout([{ name: 'Book', price: 1500, qty: 2 }]),",
          "  { rawSubtotal: 3000, discountedSubtotal: 3000, tax: 300, shipping: 500, total: 3800 },",
          ");",
          "",
          "// 2. VIP 10% applied before fixed coupon",
          "assert.deepEqual(",
          "  calculateCheckout([{ name: 'Keyboard', price: 10000, qty: 1 }], { isVip: true, couponAmount: 1000 }),",
          "  { rawSubtotal: 10000, discountedSubtotal: 8000, tax: 800, shipping: 0, total: 8800 },",
          ");",
          "",
          "// 3. Exempt item excluded and tax floored",
          "assert.deepEqual(",
          "  calculateCheckout([",
          "    { name: 'GiftCard', price: 1000, qty: 1, exempt: true },",
          "    { name: 'Pen', price: 333, qty: 1 },",
          "  ]),",
          "  { rawSubtotal: 1333, discountedSubtotal: 1333, tax: 33, shipping: 500, total: 1866 },",
          ");",
          "",
          "// 4. Free shipping boundary exactly 5000",
          "assert.deepEqual(",
          "  calculateCheckout([{ name: 'Stand', price: 5000, qty: 1 }]),",
          "  { rawSubtotal: 5000, discountedSubtotal: 5000, tax: 500, shipping: 0, total: 5500 },",
          ");",
          "",
          "// 5. Coupon exceeding subtotal clamps to 0",
          "assert.deepEqual(",
          "  calculateCheckout([{ name: 'Cable', price: 500, qty: 1 }], { couponAmount: 1000 }),",
          "  { rawSubtotal: 500, discountedSubtotal: 0, tax: 0, shipping: 500, total: 500 },",
          ");",
          "",
          "console.log('ALL_CHECKOUT_TESTS_PASSED');",
          "",
        ].join("\n"),
      });
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "tests", "checkout.test.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("ALL_CHECKOUT_TESTS_PASSED");
      } catch {
        return false;
      }
    },
    mockScript: [
      { tool: "read_files", args: { paths: ["services/discount.mjs", "services/tax.mjs", "services/shipping.mjs"] } },
      {
        tool: "edit_file",
        args: {
          path: "services/discount.mjs",
          search:
            "import { floorYen } from '../utils/currency.mjs';\n\n// Spec: apply VIP 10% discount first (floored), then subtract fixed couponAmount, clamped to >= 0.\nexport function applyDiscounts(subtotal, options = {}) {\n  const coupon = options.couponAmount ?? 0;\n  let amount = subtotal - coupon;\n  if (options.isVip) {\n    amount = floorYen(amount * (1 - VIP_DISCOUNT_RATE));\n  }\n  return amount;\n}",
          replace:
            "import { clampNonNegative, floorYen } from '../utils/currency.mjs';\n\n// Spec: apply VIP 10% discount first (floored), then subtract fixed couponAmount, clamped to >= 0.\nexport function applyDiscounts(subtotal, options = {}) {\n  const coupon = options.couponAmount ?? 0;\n  let amount = options.isVip ? floorYen(subtotal * (1 - VIP_DISCOUNT_RATE)) : subtotal;\n  return clampNonNegative(amount - coupon);\n}",
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "services/tax.mjs",
          search:
            "  const raw = items.reduce((sum, item) => sum + item.price * item.qty, 0);\n  const taxable = raw * discountRatio;\n  return Math.ceil(taxable * TAX_RATE);",
          replace:
            "  const raw = items.filter((item) => !item.exempt).reduce((sum, item) => sum + item.price * item.qty, 0);\n  const taxable = raw * discountRatio;\n  return Math.floor(taxable * TAX_RATE);",
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "services/shipping.mjs",
          search: "return discountedSubtotal > FREE_SHIPPING_THRESHOLD ? 0 : STANDARD_SHIPPING_FEE;",
          replace: "return discountedSubtotal >= FREE_SHIPPING_THRESHOLD ? 0 : STANDARD_SHIPPING_FEE;",
        },
      },
      { final: "3つのモジュールのバグを修正し、テスト通過を確認しました。" },
    ],
  },
  {
    id: "14-long-cross-repo-refactor",
    maxSteps: 30,
    prompt:
      "イベントパイプラインを旧形式 emit(name, payload) からエンベロープ形式 emit({ type, payload, traceId, timestamp }) へ移行してください。tests/pipeline.test.mjs が仕様テストです。全モジュールを一貫して更新し、node tests/pipeline.test.mjs が通ることを確認してください。",
    setup(dir) {
      writeFiles(dir, {
        "src/types/event.mjs": [
          "// TODO: migrate to createEvent({ type, payload, traceId }) returning { type, payload, traceId, timestamp }",
          "export function createLegacyEvent(name, payload) {",
          "  return { name, payload };",
          "}",
          "",
        ].join("\n"),
        "src/bus/emitter.mjs": [
          "// Spec: emit(event) validates { type, traceId }, supports '*' listeners and opts.traceId filter,",
          "// and dispatches nested emit() calls in FIFO order after all listeners for the current event finish.",
          "export function createEventBus() {",
          "  const listeners = new Map();",
          "  return {",
          "    on(name, fn) {",
          "      const arr = listeners.get(name) ?? [];",
          "      arr.push(fn);",
          "      listeners.set(name, arr);",
          "    },",
          "    emit(name, payload) {",
          "      for (const fn of listeners.get(name) ?? []) {",
          "        fn(payload);",
          "      }",
          "    },",
          "  };",
          "}",
          "",
        ].join("\n"),
        "src/handlers/auth.mjs": [
          "export function registerAuthHandler(bus, log) {",
          "  bus.on('order.created', (payload) => {",
          "    log.push(`auth:${payload.userId}`);",
          "    bus.emit('auth.verified', { orderId: payload.orderId, userId: payload.userId });",
          "  });",
          "}",
          "",
        ].join("\n"),
        "src/handlers/billing.mjs": [
          "export function registerBillingHandler(bus, log) {",
          "  bus.on('auth.verified', (payload) => {",
          "    log.push(`billing:${payload.orderId}`);",
          "    bus.emit('notify.receipt', { orderId: payload.orderId, status: 'paid' });",
          "  });",
          "}",
          "",
        ].join("\n"),
        "src/handlers/notify.mjs": [
          "export function registerNotifyHandler(bus, log) {",
          "  bus.on('notify.receipt', (payload) => {",
          "    log.push(`notify:${payload.orderId}:${payload.status}`);",
          "  });",
          "}",
          "",
        ].join("\n"),
        "src/handlers/audit.mjs": [
          "export function registerAuditHandler(bus, entries) {",
          "  bus.on('order.created', (payload) => {",
          "    entries.push({ type: 'order.created', payload });",
          "  });",
          "}",
          "",
        ].join("\n"),
        "src/index.mjs": [
          "import { createEventBus } from './bus/emitter.mjs';",
          "import { registerAuthHandler } from './handlers/auth.mjs';",
          "import { registerBillingHandler } from './handlers/billing.mjs';",
          "import { registerNotifyHandler } from './handlers/notify.mjs';",
          "import { registerAuditHandler } from './handlers/audit.mjs';",
          "",
          "export function setupPipeline() {",
          "  const bus = createEventBus();",
          "  const log = [];",
          "  const audit = [];",
          "  registerAuthHandler(bus, log);",
          "  registerBillingHandler(bus, log);",
          "  registerNotifyHandler(bus, log);",
          "  registerAuditHandler(bus, audit);",
          "  return { bus, log, audit };",
          "}",
          "",
          "export function runOrderFlow(bus, order, traceId) {",
          "  bus.emit('order.created', order);",
          "}",
          "",
        ].join("\n"),
        "tests/pipeline.test.mjs": [
          "import assert from 'node:assert/strict';",
          "import { createEvent } from '../src/types/event.mjs';",
          "import { setupPipeline, runOrderFlow } from '../src/index.mjs';",
          "",
          "// 1. Envelope validation",
          "const ev = createEvent({ type: 'ping', payload: { ok: true }, traceId: 'tr-1' });",
          "assert.equal(ev.type, 'ping');",
          "assert.equal(ev.traceId, 'tr-1');",
          "assert.equal(typeof ev.timestamp, 'number');",
          "assert.throws(() => createEvent({ type: '', payload: {}, traceId: 'tr-1' }));",
          "assert.throws(() => createEvent({ type: 'ping', payload: {}, traceId: '' }));",
          "",
          "// 2. End-to-end flow with traceId propagation & wildcard audit",
          "const { bus, log, audit } = setupPipeline();",
          "const scoped = [];",
          "bus.on('*', (e) => scoped.push(e.type), { traceId: 'trace-A' });",
          "",
          "runOrderFlow(bus, { orderId: 'ord-1', userId: 'u-1' }, 'trace-A');",
          "runOrderFlow(bus, { orderId: 'ord-2', userId: 'u-2' }, 'trace-B');",
          "",
          "assert.deepEqual(log, [",
          "  'auth:u-1:trace-A',",
          "  'billing:ord-1:trace-A',",
          "  'notify:ord-1:paid:trace-A',",
          "  'auth:u-2:trace-B',",
          "  'billing:ord-2:trace-B',",
          "  'notify:ord-2:paid:trace-B',",
          "]);",
          "",
          "assert.deepEqual(",
          "  audit.map((a) => `${a.type}@${a.traceId}`),",
          "  [",
          "    'order.created@trace-A',",
          "    'auth.verified@trace-A',",
          "    'notify.receipt@trace-A',",
          "    'order.created@trace-B',",
          "    'auth.verified@trace-B',",
          "    'notify.receipt@trace-B',",
          "  ],",
          ");",
          "",
          "assert.deepEqual(scoped, ['order.created', 'auth.verified', 'notify.receipt']);",
          "",
          "// 3. Invalid direct emit must throw",
          "assert.throws(() => bus.emit({ type: 'order.created', payload: {} }));",
          "",
          "console.log('PIPELINE_REFACTOR_OK');",
          "",
        ].join("\n"),
      });
    },
    verify(dir) {
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "tests", "pipeline.test.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("PIPELINE_REFACTOR_OK");
      } catch {
        return false;
      }
    },
    mockScript: [
      {
        tool: "read_files",
        args: {
          paths: [
            "src/types/event.mjs",
            "src/bus/emitter.mjs",
            "src/handlers/auth.mjs",
            "src/handlers/billing.mjs",
            "src/handlers/notify.mjs",
            "src/handlers/audit.mjs",
            "src/index.mjs",
          ],
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/types/event.mjs",
          content:
            "export function createEvent({ type, payload, traceId }) {\n  if (typeof type !== 'string' || !type.trim()) throw new Error('type is required');\n  if (typeof traceId !== 'string' || !traceId.trim()) throw new Error('traceId is required');\n  return { type, payload, traceId, timestamp: Date.now() };\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/bus/emitter.mjs",
          content:
            "export function createEventBus() {\n  const entries = [];\n  const queue = [];\n  let dispatching = false;\n  return {\n    on(type, fn, opts = {}) {\n      entries.push({ type, fn, traceId: opts.traceId });\n    },\n    emit(event) {\n      if (!event || typeof event.type !== 'string' || !event.type || typeof event.traceId !== 'string' || !event.traceId) {\n        throw new Error('invalid event envelope');\n      }\n      queue.push(event);\n      if (dispatching) return;\n      dispatching = true;\n      try {\n        while (queue.length > 0) {\n          const current = queue.shift();\n          for (const entry of entries) {\n            if (entry.type !== '*' && entry.type !== current.type) continue;\n            if (entry.traceId && entry.traceId !== current.traceId) continue;\n            entry.fn(current);\n          }\n        }\n      } finally {\n        dispatching = false;\n      }\n    },\n  };\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/handlers/auth.mjs",
          content:
            "import { createEvent } from '../types/event.mjs';\nexport function registerAuthHandler(bus, log) {\n  bus.on('order.created', (event) => {\n    log.push(`auth:${event.payload.userId}:${event.traceId}`);\n    bus.emit(createEvent({ type: 'auth.verified', payload: { orderId: event.payload.orderId, userId: event.payload.userId }, traceId: event.traceId }));\n  });\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/handlers/billing.mjs",
          content:
            "import { createEvent } from '../types/event.mjs';\nexport function registerBillingHandler(bus, log) {\n  bus.on('auth.verified', (event) => {\n    log.push(`billing:${event.payload.orderId}:${event.traceId}`);\n    bus.emit(createEvent({ type: 'notify.receipt', payload: { orderId: event.payload.orderId, status: 'paid' }, traceId: event.traceId }));\n  });\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/handlers/notify.mjs",
          content:
            "export function registerNotifyHandler(bus, log) {\n  bus.on('notify.receipt', (event) => {\n    log.push(`notify:${event.payload.orderId}:${event.payload.status}:${event.traceId}`);\n  });\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/handlers/audit.mjs",
          content:
            "export function registerAuditHandler(bus, entries) {\n  bus.on('*', (event) => {\n    entries.push({ type: event.type, traceId: event.traceId, payload: event.payload });\n  });\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/index.mjs",
          content:
            "import { createEventBus } from './bus/emitter.mjs';\nimport { createEvent } from './types/event.mjs';\nimport { registerAuthHandler } from './handlers/auth.mjs';\nimport { registerBillingHandler } from './handlers/billing.mjs';\nimport { registerNotifyHandler } from './handlers/notify.mjs';\nimport { registerAuditHandler } from './handlers/audit.mjs';\nexport function setupPipeline() {\n  const bus = createEventBus();\n  const log = [];\n  const audit = [];\n  registerAuthHandler(bus, log);\n  registerBillingHandler(bus, log);\n  registerNotifyHandler(bus, log);\n  registerAuditHandler(bus, audit);\n  return { bus, log, audit };\n}\nexport function runOrderFlow(bus, order, traceId) {\n  bus.emit(createEvent({ type: 'order.created', payload: order, traceId }));\n}\n",
        },
      },
      { final: "エンベロープ形式への移行を完了しました。" },
    ],
  },
  {
    id: "15-long-large-log-root-cause",
    maxSteps: 30,
    prompt:
      "logs/ 配下の本番ログを調査して2つの障害原因とインシデントID（INC-...）を特定し、src/ 配下の該当バグを修正して node tests/runner.test.mjs が通ることを確認してください。最終回答には必ずインシデントIDを含めてください。",
    setup(dir) {
      writeFiles(dir, {
        "logs/run-01.log": buildNoisyLog("01", 160, {}),
        "logs/run-02.log": buildNoisyLog("02", 160, {
          94: "ERROR [retry] FatalJobError(retryable=false) was retried 3 times instead of aborting immediately on attempt=1",
        }),
        "logs/run-03.log": buildNoisyLog("03", 160, {
          118: "ERROR [cache] incident=INC-7742-KAPPA cross-tenant cache collision: tenant=beta received cached payload belonging to tenant=alpha for jobType=export-csv",
        }),
        "logs/run-04.log": buildNoisyLog("04", 160, {
          72: "WARN [retry] maxRetries=2 executed 4 total attempts (expected initial + 2 retries = 3)",
        }),
        "src/cache.mjs": [
          "export class ResultCache {",
          "  constructor() {",
          "    this.map = new Map();",
          "  }",
          "  keyFor(job) {",
          "    return `${job.type}:${job.id}`;",
          "  }",
          "  get(job) {",
          "    return this.map.get(this.keyFor(job));",
          "  }",
          "  set(job, value) {",
          "    this.map.set(this.keyFor(job), value);",
          "  }",
          "}",
          "",
        ].join("\n"),
        "src/retry.mjs": [
          "export class FatalJobError extends Error {",
          "  constructor(message) {",
          "    super(message);",
          "    this.name = 'FatalJobError';",
          "    this.retryable = false;",
          "  }",
          "}",
          "",
          "export async function runWithRetry(fn, maxRetries = 2) {",
          "  let lastErr;",
          "  for (let attempt = 0; attempt <= maxRetries + 1; attempt++) {",
          "    try {",
          "      return await fn(attempt);",
          "    } catch (err) {",
          "      lastErr = err;",
          "    }",
          "  }",
          "  throw lastErr;",
          "}",
          "",
        ].join("\n"),
        "src/job-runner.mjs": [
          "import { ResultCache } from './cache.mjs';",
          "import { runWithRetry } from './retry.mjs';",
          "",
          "export function createJobRunner(executor, maxRetries = 2) {",
          "  const cache = new ResultCache();",
          "  return async function executeJob(job) {",
          "    const cached = cache.get(job);",
          "    if (cached !== undefined) return { fromCache: true, value: cached };",
          "    const value = await runWithRetry(() => executor(job), maxRetries);",
          "    cache.set(job, value);",
          "    return { fromCache: false, value };",
          "  };",
          "}",
          "",
        ].join("\n"),
        "tests/runner.test.mjs": [
          "import assert from 'node:assert/strict';",
          "import { createJobRunner } from '../src/job-runner.mjs';",
          "import { FatalJobError } from '../src/retry.mjs';",
          "",
          "// 1. Cross-tenant isolation",
          "const calls = [];",
          "const runner = createJobRunner(async (job) => {",
          "  calls.push(`${job.tenantId}:${job.type}:${job.id}`);",
          "  return `data-${job.tenantId}-${job.id}`;",
          "}, 2);",
          "const r1 = await runner({ tenantId: 'alpha', type: 'export-csv', id: '42' });",
          "const r2 = await runner({ tenantId: 'beta', type: 'export-csv', id: '42' });",
          "const r3 = await runner({ tenantId: 'alpha', type: 'export-csv', id: '42' });",
          "assert.equal(r1.value, 'data-alpha-42');",
          "assert.equal(r2.value, 'data-beta-42');",
          "assert.equal(r2.fromCache, false);",
          "assert.equal(r3.fromCache, true);",
          "assert.equal(calls.length, 2);",
          "",
          "// 2. FatalJobError must not be retried",
          "let fatalAttempts = 0;",
          "const fatalRunner = createJobRunner(async () => {",
          "  fatalAttempts += 1;",
          "  throw new FatalJobError('bad schema');",
          "}, 3);",
          "await assert.rejects(() => fatalRunner({ tenantId: 'alpha', type: 'import', id: '1' }), /bad schema/);",
          "assert.equal(fatalAttempts, 1);",
          "",
          "// 3. Retryable error executes initial + maxRetries attempts only",
          "let transientAttempts = 0;",
          "const transientRunner = createJobRunner(async () => {",
          "  transientAttempts += 1;",
          "  throw new Error('temporary network issue');",
          "}, 2);",
          "await assert.rejects(() => transientRunner({ tenantId: 'alpha', type: 'sync', id: '9' }), /temporary/);",
          "assert.equal(transientAttempts, 3);",
          "",
          "console.log('RUNNER_OK');",
          "",
        ].join("\n"),
      });
    },
    verify(dir, answer) {
      if (!answer.includes("INC-7742-KAPPA")) return false;
      try {
        const out = execFileSync(process.execPath, [path.join(dir, "tests", "runner.test.mjs")], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("RUNNER_OK");
      } catch {
        return false;
      }
    },
    mockScript: [
      { tool: "grep_search", args: { pattern: "INC-" } },
      { tool: "read_files", args: { paths: ["src/cache.mjs", "src/retry.mjs"] } },
      {
        tool: "edit_file",
        args: {
          path: "src/cache.mjs",
          search: "return `${job.type}:${job.id}`;",
          replace: "return `${job.tenantId}:${job.type}:${job.id}`;",
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "src/retry.mjs",
          search:
            "  for (let attempt = 0; attempt <= maxRetries + 1; attempt++) {\n    try {\n      return await fn(attempt);\n    } catch (err) {\n      lastErr = err;\n    }\n  }",
          replace:
            "  for (let attempt = 0; attempt <= maxRetries; attempt++) {\n    try {\n      return await fn(attempt);\n    } catch (err) {\n      if (err && err.retryable === false) throw err;\n      lastErr = err;\n    }\n  }",
        },
      },
      { final: "インシデント INC-7742-KAPPA を含む2件の原因を修正し、テスト通過を確認しました。" },
    ],
  },
  {
    id: "16-long-feature-with-edge-cases",
    maxSteps: 30,
    prompt:
      "SPEC.md の仕様に従って src/query.mjs・src/validate.mjs・src/index.mjs に searchRecords と aggregateByCategory を実装してください。既存テスト（node tests/existing.test.mjs）を壊さず、全エッジケースを満たすことを確認してください。",
    setup(dir) {
      writeFiles(dir, {
        "SPEC.md": [
          "# Query & Aggregation Specification",
          "",
          "## 1. searchRecords(records, options = {})",
          "- Validate options via `validateSearchOptions(options)`:",
          "  - `offset`: optional non-negative integer (default 0); throw Error if invalid.",
          "  - `limit`: optional non-negative integer (default unlimited / undefined); throw Error if negative or non-integer.",
          "  - `sortBy`: optional `'score' | 'createdAt' | 'id'` (default `'id'`); throw Error otherwise.",
          "  - `order`: optional `'asc' | 'desc'` (default `'asc'`); throw Error otherwise.",
          "- Filtering:",
          "  - By default exclude archived records (`record.archived === true`). Include them only when `options.includeArchived === true`.",
          "  - If `options.category` is provided, keep records with `record.category === options.category`.",
          "  - If `options.minScore` is provided, keep records with `record.score >= options.minScore`.",
          "  - If `options.tags` (non-empty array) is provided, keep records whose `record.tags` includes ALL requested tags (AND match).",
          "- Sorting:",
          "  - Never mutate the input `records` array.",
          "  - Sort by `sortBy` in `order` (`'asc'` or `'desc'`).",
          "  - Tie-breaker: when primary sort values are equal, ALWAYS sort by `id` ascending (lexicographic `a.id.localeCompare(b.id)`).",
          "- Pagination:",
          "  - `total` is the count after filtering (before pagination).",
          "  - Slice from `offset` with `limit` (if `limit === 0`, `items` is `[]`).",
          "  - `hasMore` is `offset + items.length < total`.",
          "- Return `{ items, total, offset, limit: options.limit ?? null, hasMore }`.",
          "",
          "## 2. aggregateByCategory(records, options = {})",
          "- Respects `options.includeArchived` (default false).",
          "- Groups records by `record.category`.",
          "- Returns a plain object keyed by category, each value being:",
          "  `{ count, totalScore, avgScore, maxScore }` where `avgScore` is rounded to 2 decimal places (`Math.round((totalScore / count) * 100) / 100`).",
          "- Empty input returns `{}`.",
          "",
        ].join("\n"),
        "src/store.mjs": [
          "export function createStore(initial = []) {",
          "  const items = [...initial];",
          "  return {",
          "    list() { return [...items]; },",
          "    add(record) { items.push(record); return record; },",
          "    findById(id) { return items.find((r) => r.id === id) ?? null; },",
          "  };",
          "}",
          "",
        ].join("\n"),
        "src/validate.mjs": [
          "export function validateSearchOptions(options = {}) {",
          "  return { offset: 0, sortBy: 'id', order: 'asc', ...options };",
          "}",
          "",
        ].join("\n"),
        "src/query.mjs": [
          "export function searchRecords(records, _options = {}) {",
          "  return { items: [...records], total: records.length, offset: 0, limit: null, hasMore: false };",
          "}",
          "",
          "export function aggregateByCategory(_records, _options = {}) {",
          "  return {};",
          "}",
          "",
        ].join("\n"),
        "src/index.mjs": [
          "export { createStore } from './store.mjs';",
          "export { validateSearchOptions } from './validate.mjs';",
          "export { searchRecords, aggregateByCategory } from './query.mjs';",
          "",
        ].join("\n"),
        "tests/existing.test.mjs": [
          "import assert from 'node:assert/strict';",
          "import { createStore, searchRecords } from '../src/index.mjs';",
          "",
          "const store = createStore([",
          "  { id: 'b', category: 'ops', score: 10, createdAt: 200, tags: ['x'], archived: false },",
          "  { id: 'a', category: 'ops', score: 20, createdAt: 100, tags: ['x', 'y'], archived: false },",
          "]);",
          "assert.equal(store.findById('a')?.score, 20);",
          "const res = searchRecords(store.list());",
          "assert.equal(res.total, 2);",
          "assert.deepEqual(res.items.map((r) => r.id), ['a', 'b']);",
          "console.log('EXISTING_OK');",
          "",
        ].join("\n"),
      });
    },
    verify(dir) {
      try {
        const existingOut = execFileSync(
          process.execPath,
          [path.join(dir, "tests", "existing.test.mjs")],
          { cwd: dir, encoding: "utf8", timeout: 5_000 },
        );
        if (!existingOut.includes("EXISTING_OK")) return false;
        const specCheck = `
          import assert from 'node:assert/strict';
          import { searchRecords, aggregateByCategory } from './src/index.mjs';
          const data = [
            { id: 'r3', category: 'eng', score: 80, createdAt: 300, tags: ['ts', 'core'], archived: false },
            { id: 'r1', category: 'eng', score: 80, createdAt: 100, tags: ['ts', 'core', 'api'], archived: false },
            { id: 'r2', category: 'eng', score: 95, createdAt: 200, tags: ['ts'], archived: false },
            { id: 'r4', category: 'eng', score: 99, createdAt: 400, tags: ['ts', 'core'], archived: true },
            { id: 'r5', category: 'ops', score: 70, createdAt: 150, tags: ['infra'], archived: false },
            { id: 'r6', category: 'ops', score: 85, createdAt: 250, tags: ['infra', 'core'], archived: false },
          ];
          const snapshot = JSON.stringify(data);
          // 1. Tie-breaker on desc score + exclude archived + AND tags
          const q1 = searchRecords(data, { category: 'eng', tags: ['ts', 'core'], sortBy: 'score', order: 'desc' });
          assert.equal(q1.total, 2);
          assert.deepEqual(q1.items.map(x => x.id), ['r1', 'r3']);
          assert.equal(q1.hasMore, false);
          assert.equal(JSON.stringify(data), snapshot);
          // 2. includeArchived + pagination + hasMore
          const q2 = searchRecords(data, { category: 'eng', includeArchived: true, sortBy: 'score', order: 'desc', offset: 1, limit: 2 });
          assert.equal(q2.total, 4);
          assert.deepEqual(q2.items.map(x => x.id), ['r2', 'r1']);
          assert.equal(q2.hasMore, true);
          // 3. limit 0 edge case
          const q3 = searchRecords(data, { limit: 0 });
          assert.equal(q3.total, 5);
          assert.deepEqual(q3.items, []);
          assert.equal(q3.hasMore, true);
          // 4. Validation errors
          assert.throws(() => searchRecords(data, { limit: -1 }));
          assert.throws(() => searchRecords(data, { offset: 1.5 }));
          assert.throws(() => searchRecords(data, { sortBy: 'unknown' }));
          assert.throws(() => searchRecords(data, { order: 'sideways' }));
          // 5. Aggregation
          const agg = aggregateByCategory(data);
          assert.deepEqual(agg, {
            eng: { count: 3, totalScore: 255, avgScore: 85, maxScore: 95 },
            ops: { count: 2, totalScore: 155, avgScore: 77.5, maxScore: 85 },
          });
          const aggAll = aggregateByCategory(data, { includeArchived: true });
          assert.equal(aggAll.eng.count, 4);
          assert.equal(aggAll.eng.avgScore, 88.5);
          assert.deepEqual(aggregateByCategory([]), {});
          console.log('SPEC_VERIFIED');
        `;
        const out = execFileSync(process.execPath, ["--input-type=module", "-e", specCheck], {
          cwd: dir,
          encoding: "utf8",
          timeout: 5_000,
        });
        return out.includes("SPEC_VERIFIED");
      } catch {
        return false;
      }
    },
    mockScript: [
      { tool: "read_files", args: { paths: ["SPEC.md", "src/validate.mjs", "src/query.mjs"] } },
      {
        tool: "write_file",
        args: {
          path: "src/validate.mjs",
          content:
            "const SORT_FIELDS = new Set(['score', 'createdAt', 'id']);\nconst ORDERS = new Set(['asc', 'desc']);\nexport function validateSearchOptions(options = {}) {\n  const offset = options.offset ?? 0;\n  if (!Number.isInteger(offset) || offset < 0) throw new Error('invalid offset');\n  const limit = options.limit;\n  if (limit !== undefined && (!Number.isInteger(limit) || limit < 0)) throw new Error('invalid limit');\n  const sortBy = options.sortBy ?? 'id';\n  if (!SORT_FIELDS.has(sortBy)) throw new Error('invalid sortBy');\n  const order = options.order ?? 'asc';\n  if (!ORDERS.has(order)) throw new Error('invalid order');\n  return { ...options, offset, limit, sortBy, order };\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/query.mjs",
          content:
            "import { validateSearchOptions } from './validate.mjs';\nexport function searchRecords(records, rawOptions = {}) {\n  const opts = validateSearchOptions(rawOptions);\n  const filtered = records.filter((r) => {\n    if (!opts.includeArchived && r.archived === true) return false;\n    if (opts.category !== undefined && r.category !== opts.category) return false;\n    if (opts.minScore !== undefined && r.score < opts.minScore) return false;\n    if (Array.isArray(opts.tags) && opts.tags.length > 0) {\n      const rTags = Array.isArray(r.tags) ? r.tags : [];\n      if (!opts.tags.every((t) => rTags.includes(t))) return false;\n    }\n    return true;\n  });\n  const dir = opts.order === 'desc' ? -1 : 1;\n  const sorted = [...filtered].sort((a, b) => {\n    let cmp = 0;\n    if (opts.sortBy === 'id') cmp = String(a.id).localeCompare(String(b.id));\n    else cmp = a[opts.sortBy] - b[opts.sortBy];\n    if (cmp !== 0) return cmp * dir;\n    return String(a.id).localeCompare(String(b.id));\n  });\n  const total = sorted.length;\n  const items = opts.limit === undefined ? sorted.slice(opts.offset) : sorted.slice(opts.offset, opts.offset + opts.limit);\n  return { items, total, offset: opts.offset, limit: opts.limit ?? null, hasMore: opts.offset + items.length < total };\n}\nexport function aggregateByCategory(records, options = {}) {\n  const out = {};\n  for (const r of records) {\n    if (!options.includeArchived && r.archived === true) continue;\n    const entry = out[r.category] ?? { count: 0, totalScore: 0, avgScore: 0, maxScore: -Infinity };\n    entry.count += 1;\n    entry.totalScore += r.score;\n    if (r.score > entry.maxScore) entry.maxScore = r.score;\n    out[r.category] = entry;\n  }\n  for (const entry of Object.values(out)) {\n    entry.avgScore = Math.round((entry.totalScore / entry.count) * 100) / 100;\n  }\n  return out;\n}\n",
        },
      },
      { final: "SPEC.md に従って実装し、検証しました。" },
    ],
  },
  {
    id: "17-long-deep-callchain-investigation",
    maxSteps: 30,
    prompt:
      "統合テスト（node tests/integration.test.mjs）が複数箇所で失敗しています。設定解決とミドルウェアチェーン全体を追跡して根本原因をすべて修正し、テストが通ることを確認してください。",
    setup(dir) {
      writeFiles(dir, {
        "config/defaults.mjs": [
          "export const DEFAULTS = {",
          "  apiToken: 'default-token',",
          "  rateLimitMax: 2,",
          "  rateLimitWindowMs: 1000,",
          "  serviceName: 'mini-api',",
          "};",
          "",
        ].join("\n"),
        "config/file-loader.mjs": [
          "export function loadFileConfig(overrides = {}) {",
          "  return { ...overrides };",
          "}",
          "",
        ].join("\n"),
        "config/env-loader.mjs": [
          "export function loadEnvConfig(env = {}) {",
          "  const out = {};",
          "  if (env.API_TOKEN !== undefined) out.apiToken = env.API_TOKEN;",
          "  if (env.RATE_LIMIT_MAX !== undefined) out.rateLimitMax = Number(env.RATE_LIMIT_MAX);",
          "  if (env.RATE_LIMIT_WINDOW_MS !== undefined) out.rateLimitWindowMs = Number(env.RATE_LIMIT_WINDOW_MS);",
          "  return out;",
          "}",
          "",
        ].join("\n"),
        "config/resolve.mjs": [
          "import { DEFAULTS } from './defaults.mjs';",
          "import { loadFileConfig } from './file-loader.mjs';",
          "import { loadEnvConfig } from './env-loader.mjs';",
          "",
          "// Spec precedence: defaults < fileConfig < envConfig; undefined values must not clobber lower layers.",
          "export function resolveConfig({ file = {}, env = {} } = {}) {",
          "  const fileCfg = loadFileConfig(file);",
          "  const envCfg = loadEnvConfig(env);",
          "  return { ...DEFAULTS, ...envCfg, ...fileCfg };",
          "}",
          "",
        ].join("\n"),
        "middleware/normalize.mjs": [
          "export function normalizeRequest(req) {",
          "  const headers = {};",
          "  for (const [k, v] of Object.entries(req.headers ?? {})) {",
          "    headers[k.toLowerCase()] = v;",
          "  }",
          "  return { ...req, method: (req.method ?? 'GET').toUpperCase(), headers };",
          "}",
          "",
        ].join("\n"),
        "middleware/auth.mjs": [
          "export function createAuthMiddleware(config) {",
          "  return function checkAuth(req) {",
          "    if (req.path === '/health') return { ok: true };",
          "    const header = req.headers['Authorization'];",
          "    if (header !== `Bearer ${config.apiToken}`) {",
          "      return { ok: false, status: 401, body: { error: 'unauthorized' } };",
          "    }",
          "    return { ok: true };",
          "  };",
          "}",
          "",
        ].join("\n"),
        "middleware/rate-limit.mjs": [
          "export function createRateLimiter(config) {",
          "  const buckets = new Map();",
          "  return function checkLimit(req) {",
          "    const client = req.ip ?? 'anon';",
          "    const now = req.now ?? Date.now();",
          "    const stamps = buckets.get(client) ?? [];",
          "    if (stamps.length >= config.rateLimitMax) {",
          "      return { ok: false, status: 429, body: { error: 'rate_limited' } };",
          "    }",
          "    stamps.push(now);",
          "    buckets.set(client, stamps);",
          "    return { ok: true };",
          "  };",
          "}",
          "",
        ].join("\n"),
        "handlers/health.mjs": [
          "export function handleHealth(config) {",
          "  return { status: 200, body: { ok: true, service: config.serviceName } };",
          "}",
          "",
        ].join("\n"),
        "handlers/items.mjs": [
          "export function handleItems() {",
          "  return { status: 200, body: { items: ['alpha', 'beta'] } };",
          "}",
          "",
        ].join("\n"),
        "handlers/metrics.mjs": [
          "export function handleMetrics() {",
          "  return { status: 200, body: { uptime: 1 } };",
          "}",
          "",
        ].join("\n"),
        "utils/logger.mjs": [
          "export function formatAccessLog(req, status) {",
          "  return `${req.method} ${req.path} -> ${status}`;",
          "}",
          "",
        ].join("\n"),
        "middleware/router.mjs": [
          "import { handleHealth } from '../handlers/health.mjs';",
          "import { handleItems } from '../handlers/items.mjs';",
          "import { handleMetrics } from '../handlers/metrics.mjs';",
          "",
          "export function routeRequest(req, config) {",
          "  if (req.path === '/health') return handleHealth(config);",
          "  if (req.path === '/items') return handleItems();",
          "  if (req.path === '/metrics') return handleMetrics();",
          "  return { status: 404, body: { error: 'not_found' } };",
          "}",
          "",
        ].join("\n"),
        "app.mjs": [
          "import { resolveConfig } from './config/resolve.mjs';",
          "import { normalizeRequest } from './middleware/normalize.mjs';",
          "import { createAuthMiddleware } from './middleware/auth.mjs';",
          "import { createRateLimiter } from './middleware/rate-limit.mjs';",
          "import { routeRequest } from './middleware/router.mjs';",
          "",
          "export function createApp(opts = {}) {",
          "  const config = resolveConfig(opts);",
          "  const checkAuth = createAuthMiddleware(config);",
          "  const checkLimit = createRateLimiter(config);",
          "  return {",
          "    config,",
          "    handle(rawReq) {",
          "      const req = normalizeRequest(rawReq);",
          "      const auth = checkAuth(req);",
          "      if (!auth.ok) return { status: auth.status, body: auth.body };",
          "      const limit = checkLimit(req);",
          "      if (!limit.ok) return { status: limit.status, body: limit.body };",
          "      return routeRequest(req, config);",
          "    },",
          "  };",
          "}",
          "",
        ].join("\n"),
        "tests/integration.test.mjs": [
          "import assert from 'node:assert/strict';",
          "import { createApp } from '../app.mjs';",
          "",
          "// 1. Config precedence: defaults < file < env, ignoring undefined fields",
          "const app = createApp({",
          "  file: { apiToken: 'file-token', serviceName: undefined, rateLimitMax: 2, rateLimitWindowMs: 1000 },",
          "  env: { API_TOKEN: 'env-token' },",
          "});",
          "assert.equal(app.config.apiToken, 'env-token');",
          "assert.equal(app.config.serviceName, 'mini-api');",
          "",
          "// 2. Auth header normalized case-insensitively",
          "const unauth = app.handle({ path: '/items', headers: {}, ip: '1.1.1.1', now: 100 });",
          "assert.equal(unauth.status, 401);",
          "const ok1 = app.handle({ path: '/items', headers: { Authorization: 'Bearer env-token' }, ip: '1.1.1.1', now: 100 });",
          "assert.equal(ok1.status, 200);",
          "",
          "// 3. Sliding window rate limiter expires old timestamps",
          "const ok2 = app.handle({ path: '/items', headers: { authorization: 'Bearer env-token' }, ip: '1.1.1.1', now: 500 });",
          "assert.equal(ok2.status, 200);",
          "const blocked = app.handle({ path: '/items', headers: { Authorization: 'Bearer env-token' }, ip: '1.1.1.1', now: 900 });",
          "assert.equal(blocked.status, 429);",
          "const recovered = app.handle({ path: '/items', headers: { Authorization: 'Bearer env-token' }, ip: '1.1.1.1', now: 1200 });",
          "assert.equal(recovered.status, 200);",
          "",
          "console.log('INTEGRATION_OK');",
          "",
        ].join("\n"),
      });
    },
    verify(dir) {
      try {
        const out = execFileSync(
          process.execPath,
          [path.join(dir, "tests", "integration.test.mjs")],
          { cwd: dir, encoding: "utf8", timeout: 5_000 },
        );
        return out.includes("INTEGRATION_OK");
      } catch {
        return false;
      }
    },
    mockScript: [
      {
        tool: "read_files",
        args: { paths: ["config/resolve.mjs", "middleware/auth.mjs", "middleware/rate-limit.mjs"] },
      },
      {
        tool: "edit_file",
        args: {
          path: "config/resolve.mjs",
          search: "  return { ...DEFAULTS, ...envCfg, ...fileCfg };",
          replace:
            "  const defined = (obj) => Object.fromEntries(Object.entries(obj).filter(([, v]) => v !== undefined));\n  return { ...DEFAULTS, ...defined(fileCfg), ...defined(envCfg) };",
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "middleware/auth.mjs",
          search: "const header = req.headers['Authorization'];",
          replace: "const header = req.headers['authorization'];",
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "middleware/rate-limit.mjs",
          search:
            "    const stamps = buckets.get(client) ?? [];\n    if (stamps.length >= config.rateLimitMax) {\n      return { ok: false, status: 429, body: { error: 'rate_limited' } };\n    }\n    stamps.push(now);\n    buckets.set(client, stamps);",
          replace:
            "    const windowStart = now - config.rateLimitWindowMs;\n    const stamps = (buckets.get(client) ?? []).filter((t) => t > windowStart);\n    if (stamps.length >= config.rateLimitMax) {\n      buckets.set(client, stamps);\n      return { ok: false, status: 429, body: { error: 'rate_limited' } };\n    }\n    stamps.push(now);\n    buckets.set(client, stamps);",
        },
      },
      { final: "設定解決・認証・レートリミットの3箇所を修正し、統合テスト通過を確認しました。" },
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

function createCompactionAwareMock(script, summary, token) {
  let step = 0;
  let summaryCalls = 0;
  return {
    async streamTurn(req, onDelta) {
      if (
        typeof req.system === "string" &&
        req.system.includes("コンテキスト圧縮担当")
      ) {
        summaryCalls += 1;
        const text = summary;
        onDelta(text);
        return {
          text,
          toolCalls: [],
          usage: { inputTokens: 400, outputTokens: 200, totalTokens: 600, cachedInputTokens: 0 },
        };
      }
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
      // Only echo the required token when the compaction summary (which carries
      // it) actually survived into the live request. Otherwise drop it, so this
      // fixture fails if compaction silently loses the user's constraint.
      const liveContext = JSON.stringify({
        system: req.system ?? "",
        messages: req.messages ?? [],
      });
      const tokenSurvived =
        summaryCalls > 0 && (token === undefined || liveContext.includes(token));
      const text =
        token === undefined || tokenSurvived
          ? current.final
          : current.final.split(token).join("");
      onDelta(text);
      return {
        text,
        toolCalls: [],
        usage: { inputTokens: 150, outputTokens: 20, totalTokens: 170, cachedInputTokens: 90 },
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
      const taskMaxSteps = opts.maxStepsExplicit
        ? opts.maxSteps
        : (task.maxSteps ?? opts.maxSteps);
      const baseTaskSettings =
        taskMaxSteps === baseSettings.max_steps
          ? baseSettings
          : { ...baseSettings, max_steps: taskMaxSteps };
      const taskSettings =
        task.settingsOverride === undefined
          ? baseTaskSettings
          : { ...baseTaskSettings, ...task.settingsOverride };
      const llmClient = opts.mock
        ? task.adaptiveMock
          ? createAdaptiveLargeFileMock()
          : task.compactionAwareMock
            ? createCompactionAwareMock(
                task.mockScript,
                task.compactionSummary,
                task.compactionToken,
              )
            : createMockLlm(task.mockScript)
        : createAiSdkLlmClient(taskSettings);

      const abortController = new AbortController();
      const loopResult = await runAgentLoop({
        session,
        settings: taskSettings,
        rootDir: dir,
        llmClient,
        registry,
        contextManager: new ContextManager(),
        logger: noopLogger,
        adaptiveMetrics: taskMetricsWriter,
        ...(opts.mock && task.subagentReport !== undefined
          ? {
              spawnSubagent: async () => ({ ok: true, output: task.subagentReport }),
            }
          : !opts.mock
            ? {
                spawnSubagent: (req) =>
                  runSubagent(
                    {
                      rootDir: dir,
                      settings: taskSettings,
                      llmClient,
                      logger: noopLogger,
                      abortSignal: abortController.signal,
                    },
                    req,
                  ),
              }
            : {}),
        ...(opts.maxToolChars !== undefined
          ? { maxToolOutputCharsOverride: opts.maxToolChars }
          : {}),
        ...(opts.editFormat !== "all" ? { editFormat: opts.editFormat } : {}),
        abortSignal: abortController.signal,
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

  const suiteTasks =
    opts.suite === "long"
      ? LONG_HORIZON_TASKS
      : opts.suite === "hard-dev"
        ? HARD_DEV_TASKS
        : opts.suite === "hard-eval"
          ? HARD_EVAL_TASKS
          : opts.suite === "all"
            ? [...TASKS, ...LONG_HORIZON_TASKS]
            : TASKS;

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
              : suiteTasks;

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

  const scenarioLabel = opts.mock
    ? opts.mockScenario === "standard" && opts.suite !== "standard"
      ? `mock-${opts.suite}`
      : opts.mockScenario
    : opts.suite === "standard"
      ? "live"
      : `live-${opts.suite}`;

  const report = buildBenchmarkSuiteReport({
    mode: opts.mock ? "mock" : "live",
    scenario: scenarioLabel,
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
    fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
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
