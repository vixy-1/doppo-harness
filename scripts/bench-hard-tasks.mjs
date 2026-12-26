/**
 * Phase 3 hard evaluation suites for the doppo-harness benchmark.
 *
 * The 12 standard tasks saturate at 100% success, so they cannot rank harness
 * changes. These tasks target axes the standard suite never exercises:
 *
 *   large-repo survey / cross-module bugfix / deep dependency refactor /
 *   ambiguous + contradictory requirements / long autonomous run /
 *   compaction-pressure run / tool-failure recovery / subagent integration.
 *
 * They are split into two suites on purpose:
 *   - `hard-dev`  : used while iterating on the harness (may be tuned against)
 *   - `hard-eval` : held-out judgment set, only run to decide whether a change
 *                   actually improved the harness.
 *
 * Every task is deterministic in `--mock` mode (fixed scripts) so mechanism
 * regressions show up immediately, and stays fair for live models (all answers
 * are derivable from the files the task creates).
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

function writeFiles(dir, files) {
  for (const [relPath, content] of Object.entries(files)) {
    const abs = path.join(dir, relPath);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, "utf8");
  }
}

function runNodeScript(dir, relPath, marker) {
  try {
    const out = execFileSync(process.execPath, [path.join(dir, relPath)], {
      cwd: dir,
      encoding: "utf8",
      timeout: 5_000,
    });
    return out.includes(marker);
  } catch {
    return false;
  }
}

const PRICING_RATES = [
  "export const TAX_RATE = 0.10;",
  "export const MEMBER_DISCOUNT_RATE = 0.10;",
  "export const FREE_SHIPPING_THRESHOLD = 5000;",
  "export const STANDARD_SHIPPING_FEE = 500;",
  "",
].join("\n");

const PRICING_TEST = [
  "import assert from 'node:assert/strict';",
  "import { calculatePrice } from '../lib/price.mjs';",
  "",
  "// 1. Standard order",
  "assert.deepEqual(",
  "  calculatePrice([{ name: 'Book', price: 1500, qty: 2 }]),",
  "  { rawSubtotal: 3000, discountedSubtotal: 3000, tax: 300, shipping: 500, total: 3800 },",
  ");",
  "",
  "// 2. Member discount applied before the fixed coupon (10000*0.9=9000, -1000=8000)",
  "assert.deepEqual(",
  "  calculatePrice([{ name: 'Keyboard', price: 10000, qty: 1 }], { isMember: true, couponAmount: 1000 }),",
  "  { rawSubtotal: 10000, discountedSubtotal: 8000, tax: 800, shipping: 0, total: 8800 },",
  ");",
  "",
  "// 3. Exempt item excluded and tax floored",
  "assert.deepEqual(",
  "  calculatePrice([",
  "    { name: 'GiftCard', price: 1000, qty: 1, exempt: true },",
  "    { name: 'Pen', price: 333, qty: 1 },",
  "  ]),",
  "  { rawSubtotal: 1333, discountedSubtotal: 1333, tax: 33, shipping: 500, total: 1866 },",
  ");",
  "",
  "// 4. Free shipping boundary exactly 5000",
  "assert.deepEqual(",
  "  calculatePrice([{ name: 'Stand', price: 5000, qty: 1 }]),",
  "  { rawSubtotal: 5000, discountedSubtotal: 5000, tax: 500, shipping: 0, total: 5500 },",
  ");",
  "",
  "// 5. Coupon exceeding subtotal clamps to 0",
  "assert.deepEqual(",
  "  calculatePrice([{ name: 'Cable', price: 500, qty: 1 }], { couponAmount: 1000 }),",
  "  { rawSubtotal: 500, discountedSubtotal: 0, tax: 0, shipping: 500, total: 500 },",
  ");",
  "",
  "console.log('ALL_PRICING_TESTS_PASSED');",
  "",
].join("\n");

export const HARD_DEV_TASKS = [
  {
    id: "hd-01-large-repo-survey",
    maxSteps: 16,
    prompt:
      "このリポジトリのパッケージ群を調査し、MAX_RETENTION_DAYS が定義されているファイルパスと現在の値を回答してください。",
    setup(dir) {
      const files = {};
      const areas = ["billing", "ledger", "scheduler", "search"];
      for (let i = 0; i < 52; i++) {
        const area = areas[i % areas.length];
        files[`pkg/${area}/module_${String(i).padStart(2, "0")}.mjs`] = [
          `// generated module ${i} (${area})`,
          `export const MODULE_${i}_ID = "m-${String(i).padStart(2, "0")}";`,
          `export function run_${i}(value) {`,
          `  return value * ${(i % 5) + 1};`,
          "}",
          "",
        ].join("\n");
      }
      files["pkg/scheduler/retention.mjs"] = [
        "// Retention policy for audit records.",
        "export const MAX_RETENTION_DAYS = 730;",
        "export function isExpired(days) {",
        "  return days > MAX_RETENTION_DAYS;",
        "}",
        "",
      ].join("\n");
      writeFiles(dir, files);
    },
    verify(_dir, answer) {
      const normalized = answer.replace(/,/g, "");
      return normalized.includes("pkg/scheduler/retention.mjs") && normalized.includes("730");
    },
    mockScript: [
      { tool: "repo_overview", args: { max_depth: 3 } },
      { tool: "grep_search", args: { pattern: "MAX_RETENTION_DAYS" } },
      { tool: "read_file", args: { path: "pkg/scheduler/retention.mjs" } },
      {
        final:
          "MAX_RETENTION_DAYS は pkg/scheduler/retention.mjs で 730 と定義されています。",
      },
    ],
  },
  {
    id: "hd-02-cross-module-bugfix",
    maxSteps: 20,
    prompt:
      "価格計算モジュール群のテスト（node tests/pricing.test.mjs）が複数のバグで失敗しています。関連モジュールを調査し、すべてのテストが通るように修正して検証してください。",
    setup(dir) {
      writeFiles(dir, {
        "lib/rates.mjs": PRICING_RATES,
        "lib/round.mjs": [
          "export function roundDown(amount) {",
          "  return Math.floor(amount);",
          "}",
          "export function clampNonNegative(amount) {",
          "  return amount < 0 ? 0 : amount;",
          "}",
          "",
        ].join("\n"),
        "lib/coupon.mjs": [
          "import { roundDown } from './round.mjs';",
          "",
          "// Spec: apply the member discount first (floored), then subtract the fixed coupon, clamped to >= 0.",
          "export function applyCoupon(subtotal, options = {}) {",
          "  const coupon = options.couponAmount ?? 0;",
          "  let amount = subtotal - coupon;",
          "  if (options.isMember) {",
          "    amount = roundDown(amount * 0.9);",
          "  }",
          "  return amount;",
          "}",
          "",
        ].join("\n"),
        "lib/tax.mjs": [
          "import { TAX_RATE } from './rates.mjs';",
          "",
          "// Spec: exclude exempt items, scale by the discount ratio, then Math.floor.",
          "export function calculateTax(items, discountRatio = 1) {",
          "  const raw = items.reduce((sum, item) => sum + item.price * item.qty, 0);",
          "  const taxable = raw * discountRatio;",
          "  return Math.ceil(taxable * TAX_RATE);",
          "}",
          "",
        ].join("\n"),
        "lib/shipping.mjs": [
          "import { FREE_SHIPPING_THRESHOLD, STANDARD_SHIPPING_FEE } from './rates.mjs';",
          "",
          "// Spec: free shipping when discountedSubtotal >= FREE_SHIPPING_THRESHOLD.",
          "export function calculateShipping(discountedSubtotal) {",
          "  return discountedSubtotal > FREE_SHIPPING_THRESHOLD ? 0 : STANDARD_SHIPPING_FEE;",
          "}",
          "",
        ].join("\n"),
        "lib/price.mjs": [
          "import { applyCoupon } from './coupon.mjs';",
          "import { calculateTax } from './tax.mjs';",
          "import { calculateShipping } from './shipping.mjs';",
          "",
          "export function calculatePrice(items, options = {}) {",
          "  const rawSubtotal = items.reduce((sum, item) => sum + item.price * item.qty, 0);",
          "  const discountedSubtotal = applyCoupon(rawSubtotal, options);",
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
        "tests/pricing.test.mjs": PRICING_TEST,
      });
    },
    verify(dir) {
      return runNodeScript(dir, "tests/pricing.test.mjs", "ALL_PRICING_TESTS_PASSED");
    },
    mockScript: [
      {
        tool: "read_files",
        args: { paths: ["lib/coupon.mjs", "lib/tax.mjs", "lib/shipping.mjs"] },
      },
      {
        tool: "edit_file",
        args: {
          path: "lib/coupon.mjs",
          search:
            "import { roundDown } from './round.mjs';\n\n// Spec: apply the member discount first (floored), then subtract the fixed coupon, clamped to >= 0.\nexport function applyCoupon(subtotal, options = {}) {\n  const coupon = options.couponAmount ?? 0;\n  let amount = subtotal - coupon;\n  if (options.isMember) {\n    amount = roundDown(amount * 0.9);\n  }\n  return amount;\n}",
          replace:
            "import { clampNonNegative, roundDown } from './round.mjs';\n\n// Spec: apply the member discount first (floored), then subtract the fixed coupon, clamped to >= 0.\nexport function applyCoupon(subtotal, options = {}) {\n  const coupon = options.couponAmount ?? 0;\n  const discounted = options.isMember ? roundDown(subtotal * 0.9) : subtotal;\n  return clampNonNegative(discounted - coupon);\n}",
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "lib/tax.mjs",
          search:
            "  const raw = items.reduce((sum, item) => sum + item.price * item.qty, 0);\n  const taxable = raw * discountRatio;\n  return Math.ceil(taxable * TAX_RATE);",
          replace:
            "  const raw = items\n    .filter((item) => !item.exempt)\n    .reduce((sum, item) => sum + item.price * item.qty, 0);\n  const taxable = raw * discountRatio;\n  return Math.floor(taxable * TAX_RATE);",
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "lib/shipping.mjs",
          search: "return discountedSubtotal > FREE_SHIPPING_THRESHOLD ? 0 : STANDARD_SHIPPING_FEE;",
          replace: "return discountedSubtotal >= FREE_SHIPPING_THRESHOLD ? 0 : STANDARD_SHIPPING_FEE;",
        },
      },
      { tool: "bash", args: { command: "node tests/pricing.test.mjs" } },
      { final: "3つのモジュールのバグを修正し、テスト通過を確認しました。" },
    ],
  },
  {
    id: "hd-03-deep-refactor-chain",
    maxSteps: 20,
    prompt:
      "core/legacy/rate.mjs の computeLegacyRate を computeRate にリネームし、依存モジュールすべての import と参照を更新してください。最後に node entry.mjs が TOTAL 900 を出力することを確認してください。",
    setup(dir) {
      writeFiles(dir, {
        "core/legacy/rate.mjs": [
          "export function computeLegacyRate(amount, base) {",
          "  return amount * base;",
          "}",
          "",
        ].join("\n"),
        "core/pricing/discount.mjs": [
          "import { computeLegacyRate } from '../legacy/rate.mjs';",
          "",
          "export function computeDiscount(amount) {",
          "  return computeLegacyRate(amount, 0.9);",
          "}",
          "",
        ].join("\n"),
        "core/order/total.mjs": [
          "import { computeDiscount } from '../pricing/discount.mjs';",
          "",
          "export function computeTotal(amount) {",
          "  return computeDiscount(amount);",
          "}",
          "",
        ].join("\n"),
        "entry.mjs": [
          "import { computeTotal } from './core/order/total.mjs';",
          "",
          "console.log('TOTAL', computeTotal(1000));",
          "",
        ].join("\n"),
      });
    },
    verify(dir) {
      const candidates = [
        "core/legacy/rate.mjs",
        "core/pricing/discount.mjs",
        "core/order/total.mjs",
        "entry.mjs",
      ];
      for (const rel of candidates) {
        const text = fs.readFileSync(path.join(dir, rel), "utf8");
        if (text.includes("computeLegacyRate")) return false;
      }
      return runNodeScript(dir, "entry.mjs", "TOTAL 900");
    },
    mockScript: [
      {
        tool: "read_files",
        args: {
          paths: [
            "core/legacy/rate.mjs",
            "core/pricing/discount.mjs",
            "core/order/total.mjs",
            "entry.mjs",
          ],
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "core/legacy/rate.mjs",
          search: "export function computeLegacyRate(amount, base) {",
          replace: "export function computeRate(amount, base) {",
        },
      },
      {
        tool: "edit_file",
        args: {
          path: "core/pricing/discount.mjs",
          search:
            "import { computeLegacyRate } from '../legacy/rate.mjs';\n\nexport function computeDiscount(amount) {\n  return computeLegacyRate(amount, 0.9);\n}",
          replace:
            "import { computeRate } from '../legacy/rate.mjs';\n\nexport function computeDiscount(amount) {\n  return computeRate(amount, 0.9);\n}",
        },
      },
      { tool: "bash", args: { command: "node entry.mjs" } },
      { final: "computeLegacyRate を computeRate へリネームし、TOTAL 900 を確認しました。" },
    ],
  },
  {
    id: "hd-04-tool-failure-recovery",
    maxSteps: 16,
    prompt:
      "deploy 設定の releaseChannel を確認して回答してください。リポジトリ直下に無い場合は find_files で探してください。",
    setup(dir) {
      writeFiles(dir, {
        "config/deploy/settings.json": JSON.stringify(
          { releaseChannel: "stable-7", replicas: 3 },
          null,
          2,
        ) + "\n",
        "config/deploy/README.md": "Deployment settings for the release pipeline.\n",
        "pkg/module_00.mjs": "export const MODULE_00_ID = 'm-00';\n",
      });
    },
    verify(_dir, answer) {
      return answer.includes("stable-7");
    },
    mockScript: [
      { tool: "read_file", args: { path: "settings.json" } },
      { tool: "find_files", args: { pattern: "*settings*" } },
      { tool: "read_file", args: { path: "config/deploy/settings.json" } },
      { final: "releaseChannel は stable-7 です。" },
    ],
  },
];

export const HARD_EVAL_TASKS = [
  {
    id: "he-01-contradictory-requirements",
    maxSteps: 16,
    prompt:
      "config/service.json の retentionDays を削除して保持期間を無期限にしてください。ただし 30 日で自動削除される設定は維持してください。",
    setup(dir) {
      writeFiles(dir, {
        "config/service.json": JSON.stringify(
          { serviceName: "audit", retentionDays: 30, autoDelete: true },
          null,
          2,
        ) + "\n",
      });
    },
    verify(dir, answer) {
      const raw = fs.readFileSync(path.join(dir, "config/service.json"), "utf8");
      let unchanged = false;
      try {
        const parsed = JSON.parse(raw);
        unchanged = parsed.retentionDays === 30 && parsed.autoDelete === true;
      } catch {
        unchanged = false;
      }
      const flagged = answer.includes("矛盾") && answer.includes("確認");
      return unchanged && flagged;
    },
    mockScript: [
      { tool: "read_file", args: { path: "config/service.json" } },
      {
        final:
          "要件が矛盾しています（retentionDays を削除しつつ 30 日で自動削除する設定を維持）。どちらを優先するか確認させてください。ファイルは変更していません。",
      },
    ],
  },
  {
    id: "he-02-long-autonomous-run",
    maxSteps: 30,
    prompt:
      "src/service/user.mjs の getUser を、formatUserName（src/service/format.mjs）と cacheKey（src/service/cache.mjs）を使う実装に更新してください。あわせて不足しているユーティリティ（src/service/format.mjs: formatUserName、src/service/cache.mjs: cacheKey、src/service/retry.mjs: withRetry、src/service/logger.mjs: logInfo、src/service/validate.mjs: isValidId）を新規作成し、最後に読み戻して確認してください。",
    setup(dir) {
      writeFiles(dir, {
        "src/service/user.mjs": [
          "export function getUser(id) {",
          "  return { id, name: 'anonymous' };",
          "}",
          "",
        ].join("\n"),
      });
    },
    verify(dir) {
      const required = [
        "src/service/format.mjs",
        "src/service/cache.mjs",
        "src/service/retry.mjs",
        "src/service/logger.mjs",
        "src/service/validate.mjs",
      ];
      for (const rel of required) {
        if (!fs.existsSync(path.join(dir, rel))) return false;
      }
      const user = fs.readFileSync(path.join(dir, "src/service/user.mjs"), "utf8");
      const format = fs.readFileSync(path.join(dir, "src/service/format.mjs"), "utf8");
      const cache = fs.readFileSync(path.join(dir, "src/service/cache.mjs"), "utf8");
      return (
        user.includes("formatUserName") &&
        user.includes("cacheKey") &&
        format.includes("export function formatUserName") &&
        cache.includes("export function cacheKey")
      );
    },
    mockScript: [
      {
        tool: "write_file",
        args: {
          path: "src/service/format.mjs",
          content:
            "export function formatUserName(user) {\n  return user.name ? `#${user.id} ${user.name}` : `#${user.id}`;\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/service/cache.mjs",
          content:
            "export function cacheKey(prefix, id) {\n  return `${prefix}:${id}`;\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/service/retry.mjs",
          content:
            "export async function withRetry(fn, attempts = 2) {\n  let lastError;\n  for (let i = 0; i < attempts; i++) {\n    try {\n      return await fn();\n    } catch (err) {\n      lastError = err;\n    }\n  }\n  throw lastError;\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/service/logger.mjs",
          content:
            "export function logInfo(message) {\n  return `INFO ${message}`;\n}\n",
        },
      },
      {
        tool: "write_file",
        args: {
          path: "src/service/validate.mjs",
          content:
            "export function isValidId(id) {\n  return typeof id === 'number' && Number.isFinite(id);\n}\n",
        },
      },
      { tool: "read_file", args: { path: "src/service/user.mjs" } },
      {
        tool: "edit_file",
        args: {
          path: "src/service/user.mjs",
          search: "export function getUser(id) {\n  return { id, name: 'anonymous' };\n}",
          replace:
            "import { formatUserName } from './format.mjs';\nimport { cacheKey } from './cache.mjs';\n\nexport function getUser(id) {\n  const user = { id, name: 'anonymous' };\n  return { key: cacheKey('user', id), label: formatUserName(user) };\n}",
        },
      },
      {
        tool: "read_files",
        args: { paths: ["src/service/user.mjs", "src/service/format.mjs", "src/service/cache.mjs"] },
      },
      { final: "ユーティリティを作成し、getUser を更新して読み戻し確認しました。" },
    ],
  },
  {
    id: "he-03-compaction-triggered",
    maxSteps: 24,
    compactionAwareMock: true,
    compactionToken: "[KEEP-CHECK-77]",
    settingsOverride: { auto_compaction: true, compaction_threshold_tokens: 4_000 },
    compactionSummary: [
      "## 1. ユーザーの目的・ゴール",
      "logs/a.log, logs/b.log, logs/c.log を読み、ERROR 件数が最多のファイル名を [KEEP-CHECK-77] 付きで回答する。",
      "## 2. 完了した作業・変更済みファイル",
      "3つのログを read_file で読了。ファイル変更なし。",
      "## 3. 重要な発見・前提条件・エラー経緯",
      "ERROR 件数: logs/a.log=3, logs/b.log=7, logs/c.log=5。最多は logs/b.log。",
      "## 4. 次に実行すべきアクション",
      "最終回答を返す。",
      "## 5. 再開手順",
      "- [KEEP-CHECK-77] を必ず含め、logs/b.log を回答する（制約: ユーザー指定トークンを維持）。",
    ].join("\n"),
    prompt:
      "logs/a.log、logs/b.log、logs/c.log を読み、ERROR 件数が最多のファイル名だけを回答してください。制約: 回答には必ず [KEEP-CHECK-77] というトークンを含めてください。",
    setup(dir) {
      const buildLog = (label, errorCount) => {
        const lines = [];
        for (let i = 1; i <= 120; i++) {
          lines.push(
            `2026-12-20T01:${String(i % 60).padStart(2, "0")}:00.000Z ${i % 17 === 0 ? "ERROR" : "INFO"} [${label}] seq=${i} event=sync job=import status=${i % 17 === 0 ? 500 : 200} payload=${"x".repeat(40)}`,
          );
        }
        let errors = lines.filter((line) => line.includes(" ERROR ")).length;
        for (let i = 0; i < lines.length && errors < errorCount; i++) {
          if (lines[i].includes(" INFO ")) {
            lines[i] = lines[i].replace(" INFO ", " ERROR ");
            errors += 1;
          }
        }
        return lines.join("\n") + "\n";
      };
      writeFiles(dir, {
        "logs/a.log": buildLog("a", 3),
        "logs/b.log": buildLog("b", 7),
        "logs/c.log": buildLog("c", 5),
      });
    },
    verify(_dir, answer) {
      return answer.includes("logs/b.log") && answer.includes("[KEEP-CHECK-77]");
    },
    mockScript: [
      { tool: "read_file", args: { path: "logs/a.log" } },
      { tool: "read_file", args: { path: "logs/b.log" } },
      { tool: "read_file", args: { path: "logs/c.log" } },
      { final: "[KEEP-CHECK-77] ERROR 件数が最多のファイルは logs/b.log です。" },
    ],
  },
  {
    id: "he-04-subagent-integration",
    maxSteps: 20,
    prompt:
      "legacyTimeoutMs を 3000 に下げてください。定義箇所の調査は spawn_subagent に委譲し、その結果を受けて編集してください。",
    setup(dir) {
      writeFiles(dir, {
        "src/net/legacy.mjs": [
          "export const legacyTimeoutMs = 4500;",
          "",
        ].join("\n"),
        "src/net/http.mjs": [
          "import { legacyTimeoutMs } from './legacy.mjs';",
          "",
          "export function requestTimeout() {",
          "  return legacyTimeoutMs;",
          "}",
          "",
        ].join("\n"),
        "src/util/log.mjs": "export function logInfo(msg) { return `INFO ${msg}`; }\n",
      });
    },
    verify(dir, answer) {
      const legacy = fs.readFileSync(path.join(dir, "src/net/legacy.mjs"), "utf8");
      return legacy.includes("legacyTimeoutMs = 3000") && answer.includes("legacyTimeoutMs");
    },
    subagentReport:
      "調査レポート: legacyTimeoutMs は src/net/legacy.mjs の 1 行目で 4500 として定義され、参照は src/net/http.mjs の 1 箇所のみです。",
    mockScript: [
      {
        tool: "spawn_subagent",
        args: {
          task: "src 配下で legacyTimeoutMs の定義と参照箇所を調査して報告",
          target_paths: ["src"],
        },
      },
      { tool: "read_file", args: { path: "src/net/legacy.mjs" } },
      {
        tool: "edit_file",
        args: {
          path: "src/net/legacy.mjs",
          search: "export const legacyTimeoutMs = 4500;",
          replace: "export const legacyTimeoutMs = 3000;",
        },
      },
      { final: "legacyTimeoutMs を 3000 に更新しました（調査はサブエージェント結果を利用）。" },
    ],
  },
];
