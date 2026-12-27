import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import {
  TokenBreakdownSchema,
  type TokenBreakdown,
} from "../observability/bench-eval.js";

/**
 * Two-tier continuous real-model benchmark & regression detection.
 *
 * Design invariants:
 * 1. Strict two-tier separation: every report carries `suite: "canary" | "fresh"`
 *    and `datasetVersion` + `subsetHash`. Canary (frozen hard-dev/hard-eval +
 *    SWE-bench Verified fixed subset) and fresh slices are NEVER mixed in
 *    comparisons.
 * 2. Pre-run budget preview (`N instances × maxTurns / maxTokens = total cap`)
 *    and strict distinction of `budget_exceeded` from `failed` and `passed`.
 * 3. Per-instance immediate JSONL checkpoint (`fsync`) so re-runs skip
 *    completed instances. When any run condition (`configHash`) changes, a
 *    distinct `runId` and separate checkpoint file are allocated automatically.
 * 4. Primary regression signal is the pass/fail flip list (`regressions`,
 *    `fixes`, `newlyBudgetExceeded`) + median turns/tokens deltas — without
 *    adding further complexity to the existing statistical verdict gate.
 */

export const SuiteTierSchema = z.enum(["canary", "fresh"]);
export type SuiteTier = z.infer<typeof SuiteTierSchema>;

export const FROZEN_CANARY_SUITES = [
  "hard-dev",
  "hard-eval",
  "swebench-verified-subset",
] as const;

export const ContinuousInstanceStatusSchema = z.enum([
  "passed",
  "failed",
  "budget_exceeded",
]);
export type ContinuousInstanceStatus = z.infer<
  typeof ContinuousInstanceStatusSchema
>;

export const ContinuousRunConfigSchema = z
  .object({
    suite: SuiteTierSchema,
    suiteName: z.string().trim().min(1).max(120),
    datasetVersion: z.string().trim().min(1).max(100),
    subsetHash: z.string().regex(/^[0-9a-f]{64}$/),
    provider: z.string().trim().min(1).max(100),
    model: z.string().trim().min(1).max(200),
    modelFamily: z.string().trim().min(1).max(60),
    variantHash: z.string().regex(/^[0-9a-f]{64}$/),
    maxTurnsPerInstance: z.number().int().min(1),
    maxTokensPerInstance: z.number().int().min(1),
  })
  .strict();

export type ContinuousRunConfig = z.infer<typeof ContinuousRunConfigSchema>;

export interface BudgetPreview {
  readonly instanceCount: number;
  readonly maxTurnsPerInstance: number;
  readonly maxTokensPerInstance: number;
  readonly totalMaxTurns: number;
  readonly totalMaxTokens: number;
  readonly formatted: string;
}

export function buildBudgetPreview(input: {
  readonly instanceCount: number;
  readonly maxTurnsPerInstance: number;
  readonly maxTokensPerInstance: number;
}): BudgetPreview {
  const instanceCount = Math.max(0, Math.floor(input.instanceCount));
  const maxTurns = Math.max(1, Math.floor(input.maxTurnsPerInstance));
  const maxTokens = Math.max(1, Math.floor(input.maxTokensPerInstance));
  const totalMaxTurns = instanceCount * maxTurns;
  const totalMaxTokens = instanceCount * maxTokens;
  return {
    instanceCount,
    maxTurnsPerInstance: maxTurns,
    maxTokensPerInstance: maxTokens,
    totalMaxTurns,
    totalMaxTokens,
    formatted: `${instanceCount}件 × 上限 ${maxTurns}ターン / ${maxTokens.toLocaleString("en-US")}トークン = 合計上限 ${totalMaxTurns}ターン / ${totalMaxTokens.toLocaleString("en-US")}トークン`,
  };
}

export function computeContinuousConfigHash(
  config: ContinuousRunConfig,
): string {
  const validated = ContinuousRunConfigSchema.parse(config);
  return crypto
    .createHash("sha256")
    .update(JSON.stringify(validated), "utf8")
    .digest("hex");
}

export function computeTaskIdsHash(taskIds: readonly string[]): string {
  return crypto
    .createHash("sha256")
    .update(JSON.stringify([...taskIds]), "utf8")
    .digest("hex");
}

/**
 * Classifies an instance outcome so reaching the turn or token budget ceiling
 * is reported explicitly as `budget_exceeded` rather than conflated with
 * `failed`.
 */
export function classifyContinuousInstanceStatus(input: {
  readonly passed: boolean;
  readonly endReason: string;
  readonly turns: number;
  readonly totalTokens: number;
  readonly maxTurnsPerInstance: number;
  readonly maxTokensPerInstance: number;
}): ContinuousInstanceStatus {
  if (input.passed) return "passed";
  const reason = input.endReason.toLowerCase();
  if (
    reason === "budget_exceeded" ||
    reason === "max_steps" ||
    reason === "max_tokens" ||
    input.turns >= input.maxTurnsPerInstance ||
    input.totalTokens >= input.maxTokensPerInstance
  ) {
    return "budget_exceeded";
  }
  return "failed";
}

export const ContinuousInstanceResultSchema = z
  .object({
    instanceId: z.string().trim().min(1).max(200),
    status: ContinuousInstanceStatusSchema,
    passed: z.boolean(),
    endReason: z.string().trim().min(1).max(80),
    turns: z.number().int().min(0),
    tokens: TokenBreakdownSchema,
    elapsedMs: z.number().int().min(0),
    recordedAt: z.string().min(1),
    error: z.string().max(1000).optional(),
  })
  .strict();

export type ContinuousInstanceResult = z.infer<
  typeof ContinuousInstanceResultSchema
>;

const CheckpointMetaLineSchema = z
  .object({
    kind: z.literal("meta"),
    runId: z.string().min(1),
    configHash: z.string().regex(/^[0-9a-f]{64}$/),
    config: ContinuousRunConfigSchema,
    createdAt: z.string().min(1),
  })
  .strict();

const CheckpointResultLineSchema = z
  .object({
    kind: z.literal("result"),
    runId: z.string().min(1),
    configHash: z.string().regex(/^[0-9a-f]{64}$/),
    result: ContinuousInstanceResultSchema,
  })
  .strict();

export const ContinuousBenchReportSchema = z
  .object({
    schemaVersion: z.literal(1),
    runId: z.string().min(1),
    suite: SuiteTierSchema,
    suiteName: z.string().min(1),
    datasetVersion: z.string().min(1),
    subsetHash: z.string().regex(/^[0-9a-f]{64}$/),
    configHash: z.string().regex(/^[0-9a-f]{64}$/),
    provider: z.string().min(1),
    model: z.string().min(1),
    modelFamily: z.string().min(1),
    variantHash: z.string().regex(/^[0-9a-f]{64}$/),
    maxTurnsPerInstance: z.number().int().min(1),
    maxTokensPerInstance: z.number().int().min(1),
    createdAt: z.string().min(1),
    updatedAt: z.string().min(1),
    totalInstances: z.number().int().min(0),
    passedCount: z.number().int().min(0),
    failedCount: z.number().int().min(0),
    budgetExceededCount: z.number().int().min(0),
    results: z.array(ContinuousInstanceResultSchema),
  })
  .strict();

export type ContinuousBenchReport = z.infer<
  typeof ContinuousBenchReportSchema
>;

function appendLineFsync(filePath: string, payload: unknown): void {
  fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
  const fd = fs.openSync(filePath, "a", 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify(payload)}\n`, null, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export interface LoadedContinuousCheckpoint {
  readonly runId: string | null;
  readonly configHash: string | null;
  readonly completed: Map<string, ContinuousInstanceResult>;
  readonly corruptedLines: number;
}

export function loadContinuousCheckpoint(
  checkpointPath: string,
): LoadedContinuousCheckpoint {
  let raw: string;
  try {
    raw = fs.readFileSync(checkpointPath, "utf8");
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { code?: unknown }).code
        : undefined;
    if (code === "ENOENT") {
      return {
        runId: null,
        configHash: null,
        completed: new Map(),
        corruptedLines: 0,
      };
    }
    throw err;
  }

  let runId: string | null = null;
  let configHash: string | null = null;
  const completed = new Map<string, ContinuousInstanceResult>();
  let corruptedLines = 0;

  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const meta = CheckpointMetaLineSchema.safeParse(parsed);
      if (meta.success) {
        runId = meta.data.runId;
        configHash = meta.data.configHash;
        continue;
      }
      const res = CheckpointResultLineSchema.safeParse(parsed);
      if (res.success) {
        if (runId === null) runId = res.data.runId;
        if (configHash === null) configHash = res.data.configHash;
        completed.set(res.data.result.instanceId, res.data.result);
        continue;
      }
      corruptedLines += 1;
    } catch {
      corruptedLines += 1;
    }
  }

  return { runId, configHash, completed, corruptedLines };
}

export interface ContinuousBenchInstanceExecution {
  readonly passed: boolean;
  readonly endReason: string;
  readonly turns: number;
  readonly tokens: TokenBreakdown;
  readonly elapsedMs: number;
  readonly error?: string;
}

export interface RunContinuousBenchOptions {
  readonly config: ContinuousRunConfig;
  readonly instanceIds: readonly string[];
  readonly checkpointPath: string;
  readonly executeInstance: (
    instanceId: string,
  ) => Promise<ContinuousBenchInstanceExecution>;
  readonly onBudgetPreview?: (preview: BudgetPreview) => void;
  readonly runIdOverride?: string;
}

export interface RunContinuousBenchOutput {
  readonly report: ContinuousBenchReport;
  readonly budgetPreview: BudgetPreview;
  readonly activeCheckpointPath: string;
  readonly startedNewRunDueToConfigChange: boolean;
  readonly skippedResumed: number;
  readonly executedNow: number;
}

function deriveSeparateCheckpointPath(
  baseCheckpointPath: string,
  configHash: string,
): string {
  const dir = path.dirname(baseCheckpointPath);
  const ext = path.extname(baseCheckpointPath) || ".jsonl";
  const base = path.basename(baseCheckpointPath, ext);
  return path.join(dir, `${base}-${configHash.slice(0, 12)}${ext}`);
}

/**
 * Executes a continuous benchmark run with:
 * - pre-run budget preview callback,
 * - per-instance immediate `fsync` checkpoint persistence,
 * - automatic resume skipping completed instances when `configHash` matches,
 * - automatic separate deterministic run checkpoint (`<base>-<configHash12>.jsonl`)
 *   whenever `configHash` changes so changed conditions never mix AND still
 *   resume cleanly across crashes,
 * - strict `budget_exceeded` vs `failed` vs `passed` classification.
 */
export async function runContinuousBenchmark(
  opts: RunContinuousBenchOptions,
): Promise<RunContinuousBenchOutput> {
  const config = ContinuousRunConfigSchema.parse(opts.config);
  const actualTaskIdsHash = computeTaskIdsHash(opts.instanceIds);
  if (actualTaskIdsHash !== config.subsetHash) {
    throw new Error(
      `subsetHash mismatch: instanceIds hash (${actualTaskIdsHash.slice(0, 12)}) !== config.subsetHash (${config.subsetHash.slice(0, 12)})`,
    );
  }
  const configHash = computeContinuousConfigHash(config);
  const budgetPreview = buildBudgetPreview({
    instanceCount: opts.instanceIds.length,
    maxTurnsPerInstance: config.maxTurnsPerInstance,
    maxTokensPerInstance: config.maxTokensPerInstance,
  });
  opts.onBudgetPreview?.(budgetPreview);

  const existingBase = loadContinuousCheckpoint(opts.checkpointPath);
  let activeCheckpointPath = opts.checkpointPath;
  let startedNewRunDueToConfigChange = false;
  let runId: string;
  let completed: Map<string, ContinuousInstanceResult>;

  if (existingBase.configHash !== null && existingBase.configHash !== configHash) {
    // Condition changed -> deterministically route to a separate per-configHash
    // checkpoint file so old runs are untouched AND this changed config can
    // still resume if interrupted!
    startedNewRunDueToConfigChange = true;
    activeCheckpointPath = deriveSeparateCheckpointPath(
      opts.checkpointPath,
      configHash,
    );
    const existingDerived = loadContinuousCheckpoint(activeCheckpointPath);
    if (existingDerived.runId !== null && existingDerived.configHash === configHash) {
      runId = existingDerived.runId;
      completed = existingDerived.completed;
    } else {
      runId = opts.runIdOverride ?? `run-${configHash.slice(0, 12)}`;
      completed = new Map();
      appendLineFsync(activeCheckpointPath, {
        kind: "meta",
        runId,
        configHash,
        config,
        createdAt: new Date().toISOString(),
      });
    }
  } else if (existingBase.runId !== null && existingBase.configHash === configHash) {
    // Same condition -> resume!
    runId = existingBase.runId;
    completed = existingBase.completed;
  } else {
    // Brand-new checkpoint
    runId = opts.runIdOverride ?? `run-${configHash.slice(0, 12)}`;
    completed = new Map();
    appendLineFsync(activeCheckpointPath, {
      kind: "meta",
      runId,
      configHash,
      config,
      createdAt: new Date().toISOString(),
    });
  }

  let skippedResumed = 0;
  let executedNow = 0;
  const orderedResults: ContinuousInstanceResult[] = [];

  for (const instanceId of opts.instanceIds) {
    const prev = completed.get(instanceId);
    if (prev) {
      skippedResumed += 1;
      orderedResults.push(prev);
      continue;
    }

    const rawExec = await opts.executeInstance(instanceId);
    const status = classifyContinuousInstanceStatus({
      passed: rawExec.passed,
      endReason: rawExec.endReason,
      turns: rawExec.turns,
      totalTokens: rawExec.tokens.totalTokens,
      maxTurnsPerInstance: config.maxTurnsPerInstance,
      maxTokensPerInstance: config.maxTokensPerInstance,
    });

    const record: ContinuousInstanceResult = ContinuousInstanceResultSchema.parse(
      {
        instanceId,
        status,
        passed: status === "passed",
        endReason: rawExec.endReason,
        turns: rawExec.turns,
        tokens: rawExec.tokens,
        elapsedMs: rawExec.elapsedMs,
        recordedAt: new Date().toISOString(),
        ...(rawExec.error ? { error: rawExec.error } : {}),
      },
    );

    appendLineFsync(activeCheckpointPath, {
      kind: "result",
      runId,
      configHash,
      result: record,
    });
    completed.set(instanceId, record);
    orderedResults.push(record);
    executedNow += 1;
  }

  const nowIso = new Date().toISOString();
  const report = ContinuousBenchReportSchema.parse({
    schemaVersion: 1,
    runId,
    suite: config.suite,
    suiteName: config.suiteName,
    datasetVersion: config.datasetVersion,
    subsetHash: config.subsetHash,
    configHash,
    provider: config.provider,
    model: config.model,
    modelFamily: config.modelFamily,
    variantHash: config.variantHash,
    maxTurnsPerInstance: config.maxTurnsPerInstance,
    maxTokensPerInstance: config.maxTokensPerInstance,
    createdAt: orderedResults[0]?.recordedAt ?? nowIso,
    updatedAt: nowIso,
    totalInstances: orderedResults.length,
    passedCount: orderedResults.filter((r) => r.status === "passed").length,
    failedCount: orderedResults.filter((r) => r.status === "failed").length,
    budgetExceededCount: orderedResults.filter(
      (r) => r.status === "budget_exceeded",
    ).length,
    results: orderedResults,
  });

  return {
    report,
    budgetPreview,
    activeCheckpointPath,
    startedNewRunDueToConfigChange,
    skippedResumed,
    executedNow,
  };
}

/* -------------------------------------------------------------------------- */
/*  Regression Reading: Pass/Fail Flip List + Median Turns/Tokens Deltas      */
/* -------------------------------------------------------------------------- */

function median(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid]!;
  return (sorted[mid - 1]! + sorted[mid]!) / 2;
}

export interface ContinuousFlipComparison {
  readonly suite: SuiteTier;
  readonly datasetVersion: string;
  readonly subsetHash: string;
  /** Passed before, failed (non-budget) after. */
  readonly regressions: readonly string[];
  /** Passed before, hit budget_exceeded after (regression to budget cap). */
  readonly passedToBudgetExceeded: readonly string[];
  /** Failed or budget_exceeded before, passed after. */
  readonly fixes: readonly string[];
  /** Newly hit budget_exceeded (was passed or failed). */
  readonly newlyBudgetExceeded: readonly string[];
  /** Previously budget_exceeded, now passed. */
  readonly resolvedBudgetExceeded: readonly string[];
  readonly unchangedPass: readonly string[];
  readonly unchangedNonPass: readonly string[];
  readonly medianTurnsBefore: number;
  readonly medianTurnsAfter: number;
  readonly medianTurnsDelta: number;
  readonly medianTokensBefore: number;
  readonly medianTokensAfter: number;
  readonly medianTokensDelta: number;
  readonly medianUncachedTokensBefore: number;
  readonly medianUncachedTokensAfter: number;
  readonly medianCachedTokensBefore: number;
  readonly medianCachedTokensAfter: number;
  readonly medianOutputTokensBefore: number;
  readonly medianOutputTokensAfter: number;
}

/**
 * Compares two continuous benchmark reports.
 * Fail-closed: strictly refuses mixing `canary` and `fresh`, or mismatched
 * `datasetVersion` / `subsetHash`.
 */
export function compareContinuousBenchRuns(
  before: ContinuousBenchReport,
  after: ContinuousBenchReport,
): ContinuousFlipComparison {
  if (before.suite !== after.suite) {
    throw new Error(
      `suite_tier_mismatch: cannot mix "${before.suite}" and "${after.suite}" metrics`,
    );
  }
  if (before.datasetVersion !== after.datasetVersion) {
    throw new Error(
      `dataset_version_mismatch: before=${before.datasetVersion} vs after=${after.datasetVersion}`,
    );
  }
  if (before.subsetHash !== after.subsetHash) {
    throw new Error(
      `subset_hash_mismatch: before=${before.subsetHash.slice(0, 12)} vs after=${after.subsetHash.slice(0, 12)}`,
    );
  }

  if (before.results.length !== after.results.length) {
    throw new Error(
      `instance count mismatch: before=${before.results.length} vs after=${after.results.length}`,
    );
  }
  const prevById = new Map(before.results.map((r) => [r.instanceId, r]));
  const regressions: string[] = [];
  const passedToBudgetExceeded: string[] = [];
  const fixes: string[] = [];
  const newlyBudgetExceeded: string[] = [];
  const resolvedBudgetExceeded: string[] = [];
  const unchangedPass: string[] = [];
  const unchangedNonPass: string[] = [];

  for (const cur of after.results) {
    const prev = prevById.get(cur.instanceId);
    if (!prev) {
      throw new Error(
        `instance "${cur.instanceId}" missing in before report despite matching subsetHash`,
      );
    }
    if (prev.status === "passed" && cur.status === "failed") {
      regressions.push(cur.instanceId);
    } else if (prev.status !== "passed" && cur.status === "passed") {
      fixes.push(cur.instanceId);
      if (prev.status === "budget_exceeded") {
        resolvedBudgetExceeded.push(cur.instanceId);
      }
    } else if (
      prev.status !== "budget_exceeded" &&
      cur.status === "budget_exceeded"
    ) {
      newlyBudgetExceeded.push(cur.instanceId);
      if (prev.status === "passed") {
        passedToBudgetExceeded.push(cur.instanceId);
      }
    } else if (prev.status === "passed" && cur.status === "passed") {
      unchangedPass.push(cur.instanceId);
    } else {
      unchangedNonPass.push(cur.instanceId);
    }
  }

  const medTurnsBefore = median(before.results.map((r) => r.turns));
  const medTurnsAfter = median(after.results.map((r) => r.turns));
  const medTokensBefore = median(before.results.map((r) => r.tokens.totalTokens));
  const medTokensAfter = median(after.results.map((r) => r.tokens.totalTokens));

  return {
    suite: after.suite,
    datasetVersion: after.datasetVersion,
    subsetHash: after.subsetHash,
    regressions,
    passedToBudgetExceeded,
    fixes,
    newlyBudgetExceeded,
    resolvedBudgetExceeded,
    unchangedPass,
    unchangedNonPass,
    medianTurnsBefore: medTurnsBefore,
    medianTurnsAfter: medTurnsAfter,
    medianTurnsDelta: medTurnsAfter - medTurnsBefore,
    medianTokensBefore: medTokensBefore,
    medianTokensAfter: medTokensAfter,
    medianTokensDelta: medTokensAfter - medTokensBefore,
    medianUncachedTokensBefore: median(
      before.results.map((r) => r.tokens.uncachedInputTokens),
    ),
    medianUncachedTokensAfter: median(
      after.results.map((r) => r.tokens.uncachedInputTokens),
    ),
    medianCachedTokensBefore: median(
      before.results.map((r) => r.tokens.cachedInputTokens),
    ),
    medianCachedTokensAfter: median(
      after.results.map((r) => r.tokens.cachedInputTokens),
    ),
    medianOutputTokensBefore: median(
      before.results.map((r) => r.tokens.outputTokens),
    ),
    medianOutputTokensAfter: median(
      after.results.map((r) => r.tokens.outputTokens),
    ),
  };
}

function fmtDelta(n: number): string {
  return n >= 0 ? `+${n}` : String(n);
}

/**
 * Formats regression comparison focusing on pass/fail flips and median
 * turns/tokens deltas (instead of aggregate pass rate alone).
 */
export function formatContinuousComparisonMarkdown(
  cmp: ContinuousFlipComparison,
): string {
  const lines = [
    `## Continuous Benchmark Regression Diff (suite=${cmp.suite}, datasetVersion=${cmp.datasetVersion}, subset=${cmp.subsetHash.slice(0, 12)})`,
    "",
    `- **Regressions (PASS → FAIL)**: ${cmp.regressions.length > 0 ? cmp.regressions.join(", ") : "(none)"}`,
    `- **Fixes (NON-PASS → PASS)**: ${cmp.fixes.length > 0 ? cmp.fixes.join(", ") : "(none)"}`,
    `- **Newly budget_exceeded**: ${cmp.newlyBudgetExceeded.length > 0 ? cmp.newlyBudgetExceeded.join(", ") : "(none)"}`,
    `- **Median Turns**: ${cmp.medianTurnsBefore} → ${cmp.medianTurnsAfter} (${fmtDelta(cmp.medianTurnsDelta)})`,
    `- **Median Total Tokens**: ${cmp.medianTokensBefore} → ${cmp.medianTokensAfter} (${fmtDelta(cmp.medianTokensDelta)}) [uncached ${cmp.medianUncachedTokensBefore}→${cmp.medianUncachedTokensAfter}, cached ${cmp.medianCachedTokensBefore}→${cmp.medianCachedTokensAfter}, out ${cmp.medianOutputTokensBefore}→${cmp.medianOutputTokensAfter}]`,
    "",
  ];
  return lines.join("\n");
}
