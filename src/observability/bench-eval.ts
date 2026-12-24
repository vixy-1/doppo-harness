import fs from "node:fs";
import { z } from "zod";
import {
  coerceEffort,
  getProvider,
  isProviderId,
} from "../config/model-catalog.js";
import { resolveRuntimePaths } from "../config/paths.js";
import {
  loadSettings,
  resolveEffectiveApiKey,
  tryHttpOrigin,
  type Settings,
} from "../config/settings.js";
import { finiteNonNegativeInt, type TurnUsage } from "../core/types.js";
import type { ToolFailureCategory } from "./adaptive-metrics.js";

/**
 * Local-only statistical evaluation & verdict gate for doppo-harness benchmarks.
 *
 * Completely separated from `telemetry.ts` (zero network I/O).
 * Designed around three invariants:
 * 1. Failure-driven: never emit an accept/reject verdict from a single run.
 * 2. Mechanical guarantee: aggregation, pass^3, Student-t CI, required run
 *    count, and fail-closed "insufficient_runs" / "unconfirmed" verdicts are
 *    computed in code, not left to prose.
 * 3. Strict input validation: every external JSON report loaded for comparison
 *    is validated with Zod before any statistic is computed.
 */

export const BENCH_REPORT_SCHEMA_VERSION = 2 as const;
export const DEFAULT_MIN_RUNS_FOR_VERDICT = 3;
export const DEFAULT_ALPHA = 0.05;
export const DEFAULT_POWER = 0.8;
export const DEFAULT_MDE_SUCCESS_PT = 2;
export const DEFAULT_MDE_RELATIVE_PCT = 10;

const TOOL_FAILURE_CATEGORIES = [
  "not_found",
  "ambiguous",
  "indent_only",
  "boundary_mismatch",
  "range_out_of_bounds",
  "parse_error",
  "guard_rejected",
  "syntax_error",
  "invalid_args",
  "timeout",
  "other",
] as const satisfies readonly ToolFailureCategory[];

export const ToolFailureCategorySchema = z.enum(TOOL_FAILURE_CATEGORIES);

const NonNegIntSchema = z.number().int().min(0);
const PosIntSchema = z.number().int().min(1);
const FiniteNonNegNumberSchema = z.number().finite().min(0);

export const FailureCountsSchema = z
  .record(ToolFailureCategorySchema, NonNegIntSchema)
  .default({});

export const TokenBreakdownSchema = z
  .object({
    uncachedInputTokens: NonNegIntSchema,
    cachedInputTokens: NonNegIntSchema,
    outputTokens: NonNegIntSchema,
    totalTokens: NonNegIntSchema,
  })
  .strict();

export type TokenBreakdown = z.infer<typeof TokenBreakdownSchema>;

export const TaskFailureDetailSchema = z
  .object({
    taskId: z.string().min(1),
    endReason: z.string().min(1),
    failureCategories: FailureCountsSchema,
    error: z.string().min(1).optional(),
  })
  .strict();

export type TaskFailureDetail = z.infer<typeof TaskFailureDetailSchema>;

export const BenchmarkTaskResultSchema = z
  .object({
    id: z.string().min(1),
    passed: z.boolean(),
    endReason: z.string().min(1),
    turns: NonNegIntSchema,
    skippedModelCalls: NonNegIntSchema,
    toolCalls: NonNegIntSchema,
    toolErrors: NonNegIntSchema,
    failureCounts: FailureCountsSchema,
    circuitTrips: NonNegIntSchema,
    tokens: TokenBreakdownSchema,
    elapsedMs: NonNegIntSchema,
    error: z.string().optional(),
  })
  .strict();

export type BenchmarkTaskResult = z.infer<typeof BenchmarkTaskResultSchema>;

export const BenchmarkRunResultSchema = z
  .object({
    runIndex: PosIntSchema,
    startedAt: z.string().min(1),
    totalTasks: PosIntSchema,
    passedTasks: NonNegIntSchema,
    successRate: z.number().finite().min(0).max(100),
    totalTurns: NonNegIntSchema,
    avgTurns: FiniteNonNegNumberSchema,
    skippedModelCalls: NonNegIntSchema,
    totalToolCalls: NonNegIntSchema,
    totalToolErrors: NonNegIntSchema,
    indentAbsorptions: NonNegIntSchema,
    failureCounts: FailureCountsSchema,
    totalCircuitTrips: NonNegIntSchema,
    tokens: TokenBreakdownSchema,
    avgTokens: FiniteNonNegNumberSchema,
    elapsedMs: NonNegIntSchema,
    failures: z.array(TaskFailureDetailSchema),
    tasks: z.array(BenchmarkTaskResultSchema).min(1),
  })
  .strict();

export type BenchmarkRunResult = z.infer<typeof BenchmarkRunResultSchema>;

export const BenchmarkAggregateSummarySchema = z
  .object({
    runCount: PosIntSchema,
    failedRunCount: NonNegIntSchema,
    totalTasks: PosIntSchema,
    meanSuccessRate: z.number().finite().min(0).max(100),
    sdSuccessRate: z.number().finite().min(0).nullable(),
    /** Unbiased combinatorial pass^3 percentage across tasks; null when runCount < 3. */
    passPow3: z.number().finite().min(0).max(100).nullable(),
    /** Percentage of tasks that passed in every single run. */
    allRunsPassRate: z.number().finite().min(0).max(100),
    medianTurns: FiniteNonNegNumberSchema,
    meanTurns: FiniteNonNegNumberSchema,
    sdTurns: z.number().finite().min(0).nullable(),
    medianAvgTurns: FiniteNonNegNumberSchema,
    meanAvgTurns: FiniteNonNegNumberSchema,
    medianTokens: FiniteNonNegNumberSchema,
    meanTokens: FiniteNonNegNumberSchema,
    sdTokens: z.number().finite().min(0).nullable(),
    medianAvgTokens: FiniteNonNegNumberSchema,
    meanAvgTokens: FiniteNonNegNumberSchema,
    medianUncachedInputTokens: FiniteNonNegNumberSchema,
    medianCachedInputTokens: FiniteNonNegNumberSchema,
    medianOutputTokens: FiniteNonNegNumberSchema,
    meanUncachedInputTokens: FiniteNonNegNumberSchema,
    meanCachedInputTokens: FiniteNonNegNumberSchema,
    meanOutputTokens: FiniteNonNegNumberSchema,
    totalSkippedModelCalls: NonNegIntSchema,
    meanSkippedModelCalls: FiniteNonNegNumberSchema,
    totalToolCalls: NonNegIntSchema,
    totalToolErrors: NonNegIntSchema,
    indentAbsorptions: NonNegIntSchema,
    failureCounts: FailureCountsSchema,
    totalElapsedMs: NonNegIntSchema,
  })
  .strict();

export type BenchmarkAggregateSummary = z.infer<
  typeof BenchmarkAggregateSummarySchema
>;

export const BenchmarkModeSchema = z.enum(["mock", "live"]);
export type BenchmarkMode = z.infer<typeof BenchmarkModeSchema>;

export const BenchmarkSuiteReportSchema = z
  .object({
    schemaVersion: z.literal(BENCH_REPORT_SCHEMA_VERSION),
    createdAt: z.string().min(1),
    mode: BenchmarkModeSchema,
    scenario: z.string().min(1),
    provider: z.string().min(1),
    model: z.string().min(1),
    modelFamily: z.string().min(1),
    maxToolOutputChars: PosIntSchema,
    taskIds: z.array(z.string().min(1)).min(1),
    runCount: PosIntSchema,
    runs: z.array(BenchmarkRunResultSchema).min(1),
    aggregate: BenchmarkAggregateSummarySchema,
  })
  .strict()
  .superRefine((r, ctx) => {
    if (r.runCount !== r.runs.length) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["runCount"],
        message: "runCount must equal runs.length",
      });
    }
    const expectedIds = new Set(r.taskIds);
    if (expectedIds.size !== r.taskIds.length) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["taskIds"],
        message: "taskIds must not contain duplicates",
      });
    }
    for (let i = 0; i < r.runs.length; i++) {
      const run = r.runs[i]!;
      if (run.totalTasks !== run.tasks.length) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["runs", i, "totalTasks"],
          message: "run.totalTasks must equal run.tasks.length",
        });
      }
      const seen = new Set<string>();
      for (let j = 0; j < run.tasks.length; j++) {
        const id = run.tasks[j]!.id;
        if (seen.has(id)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["runs", i, "tasks", j, "id"],
            message: `duplicate task id "${id}" in run ${run.runIndex}`,
          });
        }
        seen.add(id);
        if (!expectedIds.has(id)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["runs", i, "tasks", j, "id"],
            message: `unexpected task id "${id}" not listed in suite taskIds`,
          });
        }
      }
      if (seen.size !== expectedIds.size) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["runs", i, "tasks"],
          message: `run ${run.runIndex} is missing one or more suite tasks`,
        });
      }
    }
  });

export type BenchmarkSuiteReport = z.infer<typeof BenchmarkSuiteReportSchema>;

/** Legacy single-run JSON schema (pre-v2 `benchmark.mjs --out` files). */
const LegacyTaskResultSchema = z
  .object({
    id: z.string().min(1),
    passed: z.boolean(),
    endReason: z.string().min(1),
    turns: NonNegIntSchema,
    skippedModelCalls: NonNegIntSchema.optional(),
    toolCalls: NonNegIntSchema,
    toolErrors: NonNegIntSchema,
    circuitTrips: NonNegIntSchema,
    usage: z
      .object({
        inputTokens: NonNegIntSchema.optional(),
        outputTokens: NonNegIntSchema.optional(),
        totalTokens: NonNegIntSchema.optional(),
        cachedInputTokens: NonNegIntSchema.optional(),
      })
      .passthrough(),
    elapsedMs: NonNegIntSchema,
    error: z.string().optional(),
  })
  .passthrough();

const LegacySuiteReportSchema = z
  .object({
    mode: BenchmarkModeSchema,
    scenario: z.string().min(1),
    provider: z.string().min(1),
    model: z.string().min(1),
    modelFamily: z.string().min(1),
    maxToolOutputChars: PosIntSchema,
    totalTasks: PosIntSchema,
    passedTasks: NonNegIntSchema,
    successRate: z.number().finite().min(0).max(100),
    totalTurns: NonNegIntSchema,
    avgTurns: FiniteNonNegNumberSchema,
    skippedModelCalls: NonNegIntSchema.optional(),
    totalToolCalls: NonNegIntSchema,
    totalToolErrors: NonNegIntSchema,
    indentAbsorptions: NonNegIntSchema.optional(),
    failureCounts: FailureCountsSchema.optional(),
    totalCircuitTrips: NonNegIntSchema,
    inputTokens: NonNegIntSchema,
    outputTokens: NonNegIntSchema,
    cachedInputTokens: NonNegIntSchema,
    totalTokens: NonNegIntSchema,
    avgTokens: FiniteNonNegNumberSchema,
    elapsedMs: NonNegIntSchema,
    tasks: z.array(LegacyTaskResultSchema).min(1),
  })
  .passthrough();

export interface RawUsageLike {
  inputTokens?: number | undefined;
  outputTokens?: number | undefined;
  totalTokens?: number | undefined;
  cachedInputTokens?: number | undefined;
}

/**
 * Splits a raw `TurnUsage` into non-negative `uncachedInputTokens`,
 * `cachedInputTokens`, `outputTokens`, and `totalTokens`.
 */
export function computeTokenBreakdown(
  usage: RawUsageLike | TurnUsage | undefined | null,
): TokenBreakdown {
  const inputTokens = finiteNonNegativeInt(usage?.inputTokens);
  const rawCached = finiteNonNegativeInt(usage?.cachedInputTokens);
  const cachedInputTokens = Math.min(inputTokens, rawCached);
  const uncachedInputTokens = Math.max(0, inputTokens - cachedInputTokens);
  const outputTokens = finiteNonNegativeInt(usage?.outputTokens);
  const rawTotal = finiteNonNegativeInt(usage?.totalTokens);
  const totalTokens = rawTotal > 0 ? rawTotal : inputTokens + outputTokens;
  return {
    uncachedInputTokens,
    cachedInputTokens,
    outputTokens,
    totalTokens,
  };
}

export function sumTokenBreakdowns(
  items: readonly TokenBreakdown[],
): TokenBreakdown {
  let uncachedInputTokens = 0;
  let cachedInputTokens = 0;
  let outputTokens = 0;
  let totalTokens = 0;
  for (const item of items) {
    uncachedInputTokens += item.uncachedInputTokens;
    cachedInputTokens += item.cachedInputTokens;
    outputTokens += item.outputTokens;
    totalTokens += item.totalTokens;
  }
  return {
    uncachedInputTokens,
    cachedInputTokens,
    outputTokens,
    totalTokens,
  };
}

export function mergeFailureCounts(
  maps: readonly Partial<Record<ToolFailureCategory, number>>[],
): Partial<Record<ToolFailureCategory, number>> {
  const merged: Partial<Record<ToolFailureCategory, number>> = {};
  for (const map of maps) {
    for (const cat of TOOL_FAILURE_CATEGORIES) {
      const count = map[cat];
      if (typeof count === "number" && Number.isFinite(count) && count > 0) {
        merged[cat] = (merged[cat] ?? 0) + Math.floor(count);
      }
    }
  }
  return merged;
}

function roundTo(value: number, decimals: number): number {
  const factor = 10 ** decimals;
  return Math.round(value * factor) / factor;
}

export function computeMean(values: readonly number[]): number {
  if (values.length === 0) return 0;
  let sum = 0;
  for (const v of values) sum += v;
  return sum / values.length;
}

export function computeMedian(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[mid]!;
  }
  return (sorted[mid - 1]! + sorted[mid]!) / 2;
}

/**
 * Bessel-corrected sample standard deviation (`n - 1` denominator).
 * Returns `null` when `values.length < 2` because variance is undefined for a
 * single observation.
 */
export function computeSampleSd(values: readonly number[]): number | null {
  if (values.length < 2) return null;
  const mean = computeMean(values);
  let sumSq = 0;
  for (const v of values) {
    const diff = v - mean;
    sumSq += diff * diff;
  }
  return Math.sqrt(sumSq / (values.length - 1));
}

/**
 * Exact unbiased combinatorial `pass^k` (default `k = 3`) for a single task
 * that passed `passedRuns` times out of `totalRuns` runs:
 *   C(passedRuns, k) / C(totalRuns, k)
 * Returns `null` when `totalRuns < k`.
 */
export function computeTaskPassPowK(
  passedRuns: number,
  totalRuns: number,
  k = 3,
): number | null {
  if (
    !Number.isInteger(totalRuns) ||
    !Number.isInteger(passedRuns) ||
    !Number.isInteger(k) ||
    k < 1 ||
    totalRuns < k ||
    passedRuns < 0 ||
    passedRuns > totalRuns
  ) {
    return null;
  }
  if (passedRuns < k) return 0;
  if (passedRuns === totalRuns) return 1;
  let prob = 1;
  for (let i = 0; i < k; i++) {
    prob *= (passedRuns - i) / (totalRuns - i);
  }
  return prob;
}

/**
 * Computes suite-wide `pass^k` (percentage in `0..100`) averaged across tasks.
 * Returns `null` when `runs.length < k` (fail-closed: never fabricates `pass^3`
 * from fewer than 3 runs) or if duplicate task IDs appear in `taskIds`.
 */
export function computeSuitePassPowK(
  taskIds: readonly string[],
  runs: readonly BenchmarkRunResult[],
  k = 3,
): { passPowK: number | null; perTask: number[] | null } {
  if (taskIds.length === 0 || runs.length < k) {
    return { passPowK: null, perTask: null };
  }
  const passCounts = new Map<string, number>();
  for (const id of taskIds) {
    if (passCounts.has(id)) {
      return { passPowK: null, perTask: null };
    }
    passCounts.set(id, 0);
  }
  for (const run of runs) {
    const seenInRun = new Set<string>();
    for (const task of run.tasks) {
      if (seenInRun.has(task.id)) continue;
      seenInRun.add(task.id);
      if (task.passed && passCounts.has(task.id)) {
        passCounts.set(task.id, (passCounts.get(task.id) ?? 0) + 1);
      }
    }
  }
  const perTask: number[] = [];
  for (const id of taskIds) {
    const c = passCounts.get(id) ?? 0;
    const p = computeTaskPassPowK(c, runs.length, k);
    if (p === null) return { passPowK: null, perTask: null };
    perTask.push(p * 100);
  }
  return {
    passPowK: roundTo(computeMean(perTask), 2),
    perTask,
  };
}

/**
 * Builds a single `BenchmarkRunResult` from per-task results.
 * Quiet on success (`failures` is empty when all tasks pass); detailed on
 * failure (`failures` captures taskId, endReason, tool failure categories, and
 * diagnostic error).
 */
export function buildBenchmarkRunResult(input: {
  runIndex: number;
  startedAt: string;
  tasks: readonly BenchmarkTaskResult[];
  indentAbsorptions: number;
}): BenchmarkRunResult {
  if (input.tasks.length === 0) {
    throw new Error("buildBenchmarkRunResult requires at least one task result");
  }
  const totalTasks = input.tasks.length;
  const passedTasks = input.tasks.filter((t) => t.passed).length;
  const successRate = roundTo((passedTasks / totalTasks) * 100, 2);
  const totalTurns = input.tasks.reduce((sum, t) => sum + t.turns, 0);
  const avgTurns = roundTo(totalTurns / totalTasks, 2);
  const skippedModelCalls = input.tasks.reduce(
    (sum, t) => sum + t.skippedModelCalls,
    0,
  );
  const totalToolCalls = input.tasks.reduce((sum, t) => sum + t.toolCalls, 0);
  const totalToolErrors = input.tasks.reduce((sum, t) => sum + t.toolErrors, 0);
  const totalCircuitTrips = input.tasks.reduce(
    (sum, t) => sum + t.circuitTrips,
    0,
  );
  const tokens = sumTokenBreakdowns(input.tasks.map((t) => t.tokens));
  const avgTokens = roundTo(tokens.totalTokens / totalTasks, 2);
  const elapsedMs = input.tasks.reduce((sum, t) => sum + t.elapsedMs, 0);
  const failureCounts = mergeFailureCounts(
    input.tasks.map((t) => t.failureCounts),
  );

  const failures: TaskFailureDetail[] = [];
  for (const task of input.tasks) {
    if (!task.passed) {
      const detail: TaskFailureDetail = {
        taskId: task.id,
        endReason: task.endReason,
        failureCategories: mergeFailureCounts([task.failureCounts]),
        ...(task.error ? { error: task.error } : {}),
      };
      failures.push(detail);
    }
  }

  return BenchmarkRunResultSchema.parse({
    runIndex: input.runIndex,
    startedAt: input.startedAt,
    totalTasks,
    passedTasks,
    successRate,
    totalTurns,
    avgTurns,
    skippedModelCalls,
    totalToolCalls,
    totalToolErrors,
    indentAbsorptions: finiteNonNegativeInt(input.indentAbsorptions),
    failureCounts,
    totalCircuitTrips,
    tokens,
    avgTokens,
    elapsedMs,
    failures,
    tasks: [...input.tasks],
  });
}

export function summarizeBenchmarkRuns(
  taskIds: readonly string[],
  runs: readonly BenchmarkRunResult[],
): BenchmarkAggregateSummary {
  if (runs.length === 0) {
    throw new Error("summarizeBenchmarkRuns requires at least one run");
  }
  if (taskIds.length === 0) {
    throw new Error("summarizeBenchmarkRuns requires at least one taskId");
  }
  const successRates = runs.map((r) => r.successRate);
  const totalTurnsArr = runs.map((r) => r.totalTurns);
  const avgTurnsArr = runs.map((r) => r.avgTurns);
  const totalTokensArr = runs.map((r) => r.tokens.totalTokens);
  const avgTokensArr = runs.map((r) => r.avgTokens);
  const uncachedArr = runs.map((r) => r.tokens.uncachedInputTokens);
  const cachedArr = runs.map((r) => r.tokens.cachedInputTokens);
  const outputArr = runs.map((r) => r.tokens.outputTokens);

  const sdSuccessRaw = computeSampleSd(successRates);
  const sdTurnsRaw = computeSampleSd(totalTurnsArr);
  const sdTokensRaw = computeSampleSd(totalTokensArr);

  const { passPowK } = computeSuitePassPowK(taskIds, runs, 3);
  const { passPowK: allRunsPass } = computeSuitePassPowK(
    taskIds,
    runs,
    runs.length,
  );

  const totalSkippedModelCalls = runs.reduce(
    (sum, r) => sum + r.skippedModelCalls,
    0,
  );
  const totalToolCalls = runs.reduce((sum, r) => sum + r.totalToolCalls, 0);
  const totalToolErrors = runs.reduce((sum, r) => sum + r.totalToolErrors, 0);
  const indentAbsorptions = runs.reduce(
    (sum, r) => sum + r.indentAbsorptions,
    0,
  );
  const totalElapsedMs = runs.reduce((sum, r) => sum + r.elapsedMs, 0);
  const failedRunCount = runs.filter((r) => r.failures.length > 0).length;

  return BenchmarkAggregateSummarySchema.parse({
    runCount: runs.length,
    failedRunCount,
    totalTasks: taskIds.length,
    meanSuccessRate: roundTo(computeMean(successRates), 2),
    sdSuccessRate: sdSuccessRaw === null ? null : roundTo(sdSuccessRaw, 4),
    passPow3: passPowK,
    allRunsPassRate: allRunsPass ?? 0,
    medianTurns: roundTo(computeMedian(totalTurnsArr), 2),
    meanTurns: roundTo(computeMean(totalTurnsArr), 2),
    sdTurns: sdTurnsRaw === null ? null : roundTo(sdTurnsRaw, 4),
    medianAvgTurns: roundTo(computeMedian(avgTurnsArr), 2),
    meanAvgTurns: roundTo(computeMean(avgTurnsArr), 2),
    medianTokens: roundTo(computeMedian(totalTokensArr), 2),
    meanTokens: roundTo(computeMean(totalTokensArr), 2),
    sdTokens: sdTokensRaw === null ? null : roundTo(sdTokensRaw, 4),
    medianAvgTokens: roundTo(computeMedian(avgTokensArr), 2),
    meanAvgTokens: roundTo(computeMean(avgTokensArr), 2),
    medianUncachedInputTokens: roundTo(computeMedian(uncachedArr), 2),
    medianCachedInputTokens: roundTo(computeMedian(cachedArr), 2),
    medianOutputTokens: roundTo(computeMedian(outputArr), 2),
    meanUncachedInputTokens: roundTo(computeMean(uncachedArr), 2),
    meanCachedInputTokens: roundTo(computeMean(cachedArr), 2),
    meanOutputTokens: roundTo(computeMean(outputArr), 2),
    totalSkippedModelCalls,
    meanSkippedModelCalls: roundTo(totalSkippedModelCalls / runs.length, 2),
    totalToolCalls,
    totalToolErrors,
    indentAbsorptions,
    failureCounts: mergeFailureCounts(runs.map((r) => r.failureCounts)),
    totalElapsedMs,
  });
}

export function buildBenchmarkSuiteReport(input: {
  createdAt?: string;
  mode: BenchmarkMode;
  scenario: string;
  provider: string;
  model: string;
  modelFamily: string;
  maxToolOutputChars: number;
  taskIds: readonly string[];
  runs: readonly BenchmarkRunResult[];
}): BenchmarkSuiteReport {
  const aggregate = summarizeBenchmarkRuns(input.taskIds, input.runs);
  return BenchmarkSuiteReportSchema.parse({
    schemaVersion: BENCH_REPORT_SCHEMA_VERSION,
    createdAt: input.createdAt ?? new Date().toISOString(),
    mode: input.mode,
    scenario: input.scenario,
    provider: input.provider,
    model: input.model,
    modelFamily: input.modelFamily,
    maxToolOutputChars: input.maxToolOutputChars,
    taskIds: [...input.taskIds],
    runCount: input.runs.length,
    runs: [...input.runs],
    aggregate,
  });
}

/**
 * Strictly validates an untrusted benchmark report JSON object (either v2
 * multi-run or legacy v1 single-run format). Throws a Zod error if invalid.
 */
export function parseBenchmarkReport(raw: unknown): BenchmarkSuiteReport {
  if (
    typeof raw === "object" &&
    raw !== null &&
    "schemaVersion" in raw &&
    (raw as Record<string, unknown>).schemaVersion ===
      BENCH_REPORT_SCHEMA_VERSION
  ) {
    const parsed = BenchmarkSuiteReportSchema.parse(raw);
    // Recompute aggregate directly from validated runs so tampered/stale
    // summary fields in an external JSON file can never mislead the gate.
    return {
      ...parsed,
      aggregate: summarizeBenchmarkRuns(parsed.taskIds, parsed.runs),
    };
  }
  const legacy = LegacySuiteReportSchema.parse(raw);
  const taskResults: BenchmarkTaskResult[] = legacy.tasks.map((t) => ({
    id: t.id,
    passed: t.passed,
    endReason: t.endReason,
    turns: t.turns,
    skippedModelCalls: t.skippedModelCalls ?? 0,
    toolCalls: t.toolCalls,
    toolErrors: t.toolErrors,
    failureCounts: {},
    circuitTrips: t.circuitTrips,
    tokens: computeTokenBreakdown(t.usage),
    elapsedMs: t.elapsedMs,
    ...(t.error !== undefined ? { error: t.error } : {}),
  }));
  const run = buildBenchmarkRunResult({
    runIndex: 1,
    startedAt: new Date(0).toISOString(),
    tasks: taskResults,
    indentAbsorptions: legacy.indentAbsorptions ?? 0,
  });
  return buildBenchmarkSuiteReport({
    createdAt: new Date(0).toISOString(),
    mode: legacy.mode,
    scenario: legacy.scenario,
    provider: legacy.provider,
    model: legacy.model,
    modelFamily: legacy.modelFamily,
    maxToolOutputChars: legacy.maxToolOutputChars,
    taskIds: taskResults.map((t) => t.id),
    runs: [run],
  });
}

/* -------------------------------------------------------------------------- */
/*  Exact Statistical Primitives (Zero External Dependencies)                 */
/* -------------------------------------------------------------------------- */

/**
 * Standard normal inverse CDF (Acklam's rational approximation, max error < 1.15e-9).
 */
export function normalQuantile(p: number): number {
  if (!Number.isFinite(p) || p <= 0 || p >= 1) {
    throw new RangeError(`normalQuantile requires p in (0, 1), got ${p}`);
  }
  const a = [
    -3.969683028665376e1, 2.209460984245205e2, -2.759285104469687e2,
    1.38357751867269e2, -3.066479806614716e1, 2.506628277459239,
  ] as const;
  const b = [
    -5.447609879822406e1, 1.615858368580409e2, -1.556989798598866e2,
    6.680131188771972e1, -1.328068155288572e1,
  ] as const;
  const c = [
    -7.784894002430293e-3, -3.223964580411365e-1, -2.400758277161838,
    -2.549732539343734, 4.374664141464968, 2.938163982698783,
  ] as const;
  const d = [
    7.784695709041462e-3, 3.224671290700398e-1, 2.445134137142996,
    3.754408661907416,
  ] as const;

  const pLow = 0.02425;
  const pHigh = 1 - pLow;

  if (p < pLow) {
    const q = Math.sqrt(-2 * Math.log(p));
    return (
      (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
      ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
    );
  }
  if (p <= pHigh) {
    const q = p - 0.5;
    const r = q * q;
    return (
      ((((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) *
        q) /
      (((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1)
    );
  }
  const q = Math.sqrt(-2 * Math.log(1 - p));
  return -(
    (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) /
    ((((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1)
  );
}

/** Lanczos approximation of ln(Gamma(z)) for z > 0. */
function logGamma(z: number): number {
  const coeffs = [
    76.18009172947146, -86.50532032941677, 24.01409824083091,
    -1.231739572450155, 0.1208650973866179e-2, -0.5395239384953e-5,
  ] as const;
  let y = z;
  let tmp = z + 5.5;
  tmp -= (z + 0.5) * Math.log(tmp);
  let ser = 1.000000000190015;
  for (let j = 0; j < coeffs.length; j++) {
    y += 1;
    ser += coeffs[j]! / y;
  }
  return -tmp + Math.log((2.5066282746310005 * ser) / z);
}

/** Continued fraction for regularized incomplete beta I_x(a, b). */
function betaContinuedFraction(a: number, b: number, x: number): number {
  const maxIter = 200;
  const eps = 3e-12;
  const fpMin = 1e-30;
  const qab = a + b;
  const qap = a + 1;
  const qam = a - 1;
  let c = 1;
  let d = 1 - (qab * x) / qap;
  if (Math.abs(d) < fpMin) d = fpMin;
  d = 1 / d;
  let h = d;
  for (let m = 1; m <= maxIter; m++) {
    const m2 = 2 * m;
    let aa = (m * (b - m) * x) / ((qam + m2) * (a + m2));
    d = 1 + aa * d;
    if (Math.abs(d) < fpMin) d = fpMin;
    c = 1 + aa / c;
    if (Math.abs(c) < fpMin) c = fpMin;
    d = 1 / d;
    h *= d * c;
    aa = (-(a + m) * (qab + m) * x) / ((a + m2) * (qap + m2));
    d = 1 + aa * d;
    if (Math.abs(d) < fpMin) d = fpMin;
    c = 1 + aa / c;
    if (Math.abs(c) < fpMin) c = fpMin;
    d = 1 / d;
    const del = d * c;
    h *= del;
    if (Math.abs(del - 1) < eps) break;
  }
  return h;
}

/** Regularized incomplete beta function I_x(a, b) for x in [0, 1], a > 0, b > 0. */
function regularizedIncompleteBeta(a: number, b: number, x: number): number {
  if (x <= 0) return 0;
  if (x >= 1) return 1;
  const bt = Math.exp(
    logGamma(a + b) -
      logGamma(a) -
      logGamma(b) +
      a * Math.log(x) +
      b * Math.log(1 - x),
  );
  if (x < (a + 1) / (a + b + 2)) {
    return (bt * betaContinuedFraction(a, b, x)) / a;
  }
  return 1 - (bt * betaContinuedFraction(b, a, 1 - x)) / b;
}

/** Two-tailed p-value P(|T_df| >= |t|) for Student's t distribution. */
export function studentTTwoTailedP(t: number, df: number): number {
  if (!Number.isFinite(t) || !Number.isFinite(df) || df <= 0) {
    throw new RangeError(`invalid studentTTwoTailedP inputs: t=${t}, df=${df}`);
  }
  if (t === 0) return 1;
  const x = df / (df + t * t);
  return regularizedIncompleteBeta(df / 2, 0.5, x);
}

/**
 * Exact two-sided Student's t critical value `t_{1 - alpha/2, df}` for any real
 * `df >= 1` and `alpha` in `(0, 1)`.
 */
export function studentTCritical(df: number, alpha = DEFAULT_ALPHA): number {
  if (!Number.isFinite(df) || df < 1) {
    throw new RangeError(`studentTCritical requires df >= 1, got ${df}`);
  }
  if (!Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) {
    throw new RangeError(`studentTCritical requires alpha in (0, 1), got ${alpha}`);
  }
  // For very large df, normal quantile matches to < 1e-6.
  if (df >= 1e6) {
    return normalQuantile(1 - alpha / 2);
  }
  let lo = 0;
  let hi = Math.max(normalQuantile(1 - alpha / 2) * 2, 4);
  while (studentTTwoTailedP(hi, df) > alpha && hi < 1e7) {
    hi *= 2;
  }
  for (let i = 0; i < 80; i++) {
    const mid = (lo + hi) / 2;
    const p = studentTTwoTailedP(mid, df);
    if (p > alpha) {
      lo = mid;
    } else {
      hi = mid;
    }
    if (hi - lo < 1e-11) break;
  }
  return (lo + hi) / 2;
}

/* -------------------------------------------------------------------------- */
/*  Required Run Count (Power Analysis from Pilot σ)                          */
/* -------------------------------------------------------------------------- */

export interface RequiredRunsResult {
  metric: string;
  unit: string;
  status: "computed" | "zero_variance_uninformative";
  design: "two_sample" | "paired";
  alpha: number;
  power: number;
  sigma: number;
  mde: number;
  minFloor: number;
  /** Normal-approximation run count per condition (matches arXiv:2602.07150). */
  requiredRunsNormal: number | null;
  /** Finite-sample Student-t refined run count per condition. */
  requiredRunsT: number | null;
  /** Effective minimum runs recommended (at least `minFloor`). */
  effectiveMinRuns: number;
  note: string;
}

/**
 * Calculates required runs per condition to detect `mde` at two-sided
 * significance `alpha` and statistical power `power` given measured run-to-run
 * standard deviation `sigma`.
 *
 * Two-sample normal formula (matching SWE-Bench multi-run analysis arXiv:2602.07150):
 *   n = ceil( 2 * ((z_{1 - alpha/2} + z_{power}) * sigma / mde)^2 )
 * Paired formula uses factor 1 instead of 2.
 *
 * Fail-closed on `sigma === 0`: never claims "1 run is enough" from a
 * deterministic zero-variance mock.
 */
export function calculateRequiredRuns(input: {
  metric: string;
  unit: string;
  sigma: number | null;
  mde: number;
  alpha?: number;
  power?: number;
  design?: "two_sample" | "paired";
  minFloor?: number;
}): RequiredRunsResult {
  const alpha = input.alpha ?? DEFAULT_ALPHA;
  const power = input.power ?? DEFAULT_POWER;
  const design = input.design ?? "two_sample";
  const minFloor = input.minFloor ?? DEFAULT_MIN_RUNS_FOR_VERDICT;

  if (!Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) {
    throw new RangeError(`alpha must be in (0, 1), got ${alpha}`);
  }
  if (!Number.isFinite(power) || power <= 0.5 || power >= 1) {
    throw new RangeError(`power must be in (0.5, 1), got ${power}`);
  }
  if (!Number.isFinite(input.mde) || input.mde <= 0) {
    throw new RangeError(`mde must be > 0, got ${input.mde}`);
  }
  if (!Number.isInteger(minFloor) || minFloor < 2) {
    throw new RangeError(`minFloor must be an integer >= 2, got ${minFloor}`);
  }

  if (
    input.sigma !== null &&
    (!Number.isFinite(input.sigma) || input.sigma < 0)
  ) {
    throw new RangeError(`sigma must be null or finite >= 0, got ${input.sigma}`);
  }

  if (input.sigma === null || input.sigma === 0) {
    return {
      metric: input.metric,
      unit: input.unit,
      status: "zero_variance_uninformative",
      design,
      alpha,
      power,
      sigma: input.sigma ?? 0,
      mde: input.mde,
      minFloor,
      requiredRunsNormal: null,
      requiredRunsT: null,
      effectiveMinRuns: minFloor,
      note:
        input.sigma === null
          ? "run数が2未満のためσ未算出（実測不能）"
          : "σ=0（決定的モックまたは完全一致）のため必要run数を推定不可。実API pilotのσで再算出が必要",
    };
  }

  const k = design === "two_sample" ? 2 : 1;
  const zAlpha = normalQuantile(1 - alpha / 2);
  const zPower = normalQuantile(power);
  const ratio = input.sigma / input.mde;
  const rawNormal = Math.ceil(k * ((zAlpha + zPower) * ratio) ** 2);
  const requiredRunsNormal = Math.max(minFloor, rawNormal);

  // Finite-sample Student-t iterative refinement: find smallest integer n >= minFloor
  // where n >= k * ((t_{1 - alpha/2, df(n)} + t_{power, df(n)}) * sigma / mde)^2.
  const MAX_N = 10_000;
  let requiredRunsT = Math.max(minFloor, rawNormal);
  while (requiredRunsT < MAX_N) {
    const df =
      design === "two_sample"
        ? Math.max(1, 2 * (requiredRunsT - 1))
        : Math.max(1, requiredRunsT - 1);
    const tAlpha = studentTCritical(df, alpha);
    // One-sided power quantile t_{power, df} == two-sided critical value at 2 * (1 - power).
    const tPower = studentTCritical(df, 2 * (1 - power));
    const needed = Math.ceil(k * ((tAlpha + tPower) * ratio) ** 2);
    if (requiredRunsT >= needed) {
      break;
    }
    requiredRunsT = Math.min(MAX_N, Math.max(requiredRunsT + 1, needed));
  }

  return {
    metric: input.metric,
    unit: input.unit,
    status: "computed",
    design,
    alpha,
    power,
    sigma: roundTo(input.sigma, 4),
    mde: roundTo(input.mde, 4),
    minFloor,
    requiredRunsNormal,
    requiredRunsT,
    effectiveMinRuns: Math.max(minFloor, requiredRunsT),
    note: `two-sided alpha=${alpha}, power=${power} (${design})`,
  };
}

export interface PilotVariancePlan {
  mode: BenchmarkMode;
  runCount: number;
  alpha: number;
  power: number;
  metrics: RequiredRunsResult[];
  recommendedRunsPerCondition: number | null;
  mockWarning?: string;
}

export function computePilotVariancePlan(
  report: BenchmarkSuiteReport,
  opts?: {
    alpha?: number;
    power?: number;
    mdeSuccessPt?: number;
    mdeTokensPct?: number;
    mdeTurnsPct?: number;
    minFloor?: number;
  },
): PilotVariancePlan {
  const alpha = opts?.alpha ?? DEFAULT_ALPHA;
  const power = opts?.power ?? DEFAULT_POWER;
  const mdeSuccessPt = opts?.mdeSuccessPt ?? DEFAULT_MDE_SUCCESS_PT;
  const mdeTokensPct = opts?.mdeTokensPct ?? DEFAULT_MDE_RELATIVE_PCT;
  const mdeTurnsPct = opts?.mdeTurnsPct ?? DEFAULT_MDE_RELATIVE_PCT;
  const minFloor = opts?.minFloor ?? DEFAULT_MIN_RUNS_FOR_VERDICT;

  const agg = report.aggregate;
  const tokenMde = Math.max(1, (agg.meanTokens * mdeTokensPct) / 100);
  const turnMde = Math.max(0.5, (agg.meanTurns * mdeTurnsPct) / 100);

  const metrics: RequiredRunsResult[] = [
    calculateRequiredRuns({
      metric: "successRate",
      unit: "%pt",
      sigma: agg.sdSuccessRate,
      mde: mdeSuccessPt,
      alpha,
      power,
      minFloor,
    }),
    calculateRequiredRuns({
      metric: "totalTokens",
      unit: `tok (${mdeTokensPct}% MDE)`,
      sigma: agg.sdTokens,
      mde: tokenMde,
      alpha,
      power,
      minFloor,
    }),
    calculateRequiredRuns({
      metric: "totalTurns",
      unit: `turns (${mdeTurnsPct}% MDE)`,
      sigma: agg.sdTurns,
      mde: turnMde,
      alpha,
      power,
      minFloor,
    }),
  ];

  const computedCounts = metrics
    .filter((m) => m.status === "computed" && m.requiredRunsT !== null)
    .map((m) => m.requiredRunsT!);
  const recommendedRunsPerCondition =
    computedCounts.length > 0 ? Math.max(...computedCounts) : null;

  return {
    mode: report.mode,
    runCount: report.runCount,
    alpha,
    power,
    metrics,
    recommendedRunsPerCondition,
    ...(report.mode === "mock"
      ? {
          mockWarning:
            "モック実行の結果です。モックのσは実APIのばらつきの代用になりません。実API最終ゲートの必要run数は実API pilotで別途測定してください。",
        }
      : {}),
  };
}

/* -------------------------------------------------------------------------- */
/*  Confidence Intervals & Mechanical Verdict Gate                            */
/* -------------------------------------------------------------------------- */

export interface DifferenceCI {
  method: "welch_t" | "paired_t";
  nBefore: number;
  nAfter: number;
  meanBefore: number;
  meanAfter: number;
  diff: number;
  se: number;
  df: number;
  tCritical: number;
  alpha: number;
  ciLow: number;
  ciHigh: number;
  includesZero: boolean;
  zeroVariance: boolean;
}

/**
 * Welch's two-sample Student-t confidence interval for `mean(after) - mean(before)`.
 * Order-invariant across independent benchmark runs.
 */
export function computeWelchDifferenceCI(
  before: readonly number[],
  after: readonly number[],
  alpha = DEFAULT_ALPHA,
): DifferenceCI | null {
  if (before.length < 2 || after.length < 2) return null;
  const meanBefore = computeMean(before);
  const meanAfter = computeMean(after);
  const diff = meanAfter - meanBefore;
  const sdBefore = computeSampleSd(before)!;
  const sdAfter = computeSampleSd(after)!;
  const varTermBefore = (sdBefore * sdBefore) / before.length;
  const varTermAfter = (sdAfter * sdAfter) / after.length;
  const seSq = varTermBefore + varTermAfter;

  if (seSq === 0) {
    const df = before.length + after.length - 2;
    const tCritical = studentTCritical(df, alpha);
    const roundedDiff = roundTo(diff, 4);
    return {
      method: "welch_t",
      nBefore: before.length,
      nAfter: after.length,
      meanBefore: roundTo(meanBefore, 4),
      meanAfter: roundTo(meanAfter, 4),
      diff: roundedDiff,
      se: 0,
      df,
      tCritical: roundTo(tCritical, 4),
      alpha,
      ciLow: roundedDiff,
      ciHigh: roundedDiff,
      includesZero: diff === 0 || roundedDiff === 0,
      zeroVariance: true,
    };
  }

  const se = Math.sqrt(seSq);
  const denom =
    (varTermBefore * varTermBefore) / (before.length - 1) +
    (varTermAfter * varTermAfter) / (after.length - 1);
  const df = Math.max(1, denom > 0 ? (seSq * seSq) / denom : before.length + after.length - 2);
  const tCritical = studentTCritical(df, alpha);
  const halfWidth = tCritical * se;
  const ciLow = diff - halfWidth;
  const ciHigh = diff + halfWidth;
  const roundedLow = roundTo(ciLow, 4);
  const roundedHigh = roundTo(ciHigh, 4);

  return {
    method: "welch_t",
    nBefore: before.length,
    nAfter: after.length,
    meanBefore: roundTo(meanBefore, 4),
    meanAfter: roundTo(meanAfter, 4),
    diff: roundTo(diff, 4),
    se: roundTo(se, 4),
    df: roundTo(df, 2),
    tCritical: roundTo(tCritical, 4),
    alpha,
    ciLow: roundedLow,
    ciHigh: roundedHigh,
    includesZero: (ciLow <= 0 && ciHigh >= 0) || (roundedLow <= 0 && roundedHigh >= 0),
    zeroVariance: false,
  };
}

/**
 * Paired Student-t confidence interval for `after[i] - before[i]`.
 * Used for naturally paired per-task metrics (such as task-level `pass^3`).
 */
export function computePairedDifferenceCI(
  before: readonly number[],
  after: readonly number[],
  alpha = DEFAULT_ALPHA,
): DifferenceCI | null {
  if (before.length !== after.length || before.length < 2) return null;
  const diffs = before.map((b, i) => after[i]! - b);
  const meanBefore = computeMean(before);
  const meanAfter = computeMean(after);
  const diff = computeMean(diffs);
  const sdDiff = computeSampleSd(diffs)!;
  const df = diffs.length - 1;
  const tCritical = studentTCritical(df, alpha);

  if (sdDiff === 0) {
    const roundedDiff = roundTo(diff, 4);
    return {
      method: "paired_t",
      nBefore: before.length,
      nAfter: after.length,
      meanBefore: roundTo(meanBefore, 4),
      meanAfter: roundTo(meanAfter, 4),
      diff: roundedDiff,
      se: 0,
      df,
      tCritical: roundTo(tCritical, 4),
      alpha,
      ciLow: roundedDiff,
      ciHigh: roundedDiff,
      includesZero: diff === 0 || roundedDiff === 0,
      zeroVariance: true,
    };
  }

  const se = sdDiff / Math.sqrt(diffs.length);
  const halfWidth = tCritical * se;
  const ciLow = diff - halfWidth;
  const ciHigh = diff + halfWidth;
  const roundedLow = roundTo(ciLow, 4);
  const roundedHigh = roundTo(ciHigh, 4);
  return {
    method: "paired_t",
    nBefore: before.length,
    nAfter: after.length,
    meanBefore: roundTo(meanBefore, 4),
    meanAfter: roundTo(meanAfter, 4),
    diff: roundTo(diff, 4),
    se: roundTo(se, 4),
    df,
    tCritical: roundTo(tCritical, 4),
    alpha,
    ciLow: roundedLow,
    ciHigh: roundedHigh,
    includesZero: (ciLow <= 0 && ciHigh >= 0) || (roundedLow <= 0 && roundedHigh >= 0),
    zeroVariance: false,
  };
}

export type MetricVerdictStatus =
  | "improved"
  | "regressed"
  | "unconfirmed"
  | "insufficient_runs";

export type GateVerdict =
  | "improved"
  | "regressed"
  | "unconfirmed"
  | "insufficient_runs"
  | "invalid_comparison";

export interface MetricGateDecision {
  metric: "successRate" | "passPow3" | "totalTokens" | "totalTurns";
  label: string;
  unit: string;
  direction: "higher_is_better" | "lower_is_better";
  beforeValue: number | null;
  afterValue: number | null;
  beforeMedian?: number | null;
  afterMedian?: number | null;
  ci: DifferenceCI | null;
  status: MetricVerdictStatus;
  explanation: string;
}

export interface BenchmarkGateResult {
  verdict: GateVerdict;
  verdictLabelJa: string;
  isMock: boolean;
  minRunsRequired: number;
  beforeRuns: number;
  afterRuns: number;
  alpha: number;
  reasons: string[];
  metrics: MetricGateDecision[];
  tokenBreakdown: {
    beforeMedian: {
      uncachedInputTokens: number;
      cachedInputTokens: number;
      outputTokens: number;
      totalTokens: number;
    };
    afterMedian: {
      uncachedInputTokens: number;
      cachedInputTokens: number;
      outputTokens: number;
      totalTokens: number;
    };
  };
  mockNotice?: string;
}

function classifyFromCI(
  ci: DifferenceCI | null,
  direction: "higher_is_better" | "lower_is_better",
): { status: MetricVerdictStatus; explanation: string } {
  if (!ci) {
    return {
      status: "insufficient_runs",
      explanation: "CI算出に必要なサンプル数が不足（判定保留）",
    };
  }
  if (ci.includesZero) {
    const ciPct = Math.round((1 - ci.alpha) * 100);
    return {
      status: "unconfirmed",
      explanation: `${ciPct}%信頼区間 [${ci.ciLow}, ${ci.ciHigh}] が0を含むため未確認`,
    };
  }
  const favorable =
    direction === "higher_is_better" ? ci.ciLow > 0 : ci.ciHigh < 0;
  if (favorable) {
    return {
      status: "improved",
      explanation: ci.zeroVariance
        ? `差 ${ci.diff}（分散0、全run一致）`
        : `信頼区間 [${ci.ciLow}, ${ci.ciHigh}] が0を含まず改善方向`,
    };
  }
  return {
    status: "regressed",
    explanation: ci.zeroVariance
      ? `差 ${ci.diff}（分散0、全run一致で悪化方向）`
      : `信頼区間 [${ci.ciLow}, ${ci.ciHigh}] が0を含まず悪化方向`,
  };
}

function sameOrderedStringArray(
  a: readonly string[],
  b: readonly string[],
): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Mechanical before/after verdict gate (fail-closed).
 *
 * Rules:
 * - Refuses mixed `mock` vs `live` comparisons (`invalid_comparison`).
 * - Refuses mismatched task sets (`invalid_comparison`).
 * - Refuses single-run or under-powered runs (`before.runCount < minRuns ||
 *   after.runCount < minRuns`) -> `insufficient_runs` (判定保留).
 * - Any metric whose CI includes 0 is strictly `"unconfirmed"` (`未確認`),
 *   NEVER `"improved"`.
 */
export function evaluateBenchmarkGate(
  before: BenchmarkSuiteReport,
  after: BenchmarkSuiteReport,
  opts?: {
    minRuns?: number;
    alpha?: number;
  },
): BenchmarkGateResult {
  const minRuns = opts?.minRuns ?? DEFAULT_MIN_RUNS_FOR_VERDICT;
  const alpha = opts?.alpha ?? DEFAULT_ALPHA;

  if (!Number.isInteger(minRuns) || minRuns < 2) {
    throw new RangeError(
      `minRuns must be an integer >= 2 (single-run verdicts are forbidden), got ${minRuns}`,
    );
  }
  if (!Number.isFinite(alpha) || alpha <= 0 || alpha >= 1) {
    throw new RangeError(`alpha must be in (0, 1), got ${alpha}`);
  }

  const tokenBreakdown = {
    beforeMedian: {
      uncachedInputTokens: before.aggregate.medianUncachedInputTokens,
      cachedInputTokens: before.aggregate.medianCachedInputTokens,
      outputTokens: before.aggregate.medianOutputTokens,
      totalTokens: before.aggregate.medianTokens,
    },
    afterMedian: {
      uncachedInputTokens: after.aggregate.medianUncachedInputTokens,
      cachedInputTokens: after.aggregate.medianCachedInputTokens,
      outputTokens: after.aggregate.medianOutputTokens,
      totalTokens: after.aggregate.medianTokens,
    },
  };

  const isMock = before.mode === "mock" || after.mode === "mock";
  const mockNotice = isMock
    ? "MOCK COMPARISON ONLY: 機構確認用のモック比較です。実APIの改善証明としては使用できません。"
    : undefined;

  if (before.mode !== after.mode) {
    return {
      verdict: "invalid_comparison",
      verdictLabelJa: "判定不能（mode不一致）",
      isMock,
      minRunsRequired: minRuns,
      beforeRuns: before.runCount,
      afterRuns: after.runCount,
      alpha,
      reasons: [
        `mode mismatch: before=${before.mode}, after=${after.mode}（mockとliveは比較不可）`,
      ],
      metrics: [],
      tokenBreakdown,
      ...(mockNotice ? { mockNotice } : {}),
    };
  }

  if (!sameOrderedStringArray(before.taskIds, after.taskIds)) {
    return {
      verdict: "invalid_comparison",
      verdictLabelJa: "判定不能（タスク集合不一致）",
      isMock,
      minRunsRequired: minRuns,
      beforeRuns: before.runCount,
      afterRuns: after.runCount,
      alpha,
      reasons: [
        `taskIds mismatch: before=${before.taskIds.length} tasks, after=${after.taskIds.length} tasks（同一タスク集合でのみ比較可能）`,
      ],
      metrics: [],
      tokenBreakdown,
      ...(mockNotice ? { mockNotice } : {}),
    };
  }

  if (before.runCount < minRuns || after.runCount < minRuns) {
    const reasons: string[] = [];
    if (before.runCount < minRuns) {
      reasons.push(
        `before の run数が不足しています（実測=${before.runCount}, 必要最小=${minRuns}）`,
      );
    }
    if (after.runCount < minRuns) {
      reasons.push(
        `after の run数が不足しています（実測=${after.runCount}, 必要最小=${minRuns}）`,
      );
    }
    reasons.push(
      "単発またはrun数不足の結果では採否判定を行いません（fail-closed / 判定保留）。",
    );

    const provisionalMetrics: MetricGateDecision[] = [
      {
        metric: "successRate",
        label: "平均成功率",
        unit: "%",
        direction: "higher_is_better",
        beforeValue: before.aggregate.meanSuccessRate,
        afterValue: after.aggregate.meanSuccessRate,
        ci: null,
        status: "insufficient_runs",
        explanation: "run数不足のため判定保留",
      },
      {
        metric: "passPow3",
        label: "pass^3",
        unit: "%",
        direction: "higher_is_better",
        beforeValue: before.aggregate.passPow3,
        afterValue: after.aggregate.passPow3,
        ci: null,
        status: "insufficient_runs",
        explanation: "run数不足のため判定保留",
      },
      {
        metric: "totalTokens",
        label: "トークン (中央値 / 平均差CI)",
        unit: "tok",
        direction: "lower_is_better",
        beforeValue: before.aggregate.meanTokens,
        afterValue: after.aggregate.meanTokens,
        beforeMedian: before.aggregate.medianTokens,
        afterMedian: after.aggregate.medianTokens,
        ci: null,
        status: "insufficient_runs",
        explanation: "run数不足のため判定保留",
      },
      {
        metric: "totalTurns",
        label: "ターン数 (中央値 / 平均差CI)",
        unit: "turns",
        direction: "lower_is_better",
        beforeValue: before.aggregate.meanTurns,
        afterValue: after.aggregate.meanTurns,
        beforeMedian: before.aggregate.medianTurns,
        afterMedian: after.aggregate.medianTurns,
        ci: null,
        status: "insufficient_runs",
        explanation: "run数不足のため判定保留",
      },
    ];

    return {
      verdict: "insufficient_runs",
      verdictLabelJa: "判定保留（run数不足）",
      isMock,
      minRunsRequired: minRuns,
      beforeRuns: before.runCount,
      afterRuns: after.runCount,
      alpha,
      reasons,
      metrics: provisionalMetrics,
      tokenBreakdown,
      ...(mockNotice ? { mockNotice } : {}),
    };
  }

  const successCI = computeWelchDifferenceCI(
    before.runs.map((r) => r.successRate),
    after.runs.map((r) => r.successRate),
    alpha,
  );
  const tokensCI = computeWelchDifferenceCI(
    before.runs.map((r) => r.tokens.totalTokens),
    after.runs.map((r) => r.tokens.totalTokens),
    alpha,
  );
  const turnsCI = computeWelchDifferenceCI(
    before.runs.map((r) => r.totalTurns),
    after.runs.map((r) => r.totalTurns),
    alpha,
  );

  const beforePass3 = computeSuitePassPowK(before.taskIds, before.runs, 3);
  const afterPass3 = computeSuitePassPowK(after.taskIds, after.runs, 3);
  const pass3CI =
    beforePass3.perTask && afterPass3.perTask && before.taskIds.length >= 2
      ? computePairedDifferenceCI(beforePass3.perTask, afterPass3.perTask, alpha)
      : null;

  const successCls = classifyFromCI(successCI, "higher_is_better");
  const pass3Cls =
    beforePass3.passPowK === null || afterPass3.passPowK === null
      ? {
          status: "insufficient_runs" as const,
          explanation: "pass^3 算出には各条件3 run以上が必要",
        }
      : classifyFromCI(pass3CI, "higher_is_better");
  const tokensCls = classifyFromCI(tokensCI, "lower_is_better");
  const turnsCls = classifyFromCI(turnsCI, "lower_is_better");

  const metrics: MetricGateDecision[] = [
    {
      metric: "successRate",
      label: "平均成功率",
      unit: "%",
      direction: "higher_is_better",
      beforeValue: before.aggregate.meanSuccessRate,
      afterValue: after.aggregate.meanSuccessRate,
      ci: successCI,
      status: successCls.status,
      explanation: successCls.explanation,
    },
    {
      metric: "passPow3",
      label: "pass^3",
      unit: "%",
      direction: "higher_is_better",
      beforeValue: beforePass3.passPowK,
      afterValue: afterPass3.passPowK,
      ci: pass3CI,
      status: pass3Cls.status,
      explanation: pass3Cls.explanation,
    },
    {
      metric: "totalTokens",
      label: "トークン (中央値 / 平均差CI)",
      unit: "tok",
      direction: "lower_is_better",
      beforeValue: before.aggregate.meanTokens,
      afterValue: after.aggregate.meanTokens,
      beforeMedian: before.aggregate.medianTokens,
      afterMedian: after.aggregate.medianTokens,
      ci: tokensCI,
      status: tokensCls.status,
      explanation: tokensCls.explanation,
    },
    {
      metric: "totalTurns",
      label: "ターン数 (中央値 / 平均差CI)",
      unit: "turns",
      direction: "lower_is_better",
      beforeValue: before.aggregate.meanTurns,
      afterValue: after.aggregate.meanTurns,
      beforeMedian: before.aggregate.medianTurns,
      afterMedian: after.aggregate.medianTurns,
      ci: turnsCI,
      status: turnsCls.status,
      explanation: turnsCls.explanation,
    },
  ];

  const primary = [metrics[0]!, metrics[2]!, metrics[3]!];
  const reasons: string[] = [];

  const qualityRegressed =
    metrics[0]!.status === "regressed" || metrics[1]!.status === "regressed";
  const qualityImproved =
    metrics[0]!.status === "improved" || metrics[1]!.status === "improved";
  const anyPrimaryRegressed = primary.some((m) => m.status === "regressed");
  const anyPrimaryImproved = primary.some((m) => m.status === "improved");

  let verdict: GateVerdict;
  let verdictLabelJa: string;

  if (qualityRegressed) {
    verdict = "regressed";
    verdictLabelJa = "悪化（成功率またはpass^3が有意に低下）";
    for (const m of metrics) {
      if (m.status === "regressed") {
        reasons.push(`${m.label}: ${m.explanation}`);
      }
    }
  } else if (anyPrimaryRegressed && qualityImproved) {
    verdict = "unconfirmed";
    verdictLabelJa =
      "未確認（トレードオフ：品質改善とコスト悪化が混在するため自動採択を保留）";
    for (const m of metrics) {
      if (m.status === "improved" || m.status === "regressed") {
        reasons.push(`${m.label}: ${m.explanation}`);
      }
    }
  } else if (anyPrimaryRegressed) {
    verdict = "regressed";
    verdictLabelJa = "悪化（コスト指標が有意に悪化）";
    for (const m of primary) {
      if (m.status === "regressed") {
        reasons.push(`${m.label}: ${m.explanation}`);
      }
    }
  } else if (anyPrimaryImproved || qualityImproved) {
    verdict = "improved";
    verdictLabelJa = isMock ? "改善 [MOCK機構確認]" : "改善";
    for (const m of metrics) {
      if (m.status === "improved") {
        reasons.push(`${m.label}: ${m.explanation}`);
      }
    }
  } else {
    verdict = "unconfirmed";
    verdictLabelJa = "未確認（有意差なし：全主要指標のCIが0を含む）";
    for (const m of primary) {
      reasons.push(`${m.label}: ${m.explanation}`);
    }
  }

  return {
    verdict,
    verdictLabelJa,
    isMock,
    minRunsRequired: minRuns,
    beforeRuns: before.runCount,
    afterRuns: after.runCount,
    alpha,
    reasons,
    metrics,
    tokenBreakdown,
    ...(mockNotice ? { mockNotice } : {}),
  };
}

/* -------------------------------------------------------------------------- */
/*  Human-Readable Markdown Formatters                                        */
/* -------------------------------------------------------------------------- */

function fmtSigned(value: number, unit = ""): string {
  const rounded = roundTo(value, 2);
  return `${rounded >= 0 ? "+" : ""}${rounded}${unit}`;
}

export function formatPilotPlanMarkdown(plan: PilotVariancePlan): string {
  const lines: string[] = [];
  const pct = Math.round(plan.power * 100);
  lines.push(
    `## Pilot Variance & Required Runs (mode=${plan.mode}, runs=${plan.runCount}, alpha=${plan.alpha}, power=${pct}%)`,
  );
  if (plan.mockWarning) {
    lines.push(`> WARNING: ${plan.mockWarning}`);
  }
  lines.push("");
  lines.push(
    "| Metric | Sample SD (σ) | Target MDE | Normal n/cond | Student-t n/cond | Status |",
  );
  lines.push("| --- | ---: | ---: | ---: | ---: | --- |");
  for (const m of plan.metrics) {
    const nNorm =
      m.requiredRunsNormal === null ? "N/A" : String(m.requiredRunsNormal);
    const nT = m.requiredRunsT === null ? "N/A" : String(m.requiredRunsT);
    lines.push(
      `| ${m.metric} | ${m.sigma} | ${m.mde} ${m.unit} | ${nNorm} | ${nT} | ${m.status} |`,
    );
  }
  lines.push("");
  if (plan.recommendedRunsPerCondition === null) {
    lines.push(
      `Recommended runs/condition: **未確定（σ=0 または run数不足のため実API pilotで要測定; 最小下限=${DEFAULT_MIN_RUNS_FOR_VERDICT}）**`,
    );
  } else {
    lines.push(
      `Recommended runs/condition (Student-t conservative max): **${plan.recommendedRunsPerCondition}**`,
    );
  }
  lines.push("");
  return lines.join("\n");
}

export function formatGateResultMarkdown(
  gate: BenchmarkGateResult,
  comparePath: string,
): string {
  const lines: string[] = [];
  const ciPct = Math.round((1 - gate.alpha) * 100);
  lines.push(`## Verdict Gate vs ${comparePath}`);
  lines.push("");
  lines.push(
    `- **Verdict**: \`${gate.verdict}\` — **${gate.verdictLabelJa}**`,
  );
  lines.push(
    `- **Runs**: before=${gate.beforeRuns}, after=${gate.afterRuns} (required >= ${gate.minRunsRequired}, CI=${ciPct}%)`,
  );
  if (gate.mockNotice) {
    lines.push(`- **Notice**: ${gate.mockNotice}`);
  }
  lines.push("");

  if (gate.metrics.length > 0) {
    lines.push(
      `| Metric | Before | After | Delta | ${ciPct}% CI | Status |`,
    );
    lines.push("| --- | ---: | ---: | ---: | --- | --- |");
    for (const m of gate.metrics) {
      const fmtVal = (
        val: number | null,
        med: number | null | undefined,
      ): string => {
        if (val === null) return "N/A";
        if (med !== undefined && med !== null) {
          return `med ${med} (mean ${val})`;
        }
        return `${val}${m.unit}`;
      };
      const deltaStr =
        m.ci !== null
          ? fmtSigned(m.ci.diff, m.unit === "%" ? "pt" : ` ${m.unit}`)
          : m.beforeValue !== null && m.afterValue !== null
            ? fmtSigned(
                m.afterValue - m.beforeValue,
                m.unit === "%" ? "pt" : ` ${m.unit}`,
              )
            : "N/A";
      const ciStr =
        m.ci !== null
          ? `[${roundTo(m.ci.ciLow, 2)}, ${roundTo(m.ci.ciHigh, 2)}]`
          : "N/A";
      lines.push(
        `| ${m.label} | ${fmtVal(m.beforeValue, m.beforeMedian)} | ${fmtVal(m.afterValue, m.afterMedian)} | ${deltaStr} | ${ciStr} | ${m.status} |`,
      );
    }
    lines.push("");
  }

  lines.push(
    `- **Token Breakdown Median (Before → After)**: uncached ${gate.tokenBreakdown.beforeMedian.uncachedInputTokens} → ${gate.tokenBreakdown.afterMedian.uncachedInputTokens}, cached ${gate.tokenBreakdown.beforeMedian.cachedInputTokens} → ${gate.tokenBreakdown.afterMedian.cachedInputTokens}, output ${gate.tokenBreakdown.beforeMedian.outputTokens} → ${gate.tokenBreakdown.afterMedian.outputTokens}`,
  );
  for (const r of gate.reasons) {
    lines.push(`- ${r}`);
  }
  lines.push("");
  return lines.join("\n");
}

/* -------------------------------------------------------------------------- */
/*  Live Benchmark Settings Resolution (Same Loader as Main App)              */
/* -------------------------------------------------------------------------- */

export interface ResolveLiveBenchmarkSettingsInput {
  maxSteps: number;
  provider?: string;
  model?: string;
  configPath?: string;
  packageRoot?: string;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
}

export interface ResolvedLiveBenchmarkSettings {
  settings: Settings;
  configPath: string;
  hasApiKey: boolean;
}

/**
 * Formats an endpoint URL for diagnostic output without userinfo, query, or fragment.
 */
export function redactEndpointForDisplay(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "");
  } catch {
    return "(invalid-url)";
  }
}

/**
 * Resolves live benchmark settings using the exact same path/config loader as
 * the main `doppo` CLI (`resolveRuntimePaths` -> `loadSettings` ->
 * `resolveEffectiveApiKey`).
 *
 * Fail-closed invariants:
 * - Never silently falls back to `DEFAULT_SETTINGS` when the config file is missing.
 * - When `provider` is explicitly requested, validates it against the catalog,
 *   switches to that provider's endpoint without leaking the active provider's
 *   API key, and throws if the provider has no usable credentials/endpoint.
 * - Never includes API keys in thrown error messages.
 */
export function resolveLiveBenchmarkSettings(
  input: ResolveLiveBenchmarkSettingsInput,
): ResolvedLiveBenchmarkSettings {
  const env = input.env ?? process.env;
  const runtime = resolveRuntimePaths({
    env,
    ...(input.homeDir !== undefined ? { homeDir: input.homeDir } : {}),
    ...(input.packageRoot !== undefined ? { packageRoot: input.packageRoot } : {}),
    ...(input.configPath !== undefined ? { configPath: input.configPath } : {}),
  });

  if (!fs.existsSync(runtime.configPath)) {
    throw new Error(
      `設定ファイルが見つかりません: ${runtime.configPath}（--mock を付けるか、先に doppo で設定を保存してください）`,
    );
  }

  const loaded = loadSettings(runtime.configPath);
  const requestedProvider =
    input.provider !== undefined ? input.provider.trim() : undefined;

  let nextProvider = loaded.provider;
  let nextEndpoint = loaded.endpoint_url;
  let resolvedKey = "";

  if (requestedProvider !== undefined) {
    if (!requestedProvider || !isProviderId(requestedProvider)) {
      throw new Error(
        `指定された --provider "${requestedProvider}" は既知のプロバイダーIDではありません（config: ${runtime.configPath}）`,
      );
    }
    const preset = getProvider(requestedProvider);
    if (requestedProvider === loaded.provider) {
      nextProvider = loaded.provider;
      nextEndpoint = loaded.endpoint_url;
      resolvedKey = resolveEffectiveApiKey(loaded, loaded.provider, env);
    } else {
      const recordedOrigin =
        loaded.provider_key_origins[requestedProvider]?.trim() || null;
      const defaultEndpoint = preset?.defaultEndpoint.trim() ?? "";
      const defaultOrigin = defaultEndpoint ? tryHttpOrigin(defaultEndpoint) : null;

      if (!defaultEndpoint || !defaultOrigin) {
        throw new Error(
          `指定された --provider "${requestedProvider}" は現在選択中の "${loaded.provider}" と異なり、既定の endpoint_url がありません（config: ${runtime.configPath}）`,
        );
      }
      if (recordedOrigin !== null && recordedOrigin !== defaultOrigin) {
        throw new Error(
          `指定された --provider "${requestedProvider}" はカスタムオリジン (${recordedOrigin}) に紐付いていますが、完全な endpoint_url が設定にありません（config: ${runtime.configPath}）`,
        );
      }

      nextProvider = requestedProvider;
      nextEndpoint = defaultEndpoint;
      // Reset `api_key` so the previously active provider's key can never leak.
      const candidateSettings = {
        ...loaded,
        provider: nextProvider,
        endpoint_url: nextEndpoint,
        api_key: "",
      };
      resolvedKey = resolveEffectiveApiKey(
        candidateSettings,
        nextProvider,
        env,
        nextEndpoint,
      );
    }
  } else {
    resolvedKey = resolveEffectiveApiKey(loaded, loaded.provider, env);
  }

  const preset = getProvider(nextProvider);
  if (!resolvedKey && preset?.kind !== "local") {
    throw new Error(
      `プロバイダー "${nextProvider}" (endpoint=${redactEndpointForDisplay(nextEndpoint)}) の有効な API キーが見つかりません（config: ${runtime.configPath}）`,
    );
  }

  const nextModel =
    input.model !== undefined ? input.model.trim() : loaded.model.trim();
  if (!nextModel) {
    throw new Error(
      `model が空です（config: ${runtime.configPath}）`,
    );
  }

  const reasoningEffort = coerceEffort(
    nextProvider,
    nextModel,
    loaded.reasoning_effort,
    loaded.compat_provider,
  );

  return {
    settings: {
      ...loaded,
      provider: nextProvider,
      endpoint_url: nextEndpoint,
      model: nextModel,
      api_key: resolvedKey,
      reasoning_effort: reasoningEffort,
      max_steps: input.maxSteps,
    },
    configPath: runtime.configPath,
    hasApiKey: resolvedKey.length > 0,
  };
}
