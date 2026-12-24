import fs from "node:fs/promises";
import path from "node:path";
import type { ModelFamily } from "../core/model-adapter.js";
import type { TurnUsage } from "../core/types.js";

/**
 * Closed set of structured tool-failure categories recorded locally per model
 * family so harness adaptations (prompt directives, tool filtering, fuzzy
 * matchers) can be driven by measured error distributions rather than guesses.
 */
export type ToolFailureCategory =
  | "not_found"
  | "ambiguous"
  | "indent_only"
  | "boundary_mismatch"
  | "range_out_of_bounds"
  | "parse_error"
  | "guard_rejected"
  | "syntax_error"
  | "invalid_args"
  | "timeout"
  | "other";

export type ToolMatchMode = "exact" | "trimmed" | "indent" | "shifted";

/** Built-in editing tools tracked individually for first-attempt success & failure breakdown. */
export const EDIT_TOOL_NAMES = [
  "edit_file",
  "edit_range",
  "apply_patch",
] as const;

export type EditToolName = (typeof EDIT_TOOL_NAMES)[number];

const EDIT_TOOL_NAME_SET: ReadonlySet<string> = new Set(EDIT_TOOL_NAMES);

export function isEditToolName(toolName: string): toolName is EditToolName {
  return EDIT_TOOL_NAME_SET.has(toolName);
}

export interface EditedFileDigest {
  path: string;
  sha256: string;
}

export interface ToolExecutionMeta {
  matchMode?: ToolMatchMode;
  failureCategory?: ToolFailureCategory;
  /** Resolved path of a file written by `edit_file` / `edit_range` (used for Guarded Decision Reuse integrity check). */
  editedFilePath?: string;
  /** Post-write SHA-256 hex digest of the file written by `edit_file` / `edit_range`. */
  editedFileSha256?: string;
  /** Post-write SHA-256 digests of all files written by a batch edit (used for Guarded Decision Reuse). */
  editedFiles?: EditedFileDigest[];
  /** True when inline TypeScript diagnostics reported at least one error on the edited file. */
  hasDiagnosticErrors?: boolean;
  /** True when this tool execution was triggered via Guarded Decision Reuse (skipping an LLM turn). */
  reused?: boolean;
}

export interface ToolMetricEntry {
  type: "tool_metric";
  timestamp: string;
  modelFamily: ModelFamily;
  provider: string;
  model: string;
  toolName: string;
  ok: boolean;
  /** For editing tools: true on the first attempt of an edit episode, false on retries until success. */
  firstAttempt?: boolean;
  failureCategory?: ToolFailureCategory;
  matchMode?: ToolMatchMode;
  reused?: boolean;
  durationMs: number;
  outputChars: number;
  truncated: boolean;
}

export interface RunMetricEntry {
  type: "run_metric";
  timestamp: string;
  modelFamily: ModelFamily;
  provider: string;
  model: string;
  endReason: string;
  turns: number;
  toolCalls: number;
  toolFailures: number;
  failureCounts: Partial<Record<ToolFailureCategory, number>>;
  indentAbsorptions: number;
  /** Number of verified-selection edits absorbed via ±3 line shift in this run. */
  shiftAbsorptions?: number;
  /** Number of intermediate LLM calls eliminated via Guarded Decision Reuse in this run. */
  skippedModelCalls?: number;
  /** Counts of requested guarded reuses that failed precondition checks and fell back to the model. */
  decisionReuseRejections?: Partial<Record<string, number>>;
  usage: TurnUsage;
}

export type AdaptiveMetricEntry = ToolMetricEntry | RunMetricEntry;

export interface AdaptiveMetricsWriter {
  readonly filePath: string;
  write(entry: AdaptiveMetricEntry): Promise<void>;
}

/**
 * Classifies a failed tool execution into a structured failure category.
 * Prefers explicit structured metadata returned by the tool itself and falls
 * back to deterministic pattern matching on tool name and output text.
 */
export function classifyToolFailure(
  toolName: string,
  output: string,
  explicitCategory?: ToolFailureCategory,
): ToolFailureCategory {
  if (explicitCategory) return explicitCategory;
  if (toolName === "parse_error") return "parse_error";

  const text = output.trim();
  const lower = text.toLowerCase();

  if (
    lower.includes("invalid arguments") ||
    lower.includes("validation error")
  ) {
    return "invalid_args";
  }
  if (
    lower.includes("read-before-edit") ||
    lower.includes("read-before-write") ||
    lower.includes("approval denied") ||
    lower.includes("outside workspace") ||
    text.includes("保護されたディレクトリ") ||
    text.includes("機密ファイル") ||
    text.includes("承認が必要") ||
    text.includes("拒否されました")
  ) {
    return "guard_rejected";
  }
  if (
    lower.includes("syntax check failed") ||
    text.includes("構文エラー")
  ) {
    return "syntax_error";
  }
  if (
    text.includes("タイムアウト") ||
    lower.includes("timed out") ||
    lower.includes("timeout")
  ) {
    return "timeout";
  }
  if (
    lower.includes("verified selection rejected") ||
    lower.includes("boundary lines mismatched") ||
    lower.includes("start_line") && lower.includes("mismatch") ||
    lower.includes("end_line") && lower.includes("mismatch")
  ) {
    return "boundary_mismatch";
  }
  if (
    lower.includes("is out of bounds") ||
    lower.includes("file is empty (0 lines)") ||
    lower.includes("past the end of file")
  ) {
    return "range_out_of_bounds";
  }
  if (
    text.includes("複数箇所に一致") ||
    /matched \d+ (?:locations|shifted ranges)/i.test(text)
  ) {
    return "ambiguous";
  }
  if (
    text.includes("空白・インデントの差異のみ") ||
    lower.includes("indentation-only")
  ) {
    return "indent_only";
  }
  if (
    lower.includes("search text not found") ||
    lower.includes("file not found") ||
    lower.includes("enoent")
  ) {
    return "not_found";
  }
  if (
    lower.includes("json") &&
    (lower.includes("parse") || lower.includes("unexpected token"))
  ) {
    return "parse_error";
  }
  return "other";
}

function errorCode(err: unknown): string | undefined {
  if (typeof err !== "object" || err === null) return undefined;
  const code = (err as Record<string, unknown>).code;
  return typeof code === "string" ? code : undefined;
}

/**
 * Append-only local JSONL writer for model-adaptive tool/run metrics.
 * Strictly local (never transmitted over the network; completely separated from
 * `telemetry.ts`). Owner-only permissions (`0o600`) on POSIX.
 */
export class JsonlAdaptiveMetricsWriter implements AdaptiveMetricsWriter {
  readonly filePath: string;
  private dirReady = false;
  private chain: Promise<void> = Promise.resolve();

  constructor(filePath: string) {
    this.filePath = path.resolve(filePath);
  }

  write(entry: AdaptiveMetricEntry): Promise<void> {
    this.chain = this.chain
      .catch(() => undefined)
      .then(async () => {
        const line = `${JSON.stringify(entry)}\n`;
        if (!this.dirReady) {
          await fs.mkdir(path.dirname(this.filePath), { recursive: true });
          this.dirReady = true;
        }
        try {
          await fs.appendFile(this.filePath, line, {
            encoding: "utf8",
            mode: 0o600,
          });
        } catch (err) {
          if (errorCode(err) === "ENOENT") {
            this.dirReady = false;
          }
          throw err;
        }
      });
    return this.chain;
  }
}

export interface EditToolMetricsSummary {
  calls: number;
  successes: number;
  failures: number;
  firstAttempts: number;
  firstAttemptSuccesses: number;
  /** First-attempt success rate percentage (0..100), or null when no first-attempt data was recorded. */
  firstAttemptSuccessRate: number | null;
  failureCounts: Partial<Record<ToolFailureCategory, number>>;
  matchModes: Partial<Record<ToolMatchMode, number>>;
}

export interface FamilyMetricsSummary {
  runs: number;
  totalTurns: number;
  avgTurns: number;
  totalTokens: number;
  avgTokens: number;
  toolCalls: number;
  toolFailures: number;
  toolFailureRate: number;
  indentAbsorptions: number;
  shiftAbsorptions: number;
  skippedModelCalls: number;
  failureCounts: Partial<Record<ToolFailureCategory, number>>;
  perTool: Record<
    string,
    {
      calls: number;
      failures: number;
      failureCounts: Partial<Record<ToolFailureCategory, number>>;
    }
  >;
  editTools: Record<string, EditToolMetricsSummary>;
}

const KNOWN_MODEL_FAMILIES: ReadonlySet<string> = new Set<ModelFamily>([
  "claude",
  "openai",
  "gemini",
  "deepseek",
  "local",
  "generic",
]);

const KNOWN_FAILURE_CATEGORIES: ReadonlySet<string> =
  new Set<ToolFailureCategory>([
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
  ]);

const KNOWN_MATCH_MODES: ReadonlySet<string> = new Set<ToolMatchMode>([
  "exact",
  "trimmed",
  "indent",
  "shifted",
]);

/**
 * Aggregates local `AdaptiveMetricEntry` records by `modelFamily` so benchmark
 * and real-session data can be compared directly across models.
 */
export function summarizeAdaptiveMetrics(
  entries: readonly AdaptiveMetricEntry[],
): Partial<Record<ModelFamily, FamilyMetricsSummary>> {
  const byFamily = Object.create(null) as Partial<
    Record<ModelFamily, FamilyMetricsSummary>
  >;

  const getBucket = (family: ModelFamily): FamilyMetricsSummary => {
    let bucket = byFamily[family];
    if (!bucket) {
      bucket = {
        runs: 0,
        totalTurns: 0,
        avgTurns: 0,
        totalTokens: 0,
        avgTokens: 0,
        toolCalls: 0,
        toolFailures: 0,
        toolFailureRate: 0,
        indentAbsorptions: 0,
        shiftAbsorptions: 0,
        skippedModelCalls: 0,
        failureCounts: Object.create(null) as Partial<
          Record<ToolFailureCategory, number>
        >,
        perTool: Object.create(null) as Record<
          string,
          {
            calls: number;
            failures: number;
            failureCounts: Partial<Record<ToolFailureCategory, number>>;
          }
        >,
        editTools: Object.create(null) as Record<
          string,
          EditToolMetricsSummary
        >,
      };
      byFamily[family] = bucket;
    }
    return bucket;
  };

  const getEditToolStat = (
    bucket: FamilyMetricsSummary,
    toolName: string,
  ): EditToolMetricsSummary => {
    let stat = bucket.editTools[toolName];
    if (!stat) {
      stat = {
        calls: 0,
        successes: 0,
        failures: 0,
        firstAttempts: 0,
        firstAttemptSuccesses: 0,
        firstAttemptSuccessRate: null,
        failureCounts: Object.create(null) as Partial<
          Record<ToolFailureCategory, number>
        >,
        matchModes: Object.create(null) as Partial<
          Record<ToolMatchMode, number>
        >,
      };
      bucket.editTools[toolName] = stat;
    }
    return stat;
  };

  for (const entry of entries) {
    if (!KNOWN_MODEL_FAMILIES.has(entry.modelFamily)) continue;
    const bucket = getBucket(entry.modelFamily);
    if (entry.type === "tool_metric") {
      bucket.toolCalls += 1;
      const toolStat = bucket.perTool[entry.toolName] ?? {
        calls: 0,
        failures: 0,
        failureCounts: Object.create(null) as Partial<
          Record<ToolFailureCategory, number>
        >,
      };
      toolStat.calls += 1;
      const editStat = isEditToolName(entry.toolName)
        ? getEditToolStat(bucket, entry.toolName)
        : null;
      if (editStat) {
        editStat.calls += 1;
        if (entry.firstAttempt === true) {
          editStat.firstAttempts += 1;
          if (entry.ok) {
            editStat.firstAttemptSuccesses += 1;
          }
        }
      }
      if (!entry.ok) {
        bucket.toolFailures += 1;
        toolStat.failures += 1;
        const rawCat = entry.failureCategory;
        const cat: ToolFailureCategory =
          rawCat !== undefined && KNOWN_FAILURE_CATEGORIES.has(rawCat)
            ? rawCat
            : "other";
        bucket.failureCounts[cat] = (bucket.failureCounts[cat] ?? 0) + 1;
        toolStat.failureCounts[cat] = (toolStat.failureCounts[cat] ?? 0) + 1;
        if (editStat) {
          editStat.failures += 1;
          editStat.failureCounts[cat] = (editStat.failureCounts[cat] ?? 0) + 1;
        }
      } else {
        const mode =
          entry.matchMode !== undefined && KNOWN_MATCH_MODES.has(entry.matchMode)
            ? entry.matchMode
            : undefined;
        if (mode === "indent") {
          bucket.indentAbsorptions += 1;
        } else if (mode === "shifted") {
          bucket.shiftAbsorptions += 1;
        }
        if (editStat) {
          editStat.successes += 1;
          if (mode !== undefined) {
            editStat.matchModes[mode] = (editStat.matchModes[mode] ?? 0) + 1;
          }
        }
      }
      bucket.perTool[entry.toolName] = toolStat;
    } else if (entry.type === "run_metric") {
      bucket.runs += 1;
      bucket.totalTurns += entry.turns;
      bucket.totalTokens += entry.usage.totalTokens ?? 0;
      bucket.skippedModelCalls +=
        typeof entry.skippedModelCalls === "number" &&
        Number.isFinite(entry.skippedModelCalls) &&
        entry.skippedModelCalls > 0
          ? Math.floor(entry.skippedModelCalls)
          : 0;
    }
  }

  for (const bucket of Object.values(byFamily)) {
    if (!bucket) continue;
    bucket.avgTurns =
      bucket.runs > 0
        ? Number((bucket.totalTurns / bucket.runs).toFixed(2))
        : 0;
    bucket.avgTokens =
      bucket.runs > 0 ? Math.round(bucket.totalTokens / bucket.runs) : 0;
    bucket.toolFailureRate =
      bucket.toolCalls > 0
        ? Number(((bucket.toolFailures / bucket.toolCalls) * 100).toFixed(1))
        : 0;
    for (const editStat of Object.values(bucket.editTools)) {
      editStat.firstAttemptSuccessRate =
        editStat.firstAttempts > 0
          ? Number(
              (
                (editStat.firstAttemptSuccesses / editStat.firstAttempts) *
                100
              ).toFixed(1),
            )
          : null;
    }
  }

  return byFamily;
}
