import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import {
  evaluateBenchmarkGate,
  type BenchmarkGateResult,
  type BenchmarkSuiteReport,
} from "../observability/bench-eval.js";
import type { ToolFailureCategory } from "../observability/adaptive-metrics.js";
import type { BehavioralRubricToolInput } from "./behavioral-rubric.js";
import type { ModelFamily } from "./model-adapter.js";
import type { HarnessTool } from "../tools/registry.js";

export type ResponseFormat = "concise" | "detailed";
export const ResponseFormatSchema = z.enum(["concise", "detailed"]);

/**
 * Resolves effective tool output verbosity: explicit tool argument overrides
 * model profile default, which falls back to `"detailed"` for backward
 * compatibility when unset.
 */
export function resolveResponseFormat(
  explicit: ResponseFormat | undefined,
  profileDefault: ResponseFormat | undefined,
): ResponseFormat {
  return explicit ?? profileDefault ?? "detailed";
}

export interface ModelProfileVariant {
  readonly version: string;
  readonly modelFamily: ModelFamily;
  /** Model-specific directive fragments layered on top of the shared core prompt. */
  readonly promptFragments: readonly string[];
  /** Optional non-mutating per-tool description overrides for this model family. */
  readonly toolDescriptionOverrides: Readonly<Record<string, string>>;
  readonly responseFormatDefault: ResponseFormat;
  /** Deterministic SHA-256 hex digest over canonical variant content. */
  readonly variantHash: string;
}

export interface ModelProfileVariantInput {
  readonly version: string;
  readonly modelFamily: ModelFamily;
  readonly promptFragments: readonly string[];
  readonly toolDescriptionOverrides: Readonly<Record<string, string>>;
  readonly responseFormatDefault: ResponseFormat;
}

function canonicalizeOverrides(
  overrides: Readonly<Record<string, string>>,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const key of Object.keys(overrides).sort()) {
    const val = overrides[key];
    if (typeof val === "string") {
      out[key] = val;
    }
  }
  return out;
}

export function computeVariantHash(input: ModelProfileVariantInput): string {
  const canonical = JSON.stringify({
    version: input.version,
    modelFamily: input.modelFamily,
    promptFragments: [...input.promptFragments],
    toolDescriptionOverrides: canonicalizeOverrides(input.toolDescriptionOverrides),
    responseFormatDefault: input.responseFormatDefault,
  });
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function buildFrozenVariant(
  input: ModelProfileVariantInput,
): ModelProfileVariant {
  const frozenFragments = Object.freeze([...input.promptFragments]);
  const frozenOverrides = Object.freeze(
    canonicalizeOverrides(input.toolDescriptionOverrides),
  );
  const variantHash = computeVariantHash({
    version: input.version,
    modelFamily: input.modelFamily,
    promptFragments: frozenFragments,
    toolDescriptionOverrides: frozenOverrides,
    responseFormatDefault: input.responseFormatDefault,
  });
  return Object.freeze({
    version: input.version,
    modelFamily: input.modelFamily,
    promptFragments: frozenFragments,
    toolDescriptionOverrides: frozenOverrides,
    responseFormatDefault: input.responseFormatDefault,
    variantHash,
  });
}

/**
 * Returns cloned tool definitions with any matching `toolDescriptionOverrides`
 * applied without mutating the source tool instances.
 */
export function applyToolDescriptionOverrides(
  tools: readonly HarnessTool<unknown>[],
  overrides: Readonly<Record<string, string>>,
): HarnessTool<unknown>[] {
  const keys = Object.keys(overrides);
  if (keys.length === 0) return [...tools];
  return tools.map((tool) => {
    const override = overrides[tool.name];
    if (typeof override === "string" && override.trim().length > 0) {
      return { ...tool, description: override };
    }
    return tool;
  });
}

/* -------------------------------------------------------------------------- */
/*  Failure Routing Log (Connected to Behavioral Rubric `evidence`)           */
/* -------------------------------------------------------------------------- */

export const FAILURE_ROUTE_CATEGORIES = [
  "prompt",
  "tool-description",
  "tool-boundary-middleware",
  "model-limit",
] as const;

export type FailureRouteCategory = (typeof FAILURE_ROUTE_CATEGORIES)[number];
export const FailureRouteCategorySchema = z.enum(FAILURE_ROUTE_CATEGORIES);

export const FailureRoutingLogEntrySchema = z
  .object({
    ts: z.string().min(1),
    runId: z.string().min(1).max(160),
    taskId: z.string().min(1).max(200),
    modelFamily: z.enum([
      "claude",
      "openai",
      "gemini",
      "deepseek",
      "local",
      "generic",
    ]),
    variantHash: z.string().regex(/^[0-9a-f]{64}$/),
    category: FailureRouteCategorySchema,
    endReason: z.string().min(1).max(80),
    failureCategories: z.record(z.string(), z.number().int().min(0)).default({}),
    reason: z.string().min(4).max(1000),
    rubricId: z.string().min(1).max(120).optional(),
  })
  .strict();

export type FailureRoutingLogEntry = z.infer<
  typeof FailureRoutingLogEntrySchema
>;

export interface FailureRouteClassificationInput {
  readonly endReason: string;
  readonly failureCategories?: Readonly<
    Partial<Record<ToolFailureCategory | string, number>>
  >;
  readonly error?: string;
  readonly circuitTrips?: number;
  readonly toolErrors?: number;
  readonly turns?: number;
  readonly maxSteps?: number;
}

const TOOL_BOUNDARY_KEYS = new Set([
  "guard_rejected",
  "boundary_mismatch",
  "range_out_of_bounds",
  "timeout",
  "indent_only",
]);

const TOOL_DESCRIPTION_KEYS = new Set([
  "invalid_args",
  "parse_error",
  "ambiguous",
  "not_found",
]);

const FAILURE_SECRET_PATTERN =
  /(?:\b(?:sk-[a-z0-9_-]{16,}|ghp_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|npm_[a-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b|-----BEGIN [A-Z ]+ PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{20,})/gi;

function redactFailureText(raw: string): string {
  return raw
    .replace(FAILURE_SECRET_PATTERN, "[REDACTED]")
    .replace(/[\r\n\t]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function sanitizeEvidenceSegment(raw: string): string {
  return redactFailureText(raw).replace(/\|/g, "/");
}

/**
 * Classifies a benchmark failure into one of the four actionable routing
 * buckets: `tool-boundary-middleware`, `tool-description`, `model-limit`, or
 * `prompt`.
 */
export function classifyFailureRoute(input: FailureRouteClassificationInput): {
  readonly category: FailureRouteCategory;
  readonly reason: string;
} {
  const counts = input.failureCategories ?? {};
  const safeError = input.error ? redactFailureText(input.error).slice(0, 140) : "";
  const errLower = safeError.toLowerCase();
  const endLower = input.endReason.toLowerCase();

  let boundaryCount = 0;
  let descriptionCount = 0;
  for (const [k, v] of Object.entries(counts)) {
    if (typeof v !== "number" || v <= 0) continue;
    if (TOOL_BOUNDARY_KEYS.has(k)) boundaryCount += v;
    if (TOOL_DESCRIPTION_KEYS.has(k)) descriptionCount += v;
  }

  if (
    boundaryCount > 0 ||
    errLower.includes("sandbox") ||
    errLower.includes("[gate:") ||
    errLower.includes("frozen verification") ||
    errLower.includes("hash invalid") ||
    errLower.includes("boundary")
  ) {
    return {
      category: "tool-boundary-middleware",
      reason: `tool/middleware boundary failure (boundaryCount=${boundaryCount}, endReason=${input.endReason}${safeError ? `, error=${safeError}` : ""})`,
    };
  }

  if (
    descriptionCount > 0 ||
    errLower.includes("invalid_args") ||
    errLower.includes("schema") ||
    errLower.includes("parse_error") ||
    errLower.includes("unknown tool")
  ) {
    return {
      category: "tool-description",
      reason: `tool schema/selection misuse (descriptionCount=${descriptionCount}, endReason=${input.endReason}${safeError ? `, error=${safeError}` : ""})`,
    };
  }

  if (
    endLower === "max_steps" ||
    endLower === "budget_exceeded" ||
    endLower === "circuit_breaker" ||
    (input.circuitTrips ?? 0) > 0 ||
    (input.maxSteps !== undefined &&
      input.turns !== undefined &&
      input.turns >= input.maxSteps) ||
    errLower.includes("context length") ||
    errLower.includes("token limit")
  ) {
    return {
      category: "model-limit",
      reason: `execution/context/loop limit reached (endReason=${input.endReason}, turns=${input.turns ?? "n/a"}, circuitTrips=${input.circuitTrips ?? 0})`,
    };
  }

  return {
    category: "prompt",
    reason: `task verification failed without boundary/schema/limit fault (endReason=${input.endReason}, toolErrors=${input.toolErrors ?? 0}${safeError ? `, error=${safeError}` : ""})`,
  };
}

/**
 * Appends a single validated failure-routing log entry to JSONL with `fsync`.
 * Scrubs any credential-shaped strings before writing to disk.
 */
export function appendFailureRoutingLog(
  logPath: string,
  entry: FailureRoutingLogEntry,
): void {
  const sanitized: FailureRoutingLogEntry = {
    ...entry,
    reason: redactFailureText(entry.reason),
  };
  const validated = FailureRoutingLogEntrySchema.parse(sanitized);
  fs.mkdirSync(path.dirname(path.resolve(logPath)), { recursive: true });
  const fd = fs.openSync(logPath, "a", 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify(validated)}\n`, null, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function readFailureRoutingLog(logPath: string): {
  readonly entries: FailureRoutingLogEntry[];
  readonly corruptedLines: number;
} {
  let raw: string;
  try {
    raw = fs.readFileSync(logPath, "utf8");
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { code?: unknown }).code
        : undefined;
    if (code === "ENOENT") {
      return { entries: [], corruptedLines: 0 };
    }
    throw err;
  }

  const entries: FailureRoutingLogEntry[] = [];
  let corruptedLines = 0;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const checked = FailureRoutingLogEntrySchema.safeParse(parsed);
      if (checked.success) {
        entries.push(checked.data);
      } else {
        corruptedLines += 1;
      }
    } catch {
      corruptedLines += 1;
    }
  }
  return { entries, corruptedLines };
}

/**
 * Formats a failure-routing log entry as structured `evidence` for a Behavioral
 * Rubric entry (`src/core/behavioral-rubric.ts`).
 */
export function formatFailureRouteAsRubricEvidence(
  entry: FailureRoutingLogEntry,
): string {
  const cats = Object.entries(entry.failureCategories)
    .filter(([, n]) => n > 0)
    .map(([k, n]) => `${sanitizeEvidenceSegment(k)}=${n}`)
    .join(", ");
  return [
    `failure-route[${entry.category}]`,
    `run=${sanitizeEvidenceSegment(entry.runId)}`,
    `task=${sanitizeEvidenceSegment(entry.taskId)}`,
    `family=${entry.modelFamily}`,
    `variant=${entry.variantHash.slice(0, 12)}`,
    `end=${sanitizeEvidenceSegment(entry.endReason)}`,
    ...(cats ? [`counts={${cats}}`] : []),
    `detail=${sanitizeEvidenceSegment(entry.reason)}`,
  ].join(" | ");
}

/**
 * Builds a complete `BehavioralRubricToolInput` directly wired to a
 * failure-routing entry's `evidence`, requiring both a structural and guidance
 * fix proposal.
 */
export function buildRubricInputFromFailureRoute(
  entry: FailureRoutingLogEntry,
  fields: {
    readonly id?: string;
    readonly title?: string;
    readonly goal: string;
    readonly appliesWhen: string;
    readonly boundary: string;
    readonly structural: { readonly proposal: string; readonly target?: string };
    readonly guidance: { readonly proposal: string; readonly target?: string };
    readonly selected: "structural" | "guidance" | "both";
    readonly rationale: string;
  },
): BehavioralRubricToolInput {
  return {
    ...(fields.id ? { id: fields.id } : {}),
    ...(fields.title ? { title: fields.title } : {}),
    goal: fields.goal,
    applies_when: fields.appliesWhen,
    boundary: fields.boundary,
    evidence: formatFailureRouteAsRubricEvidence(entry),
    fix_proposal: {
      structural: fields.structural,
      guidance: fields.guidance,
      selected: fields.selected,
      rationale: fields.rationale,
    },
  };
}

/* -------------------------------------------------------------------------- */
/*  Offline Variant Generation / Gate / Single-Touch Held-Out / Approval      */
/* -------------------------------------------------------------------------- */

export type VariantEvalSplit = "repair" | "gate" | "held-out";

const FULL_PROMPT_TAGS = [
  "<role>",
  "</role>",
  "<workflow>",
  "</workflow>",
  "<rules>",
  "</rules>",
  "<memory_policy>",
  "</memory_policy>",
  "<output_style>",
  "</output_style>",
] as const;

/**
 * In-process ledger enforcing single-touch held-out evaluation per
 * `(baseVariantHash, candidateVariantHash)` pair even if a caller replays an
 * earlier pre-held-out `OfflineVariantWorkflowState` object.
 */
const CONSUMED_HELDOUT_LEDGER = new Set<string>();

function heldOutLedgerKey(state: OfflineVariantWorkflowState): string {
  return `${state.baseVariant.variantHash}::${state.candidateVariant.variantHash}`;
}

function containsCorePromptTag(text: string): string | null {
  const lower = text.toLowerCase();
  for (const tag of FULL_PROMPT_TAGS) {
    if (lower.includes(tag)) return tag;
  }
  return null;
}

const NARROW_DEFAULT_TOOLS = new Set([
  "read_file",
  "read_files",
  "list_dir",
  "find_files",
  "grep_search",
  "file_outline",
  "go_to_definition",
  "find_references",
  "find_symbol",
  "references_of",
  "outline_file",
  "edit_file",
  "apply_patch",
  "write_file",
]);

export interface OfflineVariantCandidatePatch {
  readonly version: string;
  readonly promptFragments?: readonly string[];
  readonly toolDescriptionOverrides?: Readonly<Record<string, string>>;
  readonly responseFormatDefault?: ResponseFormat;
  readonly repairRationale: string;
}

export interface OfflineVariantWorkflowState {
  readonly baseVariant: ModelProfileVariant;
  readonly candidateVariant: ModelProfileVariant;
  readonly repairRationale: string;
  readonly repairEvaluated: boolean;
  readonly repairTaskIds: readonly string[];
  readonly gateTaskIds: readonly string[];
  readonly gateResult: BenchmarkGateResult | null;
  readonly gatePassed: boolean;
  readonly heldOutConsumed: boolean;
  readonly heldOutResult: BenchmarkGateResult | null;
  readonly heldOutPassed: boolean;
}

export interface ApprovedVariantAdoptionArtifact {
  readonly modelFamily: ModelFamily;
  readonly previousVariantHash: string;
  readonly adoptedVariant: ModelProfileVariant;
  readonly approvedBy: string;
  readonly approvedAt: string;
  readonly rationale: string;
  readonly gateVerdict: BenchmarkGateResult["verdict"];
  readonly heldOutVerdict: BenchmarkGateResult["verdict"];
}

export type CandidateCreateResult =
  | { readonly ok: true; readonly state: OfflineVariantWorkflowState }
  | { readonly ok: false; readonly code: string; readonly reason: string };

/**
 * Creates an offline candidate variant derived from `baseVariant`.
 * Never mutates runtime profiles. Enforces:
 * 1. Shared-core + fragment-only architecture (rejects full system-prompt replacement).
 * 2. Preserves bash-preference safety invariants on narrow tool description overrides.
 */
export function createOfflineCandidateVariant(
  baseVariant: ModelProfileVariant,
  patch: OfflineVariantCandidatePatch,
): CandidateCreateResult {
  const version = patch.version.trim();
  if (!version) {
    return {
      ok: false,
      code: "invalid_version",
      reason: "candidate variant version must be non-empty",
    };
  }
  const repairRationale = patch.repairRationale.trim();
  if (repairRationale.length < 8) {
    return {
      ok: false,
      code: "missing_rationale",
      reason: "repairRationale must explain the offline failure evidence (>= 8 chars)",
    };
  }

  const nextFragments = patch.promptFragments ?? baseVariant.promptFragments;
  for (const frag of nextFragments) {
    const foundTag = containsCorePromptTag(frag);
    if (foundTag) {
      return {
        ok: false,
        code: "full_prompt_replacement_forbidden",
        reason: `promptFragments must remain model-specific fragments on top of the shared core prompt (found forbidden core tag "${foundTag}")`,
      };
    }
  }

  const nextOverrides = {
    ...baseVariant.toolDescriptionOverrides,
    ...(patch.toolDescriptionOverrides ?? {}),
  };
  for (const [toolName, desc] of Object.entries(nextOverrides)) {
    const foundOverrideTag = containsCorePromptTag(desc);
    if (foundOverrideTag) {
      return {
        ok: false,
        code: "tool_override_core_tag_forbidden",
        reason: `toolDescriptionOverrides["${toolName}"] must not embed core system prompt tag "${foundOverrideTag}"`,
      };
    }
    if (NARROW_DEFAULT_TOOLS.has(toolName)) {
      if (!desc.includes("bash より常にこちら") || !desc.includes("既定ツール")) {
        return {
          ok: false,
          code: "tool_override_weakens_invariant",
          reason: `toolDescriptionOverrides["${toolName}"] must preserve "既定ツール" and "bash より常にこちら"`,
        };
      }
    }
  }

  const candidateVariant = buildFrozenVariant({
    version,
    modelFamily: baseVariant.modelFamily,
    promptFragments: nextFragments,
    toolDescriptionOverrides: nextOverrides,
    responseFormatDefault:
      patch.responseFormatDefault ?? baseVariant.responseFormatDefault,
  });

  if (candidateVariant.variantHash === baseVariant.variantHash) {
    return {
      ok: false,
      code: "no_effective_change",
      reason: "candidate variant hash is identical to baseVariant",
    };
  }

  return {
    ok: true,
    state: Object.freeze({
      baseVariant,
      candidateVariant,
      repairRationale,
      repairEvaluated: false,
      repairTaskIds: Object.freeze([]),
      gateTaskIds: Object.freeze([]),
      gateResult: null,
      gatePassed: false,
      heldOutConsumed: false,
      heldOutResult: null,
      heldOutPassed: false,
    }),
  };
}

export type SplitEvalResult =
  | {
      readonly ok: true;
      readonly state: OfflineVariantWorkflowState;
      readonly gateResult?: BenchmarkGateResult;
    }
  | { readonly ok: false; readonly code: string; readonly reason: string };

/**
 * Advances an offline candidate variant across `repair` -> `gate` -> `held-out`.
 * Uses the existing multi-run statistical `evaluateBenchmarkGate`.
 * Strictly enforces that `held-out` can be evaluated AT MOST ONCE and only
 * after `gate` passes.
 */
export function evaluateOfflineVariantOnSplit(
  state: OfflineVariantWorkflowState,
  input: {
    readonly split: VariantEvalSplit;
    readonly baselineReport: BenchmarkSuiteReport;
    readonly candidateReport: BenchmarkSuiteReport;
    readonly minRuns?: number;
    readonly alpha?: number;
  },
): SplitEvalResult {
  if (input.split === "repair") {
    return {
      ok: true,
      state: Object.freeze({
        ...state,
        repairEvaluated: true,
        repairTaskIds: Object.freeze([...input.candidateReport.taskIds]),
      }),
    };
  }

  if (input.split === "gate") {
    const gateResult = evaluateBenchmarkGate(
      input.baselineReport,
      input.candidateReport,
      {
        ...(input.minRuns !== undefined ? { minRuns: input.minRuns } : {}),
        ...(input.alpha !== undefined ? { alpha: input.alpha } : {}),
      },
    );
    const gatePassed = gateResult.verdict === "improved";
    return {
      ok: true,
      gateResult,
      state: Object.freeze({
        ...state,
        gateTaskIds: Object.freeze([...input.candidateReport.taskIds]),
        gateResult,
        gatePassed,
      }),
    };
  }

  // `held-out` split: fail-closed if gate hasn't passed, taskIds overlap
  // repair/gate splits, or held-out was already touched (state OR ledger)!
  if (!state.gatePassed || state.gateResult?.verdict !== "improved") {
    return {
      ok: false,
      code: "gate_not_passed",
      reason:
        "held-out evaluation is blocked until the gate split achieves verdict === 'improved'",
    };
  }
  const ledgerKey = heldOutLedgerKey(state);
  if (state.heldOutConsumed || CONSUMED_HELDOUT_LEDGER.has(ledgerKey)) {
    return {
      ok: false,
      code: "held_out_already_consumed",
      reason:
        "held-out split may only be touched once per candidate variant; create a new versioned candidate after offline diagnosis",
    };
  }
  const seenPriorTasks = new Set([
    ...state.repairTaskIds,
    ...state.gateTaskIds,
  ]);
  const overlap = input.candidateReport.taskIds.filter((id) =>
    seenPriorTasks.has(id),
  );
  if (overlap.length > 0) {
    return {
      ok: false,
      code: "held_out_split_overlap",
      reason: `held-out taskIds must be disjoint from repair/gate splits (overlap: ${overlap.join(", ")})`,
    };
  }

  CONSUMED_HELDOUT_LEDGER.add(ledgerKey);
  const heldOutResult = evaluateBenchmarkGate(
    input.baselineReport,
    input.candidateReport,
    {
      ...(input.minRuns !== undefined ? { minRuns: input.minRuns } : {}),
      ...(input.alpha !== undefined ? { alpha: input.alpha } : {}),
    },
  );
  const heldOutPassed = heldOutResult.verdict === "improved";
  return {
    ok: true,
    gateResult: heldOutResult,
    state: Object.freeze({
      ...state,
      heldOutConsumed: true,
      heldOutResult,
      heldOutPassed,
    }),
  };
}

export type VariantAdoptionResult =
  | { readonly ok: true; readonly artifact: ApprovedVariantAdoptionArtifact }
  | { readonly ok: false; readonly code: string; readonly reason: string };

/**
 * Emits a human-approved adoption artifact for committing into `PROFILES`.
 * Fails closed unless:
 * - gate split verdict is strictly `"improved"`,
 * - held-out split was evaluated once and verdict is strictly `"improved"`,
 * - explicit human reviewer (`approvedBy`) and rationale are provided.
 */
export function approveOfflineVariantForAdoption(
  state: OfflineVariantWorkflowState,
  approval: {
    readonly approvedBy: string;
    readonly rationale: string;
    readonly approvedAt?: string;
  },
): VariantAdoptionResult {
  if (
    !state.gatePassed ||
    !state.gateResult ||
    state.gateResult.verdict !== "improved"
  ) {
    return {
      ok: false,
      code: "gate_required",
      reason: "cannot adopt variant without a passing gate verdict ('improved')",
    };
  }
  if (
    !state.heldOutConsumed ||
    !state.heldOutPassed ||
    !state.heldOutResult ||
    state.heldOutResult.verdict !== "improved"
  ) {
    return {
      ok: false,
      code: "held_out_required",
      reason:
        "cannot adopt variant without a passing single-touch held-out verdict ('improved')",
    };
  }
  const approvedBy = approval.approvedBy.trim();
  const rationale = approval.rationale.trim();
  if (!approvedBy) {
    return {
      ok: false,
      code: "human_approval_required",
      reason: "explicit human approver (`approvedBy`) is required; runtime auto-adoption is disabled",
    };
  }
  if (rationale.length < 8) {
    return {
      ok: false,
      code: "approval_rationale_required",
      reason: "approval rationale must be at least 8 characters",
    };
  }

  return {
    ok: true,
    artifact: Object.freeze({
      modelFamily: state.candidateVariant.modelFamily,
      previousVariantHash: state.baseVariant.variantHash,
      adoptedVariant: state.candidateVariant,
      approvedBy,
      approvedAt: approval.approvedAt ?? new Date().toISOString(),
      rationale,
      gateVerdict: state.gateResult.verdict,
      heldOutVerdict: state.heldOutResult.verdict,
    }),
  };
}
