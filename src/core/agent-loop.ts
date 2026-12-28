import path from "node:path";
import { DEFAULT_PROMPT, type Settings, type ToolProtocol } from "../config/settings.js";
import type { LogWriter } from "../observability/jsonl-logger.js";
import type { ConsoleReporter } from "../observability/console-logger.js";
import {
  classifyToolFailure,
  isEditToolName,
  type AdaptiveMetricsWriter,
  type ToolExecutionMeta,
  type ToolFailureCategory,
} from "../observability/adaptive-metrics.js";
import { normalizeFsPath } from "../tools/safety/path-utils.js";
import type {
  RequestBashApprovalFn,
  SpawnSubagentFn,
  SpawnWorkerFn,
  ToolRegistry,
} from "../tools/registry.js";
import { CircuitBreaker } from "./circuit-breaker.js";
import {
  COMPACTION_SYSTEM_PROMPT,
  buildCompactionUserPrompt,
  createTokenEstimator,
  estimateStringTokens,
  pruneOldToolOutputs,
  splitMessagesForCompaction,
  type ContextManager,
} from "./context-manager.js";
import type { LlmClient } from "./llm-client.js";
import {
  hasSignedThinkingMetadata,
  mergeProviderMetadata,
  redactProviderSignaturesFromError,
  stripToolCallsForLog,
} from "./provider-metadata.js";
import type { Session } from "./session.js";
import {
  buildTextProtocolDirective,
  containsTextToolCalls,
  parseTextToolCallsDetailed,
} from "./text-protocol.js";
import {
  duplicateResultMarker,
  ToolCallDeduplicator,
} from "./tool-dedup.js";
import {
  ABORT_TOOL_RESULT,
  INTERRUPTED_TOOL_RESULT,
  missingTailToolResults,
} from "./message-integrity.js";
import {
  buildResumeHandoff,
  COMPACTION_RESUME_PROMPT,
  EMPTY_TURN_NUDGE,
  ensureResumeHandoff,
  isBlankOrFillerReply,
  isEmptyTurn,
  isGreetingOrSmallTalkUserMessage,
  isUnfinishedTurn,
  lastRealUserText,
  MAX_EMPTY_TURN_RETRIES,
} from "./turn-recovery.js";
import { autoContinueMessage, pendingWork } from "./goal-store.js";
import type { ProjectMemoryStore } from "./memory-store.js";
import { distillMemoriesWithLlm } from "./memory-distiller.js";
import { buildSystemPrompt } from "./system-prompt.js";
import type { BehavioralRubricLogPayload } from "./behavioral-rubric.js";
import type { CheckpointStore } from "./checkpoint-store.js";
import type { RunJournal } from "./run-journal.js";
import { calculateUsageCost } from "./cost-tracker.js";
import type { RunAuditorFn } from "./auditor.js";
import {
  evaluateEditVerifyReuse,
  formatReusedVerificationBlock,
  formatReuseSkippedNote,
} from "./decision-reuse.js";
import {
  applyPostMutationVerification,
  buildVerificationGateNudge,
  flushVerificationAuditEntries,
  initializeRunVerification,
  MAX_VERIFICATION_STALE_RETRIES,
  type FreezeVerificationInput,
} from "./verification-freeze.js";
import { capturePreEditSnapshots } from "./contract-witness.js";
import {
  AsyncSafetyController,
  verifyToolCallResultHistory,
} from "./async-safety.js";
import {
  adaptRegistryForModel,
  applyEditFormatToProfile,
  filterRegistryForEditFormat,
  getModelProfile,
  resolveEffectiveCompactionThreshold,
  resolveEffectiveMaxTokens,
  type EditFormatMode,
} from "./model-adapter.js";
import { BackgroundProcessManager } from "../tools/background-process.js";
import {
  finiteNonNegativeInt,
  sanitizeTurnUsage,
  type FileChangeRecord,
  type HarnessEvent,
  type ImageAttachment,
  type Msg,
  type ToolCall,
  type TurnUsage,
} from "./types.js";

export interface RunAgentLoopParams {
  session: Session;
  settings: Settings;
  rootDir: string;
  llmClient: LlmClient;
  registry: ToolRegistry;
  contextManager: ContextManager;
  logger: LogWriter;
  emit: (event: HarnessEvent) => void;
  abortSignal: AbortSignal;
  /** Optional real-time terminal reporter (CLI mode). Silent when omitted. */
  consoleReporter?: ConsoleReporter;
  /**
   * Static, session-invariant text appended to the system prompt (e.g. the
   * skill index). Computed once per run, so the system prefix stays cacheable.
   * When empty the system prompt is exactly `settings.system_prompt`.
   */
  systemSuffix?: string;
  /**
   * Runs once when the loop terminates (before the terminal `done` frame), so a
   * caller can auto-apply staged changes at turn end. Errors are swallowed.
   */
  onComplete?: (info: { endReason: string }) => Promise<void> | void;
  /**
   * Runtime used by the `spawn_subagent` tool. Provided by the caller so the
   * child loop can share the parent's LLM client/settings/abort signal without
   * the agent loop importing the subagent runner (avoids an import cycle).
   */
  spawnSubagent?: SpawnSubagentFn;
  /** Runtime used by the `spawn_worker` isolated writable worker tool. */
  spawnWorker?: SpawnWorkerFn;
  /**
   * Per-project persistent memory backing `read_memory` / `write_memory`.
   * Optional so tests and read-only subagent loops can omit it.
   */
  memoryStore?: ProjectMemoryStore;
  /**
   * Optional independent Verification Auditor invoked before completing a run
   * when `session.goal.verificationContract` is non-empty.
   */
  runAuditor?: RunAuditorFn;
  /** Maximum auditor rejection -> feedback -> retry cycles per run (default 2). */
  maxAuditorRetries?: number;
  /** Optional verification specification frozen by the harness before turn 1. */
  frozenVerification?: FreezeVerificationInput;
  /** Maximum stale/unverified completion retry nudges per run (default 2). */
  maxVerificationRetries?: number;
  /** Optional append-only durable run journal for crash recovery. */
  runJournal?: RunJournal;
  /** Optional starting epoch (e.g. `report.nextSafeEpoch` after crash recovery). */
  initialEpoch?: number;
  /** Optional pre-crash approval token digests permanently blacklisted on recovery. */
  revokedApprovalTokenDigests?: readonly string[];
  /** Optional externally owned AsyncSafetyController (for deterministic tests/orchestration). */
  asyncSafety?: AsyncSafetyController;
  /**
   * Explicitly opt into appending the model-specific static prompt directive to
   * the system prompt. Left `undefined` by default so the system prefix stays
   * byte-identical to `settings.system_prompt` (existing cache/invariant
   * guarantees). Token/output/parse-error adaptations always apply unless set to
   * `false`.
   */
  enableModelAdaptation?: boolean;
  /**
   * Explicitly opt into pre-compaction automatic memory distillation when
   * `memoryStore` is present and `settings.auto_memory` is enabled.
   */
  enableAutoMemory?: boolean;
  /** Interactive bash approval callback wired by the host (server/CLI). */
  requestBashApproval?: RequestBashApprovalFn;
  /** Doppo home directory used to classify writes to agent config/data as dangerous. */
  doppoHome?: string;
  /** Drains pending mid-run steering messages (applied as role:"user" turns). */
  popSteerMessages?: () => Array<{ text: string; images?: ImageAttachment[] }>;
  /** Optional turn-level checkpoint store for 1-click file rollback. */
  checkpointStore?: CheckpointStore;
  /**
   * Optional wrap-up prompt injected ephemerally on the final turn
   * (`turn === maxSteps`) with `tools: {}`, mechanically preventing the model
   * from burning its last turn on tool calls instead of emitting a final answer
   * or verdict.
   */
  finalTurnWrapUpPrompt?: string;
  /**
   * Optional local-only JSONL writer for per-model-family tool/run metrics.
   * Strictly separated from remote telemetry.
   */
  adaptiveMetrics?: AdaptiveMetricsWriter;
  /**
   * Optional override for `modelProfile.maxToolOutputChars` (used by
   * benchmarks and tests to compare truncation limits cleanly).
   */
  maxToolOutputCharsOverride?: number;
  /**
   * Optional edit-format pin for controlled A/B benchmarking (`"edit_file"` or
   * `"edit_range"`). Omitted or `"all"` keeps all editing tools available across
   * every model family.
   */
  editFormat?: EditFormatMode;
  /**
   * Optional lifecycle hook invoked with the run's `BackgroundProcessManager`
   * so the host server can include live background processes in execution-lock checks.
   */
  onBackgroundProcessManager?: (
    manager: BackgroundProcessManager,
  ) => (() => void) | void;
  /**
   * Optional live-tightening resolver for `bashApprovalMode` so tightening
   * `bash_approval` mid-run takes effect immediately on the next bash call.
   */
  getBashApprovalMode?: () => Settings["bash_approval"];
  /**
   * Optional live-tightening resolver for `bashEnvAllowlist` so removing env
   * vars from the allowlist mid-run takes effect immediately.
   */
  getBashEnvAllowlist?: () => string[];
}

export interface MicroCompactionGateInput {
  beforeTokens: number;
  compactionThresholdTokens: number;
  lastTurnInputTokens: number;
  lastTurnCachedInputTokens: number;
  turn: number;
  lastMicroCompactionTurn: number;
  prunedCount: number;
  savedChars: number;
  savedTokensEstimate: number;
}

/**
 * Pure cache-aware gate for micro-compaction (pruning old tool outputs in place).
 * Rewriting early history invalidates the provider prefix cache for everything
 * after the earliest modified message. When the prefix cache is warm (hit rate
 * >= 50% with a meaningful cached prefix), pruning is only net-positive when
 * approaching full compaction and saving a substantial share of the context.
 */
export function shouldApplyMicroCompaction(
  input: MicroCompactionGateInput,
): boolean {
  if (
    input.prunedCount <= 0 ||
    input.savedChars <= 0 ||
    input.savedTokensEstimate <= 0
  ) {
    return false;
  }
  // If full auto-compaction will run this turn anyway, avoid a redundant
  // in-place prune right before it.
  if (input.beforeTokens >= input.compactionThresholdTokens) {
    return false;
  }
  const cacheHitRate =
    input.lastTurnInputTokens > 0
      ? Math.min(1, input.lastTurnCachedInputTokens / input.lastTurnInputTokens)
      : 0;
  const cacheIsWarm =
    cacheHitRate >= 0.5 && input.lastTurnCachedInputTokens >= 4_000;

  if (cacheIsWarm) {
    const warmThreshold = Math.floor(input.compactionThresholdTokens * 0.85);
    const cooldownOk =
      input.lastMicroCompactionTurn === 0 ||
      input.turn - input.lastMicroCompactionTurn >= 6;
    const minSavings = Math.max(8_000, Math.floor(input.beforeTokens * 0.2));
    return (
      input.beforeTokens >= warmThreshold &&
      cooldownOk &&
      input.savedTokensEstimate >= minSavings
    );
  }

  const coldThreshold = Math.floor(input.compactionThresholdTokens * 0.65);
  const cooldownOk =
    input.lastMicroCompactionTurn === 0 ||
    input.turn - input.lastMicroCompactionTurn >= 3;
  const minSavings = Math.max(2_000, Math.floor(input.beforeTokens * 0.1));
  return (
    input.beforeTokens >= coldThreshold &&
    cooldownOk &&
    input.savedTokensEstimate >= minSavings
  );
}

/** Terminal outcome of a run, used by callers such as the subagent runner. */
export interface AgentLoopResult {
  endReason:
    | "completed"
    | "max_steps"
    | "stopped"
    | "circuit_breaker"
    | "audit_failed"
    | "error";
  totalTurns: number;
  /** Number of intermediate model calls eliminated via Guarded Decision Reuse. */
  skippedModelCalls: number;
  usage: TurnUsage;
  error?: string;
}

const MAX_CIRCUIT_ERRORS = 3;

/** Upper bound on persisted per-turn unsigned reasoning text (memory guard). */
const MAX_STORED_REASONING_CHARS = 16_000;
/** Higher cap for cryptographically signed thinking blocks before dropping pair. */
const MAX_SIGNED_REASONING_CHARS = 128_000;

/**
 * Read-only tools whose executions are independent, so a model turn that emits
 * several of them can run them concurrently. Mutating/execution tools stay
 * serial to keep side effects ordered and reversible.
 */
const PARALLEL_SAFE_TOOLS = new Set([
  "read_file",
  "read_files",
  "read_image",
  "read_url",
  "find_files",
  "grep_search",
  "file_outline",
  "go_to_definition",
  "find_references",
  "find_symbol",
  "references_of",
  "outline_file",
  "list_dir",
  "repo_overview",
  "read_memory",
  "search_memory",
  "read_skill",
  "read_process_output",
  "search_mcp_tools",
  "spawn_subagent",
]);

/**
 * Built-in tools that mutate only session/memory metadata rather than workspace
 * files, so they neither invalidate file-read dedup caches nor trigger the
 * workspace Verification Auditor on their own.
 */
const SESSION_META_TOOLS = new Set([
  "update_scratchpad",
  "update_goal_state",
  "write_memory",
]);

/**
 * Any tool that is neither a known read-only tool nor a session-meta tool
 * (including bash, file writers, background process tools, and MCP tools) may
 * mutate workspace or external state.
 */
function isWorkspaceMutatingTool(toolName: string): boolean {
  return !PARALLEL_SAFE_TOOLS.has(toolName) && !SESSION_META_TOOLS.has(toolName);
}

function addUsage(acc: TurnUsage, delta: TurnUsage): TurnUsage {
  const safeAcc = sanitizeTurnUsage(acc);
  const safeDelta = sanitizeTurnUsage(delta);
  return {
    inputTokens: safeAcc.inputTokens + safeDelta.inputTokens,
    outputTokens: safeAcc.outputTokens + safeDelta.outputTokens,
    totalTokens: safeAcc.totalTokens + safeDelta.totalTokens,
    cachedInputTokens:
      (safeAcc.cachedInputTokens ?? 0) + (safeDelta.cachedInputTokens ?? 0),
  };
}

function safeParseArgs(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return raw;
  }
}

function extractFileChanges(
  toolName: string,
  parsedArgs: unknown,
  ok: boolean,
  output: string,
): FileChangeRecord[] {
  const timestamp = new Date().toISOString();

  if (toolName === "apply_patch") {
    if (!ok) {
      return output.includes("rolled back")
        ? [{ path: "(apply_patch)", action: "rolled_back", timestamp }]
        : [];
    }
    const records: FileChangeRecord[] = [];
    const re = /patched\s+(.+?)\s+\(/g;
    let match: RegExpExecArray | null;
    while ((match = re.exec(output)) !== null) {
      records.push({ path: match[1]!.trim(), action: "edited", timestamp });
    }
    return records;
  }

  if (toolName === "edit_range") {
    if (!ok) {
      if (output.includes("rolled back")) {
        const argPath =
          parsedArgs &&
          typeof parsedArgs === "object" &&
          "path" in parsedArgs &&
          typeof (parsedArgs as Record<string, unknown>).path === "string"
            ? String((parsedArgs as Record<string, unknown>).path)
            : "(edit_range)";
        return [{ path: argPath, action: "rolled_back", timestamp }];
      }
      return [];
    }
    const records: FileChangeRecord[] = [];
    const re = /^edited\s+(.+?)\s+\(\d+\s+ranges?:\s+[^;]+;\s+backup:\s+(.+?)\)(?:\s+\[[^\n]*\])?$/gm;
    let match: RegExpExecArray | null;
    while ((match = re.exec(output)) !== null) {
      const backupPath = match[2]?.trim();
      records.push({
        path: match[1]!.trim(),
        action: "edited",
        ...(backupPath !== undefined && backupPath.length > 0
          ? { backupPath }
          : {}),
        timestamp,
      });
    }
    return records;
  }

  if (toolName !== "edit_file" && toolName !== "write_file") {
    return [];
  }
  const argPath =
    parsedArgs &&
    typeof parsedArgs === "object" &&
    "path" in parsedArgs &&
    typeof (parsedArgs as Record<string, unknown>).path === "string"
      ? String((parsedArgs as Record<string, unknown>).path)
      : "(unknown)";

  if (!ok) {
    if (output.includes("rolled back")) {
      return [{ path: argPath, action: "rolled_back", timestamp }];
    }
    return [];
  }

  const backupMatch = output.match(/backup:\s*([^)]+)\)/);
  const backupPath = backupMatch ? backupMatch[1]?.trim() : undefined;
  return [
    {
      path: argPath,
      action: toolName === "edit_file" ? "edited" : "written",
      ...(backupPath !== undefined ? { backupPath } : {}),
      timestamp,
    },
  ];
}

/** Quotes the most recent assistant text for the compaction handoff. */
function lastAssistantText(session: Session): string | null {
  for (let i = session.messages.length - 1; i >= 0; i--) {
    const m = session.messages[i]!;
    if (m.role === "assistant" && m.content && m.content.trim()) {
      return m.content.trim();
    }
  }
  return null;
}

/**
 * Explicit multi-turn agent loop with max-steps limit, circuit breaker,
 * context compression, tail-injected scratchpad, and JSONL observability.
 */
export async function runAgentLoop(params: RunAgentLoopParams): Promise<AgentLoopResult> {
  const {
    session,
    settings,
    rootDir,
    llmClient,
    registry,
    contextManager,
    logger,
    emit,
    abortSignal,
    consoleReporter,
    systemSuffix,
    onComplete,
    spawnSubagent,
    spawnWorker,
    memoryStore,
    requestBashApproval,
    doppoHome,
  } = params;

  const reporter = consoleReporter;

  // Model adaptation is resolved exactly once per run: the profile and the
  // effective max_tokens never change mid-run, keeping the request stable.
  const modelProfile = applyEditFormatToProfile(
    getModelProfile(settings),
    params.editFormat,
  );
  const effectiveMaxTokens = resolveEffectiveMaxTokens(settings);
  const adaptedRegistry = filterRegistryForEditFormat(
    params.enableModelAdaptation === false
      ? registry
      : adaptRegistryForModel(registry, modelProfile),
    params.editFormat,
  );
  // Token/output/parse-error adaptations apply by default; dynamic XML prompt
  // assembly & model directives are opt-in via `enableModelAdaptation === true`,
  // so legacy runs keep `system === settings.system_prompt` byte-for-byte.
  const adaptedSystemPrompt = buildSystemPrompt({
    basePrompt: settings.system_prompt,
    isDefaultPrompt:
      params.enableModelAdaptation === true &&
      settings.system_prompt.trim() === DEFAULT_PROMPT.trim(),
    userAppend: settings.system_prompt_append,
    toolNames: adaptedRegistry.list().map((t) => t.name),
    modelProfile,
    includeModelDirective: params.enableModelAdaptation === true,
  });

  // Thinking lifecycle: every "thinking" phase must end with a thinking-end frame
  // before text/tool/terminal events, so the UI can never remain "thinking".
  let thinkingActive = false;
  let thinkingStartedAtMs = 0;
  const endThinking = (): void => {
    if (!thinkingActive) return;
    thinkingActive = false;
    emit({
      type: "thinking-end",
      elapsedMs: Math.max(0, Date.now() - thinkingStartedAtMs),
    });
  };

  // The core system prompt + static suffix are assembled once and never
  // mutated for the run, keeping the provider prefix cache warm.
  const baseSystem = systemSuffix && systemSuffix.trim()
    ? `${adaptedSystemPrompt}\n\n${systemSuffix}`
    : adaptedSystemPrompt;
  const argsSummary = (raw: string): string => {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      if (typeof parsed.command === "string") return parsed.command;
      if (typeof parsed.url === "string") return parsed.url;
      if (typeof parsed.path === "string") return parsed.path;
      if (Array.isArray(parsed.paths)) return parsed.paths.join(", ");
      if (Array.isArray(parsed.edits)) return `${parsed.edits.length} edits`;
      if (typeof parsed.pattern === "string") return parsed.pattern;
      if (typeof parsed.patch === "string")
        return `${parsed.patch.split("\n").length} lines`;
      return raw;
    } catch {
      return raw;
    }
  };

  const maxSteps = Math.max(1, settings.max_steps);
  const circuitBreaker = new CircuitBreaker(MAX_CIRCUIT_ERRORS);
  const dedup = new ToolCallDeduplicator({ rootDir });
  const backgroundProcesses = new BackgroundProcessManager();
  let unregisterBackgroundManager: (() => void) | void = undefined;
  const ownsAsyncSafety = params.asyncSafety === undefined;
  const asyncSafety =
    params.asyncSafety ??
    new AsyncSafetyController({
      abortSignal,
      ...(params.runJournal !== undefined ? { journal: params.runJournal } : {}),
      ...(params.initialEpoch !== undefined
        ? { initialEpoch: params.initialEpoch }
        : {}),
      ...(params.revokedApprovalTokenDigests !== undefined
        ? { revokedTokenDigests: params.revokedApprovalTokenDigests }
        : {}),
    });

  let gateTurn = 0;
  let activeTurnEpoch = asyncSafety.getEpoch();
  const guardedBashApproval =
    requestBashApproval !== undefined
      ? asyncSafety.wrapApprovalHandler(() => activeTurnEpoch, requestBashApproval)
      : undefined;
  const toolCtx = {
    rootDir,
    session,
    abortSignal,
    ...(spawnSubagent !== undefined ? { spawnSubagent } : {}),
    ...(spawnWorker !== undefined ? { spawnWorker } : {}),
    ...(memoryStore !== undefined ? { memoryStore } : {}),
    get bashEnvAllowlist(): string[] {
      return params.getBashEnvAllowlist
        ? params.getBashEnvAllowlist()
        : settings.bash_env_allowlist;
    },
    get bashApprovalMode(): Settings["bash_approval"] {
      return params.getBashApprovalMode
        ? params.getBashApprovalMode()
        : settings.bash_approval;
    },
    get networkEgress(): Settings["network_egress"] {
      return settings.network_egress;
    },
    ...(guardedBashApproval !== undefined
      ? { requestBashApproval: guardedBashApproval }
      : {}),
    extraDirs: session.extraDirs,
    ...(doppoHome !== undefined ? { doppoHome } : {}),
    backgroundProcesses,
    onGateDecision: (record: {
      timestamp: string;
      toolName: string;
      gate: string;
      state: "allow" | "deny" | "indeterminate";
      code?: string;
      reason?: string;
      error?: string;
    }) => {
      if (
        record.state === "allow" &&
        record.gate !== "bash_approval" &&
        record.gate !== "sandbox_runtime"
      ) {
        return;
      }
      void logger
        .write({
          type: "gate_decision",
          turn: gateTurn,
          ...record,
        })
        .catch((err: unknown) => {
          reporter?.error?.(
            `gate_decision ログ書き込み失敗: ${err instanceof Error ? err.message : String(err)}`,
          );
        });
    },
    onBehavioralRubric: (entry: BehavioralRubricLogPayload) => {
      void logger.write({ ...entry, turn: gateTurn }).catch((err: unknown) => {
        reporter?.error?.(
          `behavioral_rubric ログ書き込み失敗: ${err instanceof Error ? err.message : String(err)}`,
        );
      });
    },
    ...(params.enableModelAdaptation === true
      ? { defaultResponseFormat: modelProfile.variant.responseFormatDefault }
      : {}),
  };

  // Adapt tool surface per model family on real runs (opt-in via
  // `enableModelAdaptation`) so e.g. Claude/DeepSeek/Gemini/Local avoid
  // redundant or low-accuracy tools while keeping existing tests unchanged.
  // An explicit `editFormat` pin always filters the exposed edit surface so A/B
  // runs fix the edit format cleanly in both live and mock modes.
  const effectiveRegistry = filterRegistryForEditFormat(
    params.enableModelAdaptation === true
      ? adaptRegistryForModel(registry, modelProfile)
      : registry,
    params.editFormat,
  );

  // The protocol can be downgraded to `text` mid-run when a provider that the
  // user configured as `openai` turns out to emit text-embedded tool calls
  // instead of native ones. Prepare both forms up front so the switch is sync.
  const toolJsonSchemas = await effectiveRegistry.toJsonSchemas();
  const textDirective = buildTextProtocolDirective(toolJsonSchemas);
  // Tool definitions ride on every request, so they consume context window that
  // history cannot use. Count them (plus the output reservation) when deciding
  // where auto-compaction must fire for this model.
  const effectiveCompactionThreshold = resolveEffectiveCompactionThreshold(
    settings,
    estimateStringTokens(JSON.stringify(toolJsonSchemas)),
  );
  const nativeTools =
    modelProfile.family === "gemini"
      ? await effectiveRegistry.prepareAiSdkTools(toolCtx, {
          sanitizeForGemini: true,
        })
      : effectiveRegistry.toAiSdkTools(toolCtx);
  let protocol: ToolProtocol = settings.tool_protocol;
  let fixedSystem =
    protocol === "text"
      ? `${baseSystem}\n\n${textDirective}`
      : baseSystem;
  let aiSdkTools = protocol === "text" ? {} : nativeTools;
  const estimateRunTokens = createTokenEstimator();

  const switchToTextProtocol = (turn: number, reason: string): void => {
    protocol = "text";
    fixedSystem = `${baseSystem}\n\n${textDirective}`;
    aiSdkTools = {};
    emit({
      type: "notice",
      text: `このプロバイダはネイティブ Function Calling に未対応のため、text プロトコルへ自動切り替えします (${reason})`,
    });
    void logger
      .write({
        type: "protocol_fallback",
        timestamp: new Date().toISOString(),
        turn,
        reason,
      })
      .catch((err: unknown) => {
        // Best-effort observability: never let a failed log write crash the
        // run, but do not swallow it silently either.
        console.warn(
          `[agent-loop] failed to log protocol_fallback entry: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      });
  };

  let runUsage: TurnUsage = {
    inputTokens: 0,
    outputTokens: 0,
    totalTokens: 0,
  };
  let lastTurnInputTokens = 0;
  let lastTurnCachedInputTokens = 0;
  let totalTurns = 0;
  let emptyTurnRetries = 0;
  let auditorRetries = 0;
  let mutatingToolUsedThisRun = false;
  let toolSucceededThisRun = false;
  let lastEmptyRetryText: string | null = null;
  let metricsToolCalls = 0;
  let metricsToolFailures = 0;
  let metricsIndentAbsorptions = 0;
  let metricsShiftAbsorptions = 0;
  let metricsSkippedModelCalls = 0;
  const retryingEditTargets = new Set<string>();
  const metricsDecisionReuseRejections: Record<string, number> = Object.create(
    null,
  ) as Record<string, number>;
  const metricsFailureCounts: Partial<Record<ToolFailureCategory, number>> = {};
  const effectiveMaxToolOutputChars =
    params.maxToolOutputCharsOverride !== undefined &&
    Number.isFinite(params.maxToolOutputCharsOverride) &&
    params.maxToolOutputCharsOverride >= 500
      ? Math.trunc(params.maxToolOutputCharsOverride)
      : modelProfile.maxToolOutputChars;
  const resolveEditAttemptKey = (toolName: string, parsedArgs: unknown): string => {
    if (!parsedArgs || typeof parsedArgs !== "object" || Array.isArray(parsedArgs)) {
      return `${toolName}::(unknown)`;
    }
    const rec = parsedArgs as Record<string, unknown>;
    const rawPaths: string[] = [];
    const topPath =
      typeof rec.path === "string" && rec.path.trim() ? rec.path.trim() : undefined;
    if (Array.isArray(rec.edits) && rec.edits.length > 0) {
      for (const item of rec.edits) {
        if (item && typeof item === "object" && !Array.isArray(item)) {
          const p = (item as Record<string, unknown>).path;
          const chosen =
            typeof p === "string" && p.trim() ? p.trim() : topPath;
          if (chosen) rawPaths.push(chosen);
        }
      }
    } else if (topPath) {
      rawPaths.push(topPath);
    }
    if (rawPaths.length === 0) return `${toolName}::(unknown)`;
    const normalized = [...new Set(rawPaths.map((p) => normalizeFsPath(path.resolve(rootDir, p))))].sort();
    return `${toolName}::${normalized.join("|")}`;
  };
  const recordAdaptiveToolMetric = async (entry: {
    toolName: string;
    parsedArgs?: unknown;
    ok: boolean;
    output: string;
    durationMs: number;
    outputChars: number;
    truncated: boolean;
    meta?: ToolExecutionMeta;
  }): Promise<void> => {
    metricsToolCalls += 1;
    let firstAttempt: boolean | undefined;
    if (isEditToolName(entry.toolName)) {
      const attemptKey = resolveEditAttemptKey(entry.toolName, entry.parsedArgs);
      firstAttempt = !retryingEditTargets.has(attemptKey);
      if (entry.ok) {
        retryingEditTargets.delete(attemptKey);
      } else {
        retryingEditTargets.add(attemptKey);
      }
    }
    let failureCategory: ToolFailureCategory | undefined;
    if (!entry.ok) {
      metricsToolFailures += 1;
      failureCategory = classifyToolFailure(
        entry.toolName,
        entry.output,
        entry.meta?.failureCategory,
      );
      metricsFailureCounts[failureCategory] =
        (metricsFailureCounts[failureCategory] ?? 0) + 1;
    } else if (entry.meta?.matchMode === "indent") {
      metricsIndentAbsorptions += 1;
    } else if (entry.meta?.matchMode === "shifted") {
      metricsShiftAbsorptions += 1;
    }
    if (!params.adaptiveMetrics) return;
    try {
      await params.adaptiveMetrics.write({
        type: "tool_metric",
        timestamp: new Date().toISOString(),
        modelFamily: modelProfile.family,
        provider: settings.provider,
        model: settings.model,
        toolName: entry.toolName,
        ok: entry.ok,
        ...(firstAttempt !== undefined ? { firstAttempt } : {}),
        ...(failureCategory !== undefined ? { failureCategory } : {}),
        ...(entry.ok && entry.meta?.matchMode !== undefined
          ? { matchMode: entry.meta.matchMode }
          : {}),
        ...(entry.meta?.reused === true ? { reused: true } : {}),
        durationMs: entry.durationMs,
        outputChars: entry.outputChars,
        truncated: entry.truncated,
      });
    } catch (err) {
      console.warn(
        `[agent-loop] failed to write adaptive tool metric: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    }
  };
  const maxAuditorRetries = Math.max(0, params.maxAuditorRetries ?? 2);
  const maxVerificationRetries = Math.max(
    0,
    params.maxVerificationRetries ?? MAX_VERIFICATION_STALE_RETRIES,
  );
  let verificationRetries = 0;
  const flushVerificationAudit = (auditTurn?: number): Promise<void> =>
    flushVerificationAuditEntries(session.verification, (e) => logger.write(e), auditTurn);

  const initVerify = await initializeRunVerification({
    controller: session.verification,
    goalVerificationContract: session.goal.verificationContract,
    ...(params.frozenVerification !== undefined
      ? { frozenVerification: params.frozenVerification }
      : {}),
    rootDir,
    bashApprovalMode: toolCtx.bashApprovalMode,
    extraDirs: session.extraDirs,
    ...(doppoHome !== undefined ? { doppoHome } : {}),
  });
  await flushVerificationAudit(0);
  if (!initVerify.ok) {
    emit({ type: "error", text: initVerify.error });
    emit({ type: "done" });
    return {
      endReason: "error",
      totalTurns: 0,
      skippedModelCalls: 0,
      usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
      error: initVerify.error,
    };
  }
  if (params.runJournal) {
    params.runJournal.recordRunStarted(rootDir);
    const frozenInit = session.verification.getFrozenSpec();
    if (frozenInit) {
      params.runJournal.recordVerificationFrozen({
        turn: 0,
        revision: frozenInit.revision,
        specHash: frozenInit.specHash,
        command: frozenInit.command,
        targets: frozenInit.targets,
      });
    }
  }
  // Auto-compaction backoff state. Without this, a history that is still over
  // the threshold immediately after a compaction re-summarizes every turn.
  const COMPACTION_COOLDOWN_TURNS = 1;
  const MIN_MESSAGES_BETWEEN_COMPACTIONS = 2;
  let lastCompactionTurn = 0;
  let lastMicroCompactionTurn = 0;
  let messagesAtLastCompaction = 0;
  let endReason:
    | "completed"
    | "max_steps"
    | "stopped"
    | "circuit_breaker"
    | "audit_failed"
    | "error" = "completed";
  let endError: string | undefined;

  const initialCircuit = { state: "ok" as const, count: 0, max: MAX_CIRCUIT_ERRORS };
  session.setCircuitState(initialCircuit);
  emit({ type: "circuit-status", ...initialCircuit });

  // Auto-continue budget is per run ("consecutive"), so every fresh run of the
  // thread starts from zero regardless of what a previous run spent.
  session.setGoalState({ autoContinuesUsed: 0 });

  /**
   * Fires a continuation turn when the GOAL system says work is still open.
   * All four conditions must hold: no abort, auto-continue enabled + working,
   * pending tasks/goal, and budget remaining under maxAutoContinues.
   */
  const maybeAutoContinue = async (turn: number): Promise<boolean> => {
    const goal = session.goal;
    if (!goal.autoContinue || goal.status !== "working") return false;
    if (abortSignal.aborted) return false;
    if (!pendingWork(goal)) return false;
    if (goal.autoContinuesUsed >= goal.maxAutoContinues) {
      emit({
        type: "notice",
        text: `[Auto-Continue] 自動継続上限 (${goal.autoContinuesUsed}/${goal.maxAutoContinues}) に到達したため停止しました。残タスクがあります。`,
      });
      await logger.write({
        type: "auto_continue",
        timestamp: new Date().toISOString(),
        turn,
        used: goal.autoContinuesUsed,
        max: goal.maxAutoContinues,
        stopped_by_cap: true,
      });
      return false;
    }
    const used = goal.autoContinuesUsed + 1;
    const message = autoContinueMessage(goal, used, goal.maxAutoContinues);
    session.setGoalState({ autoContinuesUsed: used });
    session.push({ role: "user", content: message });
    emit({
      type: "notice",
      text: `[Auto-Continue ${used}/${goal.maxAutoContinues}] 残タスクと検証契約を確認して作業を継続します`,
    });
    await logger.write({
      type: "auto_continue",
      timestamp: new Date().toISOString(),
      turn,
      used,
      max: goal.maxAutoContinues,
      stopped_by_cap: false,
    });
    return true;
  };

  /**
   * Whether `maybeAutoContinue` would actually inject a continuation turn. Used
   * on the final turn, where we must not add a synthetic message that can never
   * be answered.
   */
  const autoContinueWouldFire = (): boolean => {
    const goal = session.goal;
    if (!goal.autoContinue || goal.status !== "working") return false;
    if (abortSignal.aborted) return false;
    if (!pendingWork(goal)) return false;
    return goal.autoContinuesUsed < goal.maxAutoContinues;
  };

  const finishMaxSteps = (): void => {
    endReason = "max_steps";
    emit({
      type: "notice",
      text: `最大ターン数 (${maxSteps}) に達したため停止しました`,
    });
  };

  const deferredSteer: Array<{ text: string; images?: ImageAttachment[] }> = [];

  const peekPendingSteer = (): boolean => {
    const incoming = params.popSteerMessages?.() ?? [];
    if (incoming.length > 0) {
      deferredSteer.push(...incoming);
    }
    return deferredSteer.length > 0;
  };

  const applySteerMessages = (): number => {
    const incoming = params.popSteerMessages?.() ?? [];
    const pending =
      deferredSteer.length > 0
        ? [...deferredSteer.splice(0), ...incoming]
        : incoming;
    for (const item of pending) {
      const msg: Extract<Msg, { role: "user" }> = {
        role: "user",
        content: item.text,
        ...(item.images && item.images.length > 0 ? { images: item.images } : {}),
      };
      session.push(msg);
      emit({
        type: "steer-applied",
        text: item.text,
        ...(item.images && item.images.length > 0 ? { images: item.images } : {}),
      });
    }
    return pending.length;
  };

  try {
    unregisterBackgroundManager =
      params.onBackgroundProcessManager?.(backgroundProcesses);
    await logger.write({
      type: "session_start",
      timestamp: new Date().toISOString(),
      model: settings.model,
      endpointUrl: settings.endpoint_url,
      toolProtocol: settings.tool_protocol,
      maxSteps,
    });

    for (let turn = 1; turn <= maxSteps; turn++) {
      if (abortSignal.aborted) {
        endReason = "stopped";
        emit({ type: "notice", text: "停止しました" });
        break;
      }

      totalTurns = turn;
      gateTurn = turn;
      const turnEpoch = asyncSafety.beginTurn(turn);
      activeTurnEpoch = turnEpoch;
      session.setTurnStatus(turn, maxSteps);
      reporter?.turnStart?.(turn, maxSteps);
      emit({
        type: "turn-status",
        turn,
        maxSteps,
        usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
        totalUsage: { ...session.totalUsage },
      });

      const turnStart = Date.now();

      // Micro-Compaction (old tool-output pruning) + Auto-Compaction check before building the prompt
      if (settings.auto_compaction) {
        let estimatedTokens = estimateRunTokens(session.messages, fixedSystem);
        let beforeTokens = Math.max(lastTurnInputTokens, estimatedTokens);
        const minMicroThreshold = Math.floor(
          effectiveCompactionThreshold * 0.65,
        );
        if (
          beforeTokens >= minMicroThreshold &&
          beforeTokens < effectiveCompactionThreshold
        ) {
          const prevEstimatedTokens = estimatedTokens;
          const pruned = pruneOldToolOutputs(session.messages);
          const prunedEstimatedTokens =
            pruned.prunedCount > 0 && pruned.savedChars > 0
              ? estimateRunTokens(pruned.messages, fixedSystem)
              : prevEstimatedTokens;
          const savedTokensEstimate = Math.max(
            0,
            prevEstimatedTokens - prunedEstimatedTokens,
          );
          if (
            shouldApplyMicroCompaction({
              beforeTokens,
              compactionThresholdTokens: effectiveCompactionThreshold,
              lastTurnInputTokens,
              lastTurnCachedInputTokens,
              turn,
              lastMicroCompactionTurn,
              prunedCount: pruned.prunedCount,
              savedChars: pruned.savedChars,
              savedTokensEstimate,
            })
          ) {
            session.messages = pruned.messages;
            // Pruned tool outputs no longer exist in history, so the
            // deduplicator must forget them exactly like full compaction,
            // or a later duplicate would reference a pruned output via
            // "[Deduplicated: ... refer to previous output above]".
            dedup.reset();
            lastMicroCompactionTurn = turn;
            estimatedTokens = prunedEstimatedTokens;
            lastTurnInputTokens = Math.max(
              0,
              lastTurnInputTokens - savedTokensEstimate,
            );
            // Rewriting earlier messages invalidates the provider prefix cache.
            lastTurnCachedInputTokens = 0;
            beforeTokens = Math.max(lastTurnInputTokens, estimatedTokens);
            emit({
              type: "notice",
              text: `古いツール出力 ${pruned.prunedCount} 件を軽量化しました（約 ${Math.round(pruned.savedChars / 1000)}k 文字削減）`,
            });
          }
        }
        if (beforeTokens >= effectiveCompactionThreshold) {
          const { older } = splitMessagesForCompaction(session.messages, 2);
          // Guard against consecutive re-compaction:
          //  - skip the turn(s) right after a compaction (the just-inserted
          //    summary still contributes tokens, so the estimate stays high),
          //  - skip when the only "older" message is the previous summary
          //    (there is nothing new to summarize),
          //  - skip until enough new messages accumulated since the last run.
          const withinCooldown =
            lastCompactionTurn > 0 &&
            turn - lastCompactionTurn <= COMPACTION_COOLDOWN_TURNS;
          const grewEnough =
            lastCompactionTurn === 0 ||
            session.messages.length - messagesAtLastCompaction >=
              MIN_MESSAGES_BETWEEN_COMPACTIONS;
          const olderHasContent = older.some(
            (m) =>
              !(
                m.role === "user" &&
                m.content.startsWith("[COMPACTED CONVERSATION SUMMARY]")
              ),
          );
          if (
            older.length > 0 &&
            olderHasContent &&
            !withinCooldown &&
            grewEnough
          ) {
            // Pre-Compaction Memory Flush: rescue durable learnings from the
            // soon-to-be-compacted slice before discarding raw turns.
            if (params.enableAutoMemory && settings.auto_memory && memoryStore) {
              const flushed = await distillMemoriesWithLlm({
                llmClient,
                store: memoryStore,
                rootDir,
                messages: older,
                abortSignal,
              });
              if (flushed.usage) {
                runUsage = addUsage(runUsage, flushed.usage);
                session.addUsage(flushed.usage);
              }
              if (flushed.savedCount > 0) {
                session.setProjectMemory(memoryStore.read(rootDir));
                session.setGlobalMemory(memoryStore.readGlobal());
                session.setMemoryTopics(
                  memoryStore.listTopics(rootDir, "project"),
                  memoryStore.listTopics(rootDir, "global"),
                );
                emit({ type: "memory-update", content: session.projectMemory });
              }
            }

            const compactionPrompt = buildCompactionUserPrompt(
              older,
              session.scratchpad,
            );
            const compactionResult = await llmClient.streamTurn(
              {
                system: COMPACTION_SYSTEM_PROMPT,
                messages: [{ role: "user", content: compactionPrompt }],
                tools: {},
                maxTokens: Math.min(2048, settings.max_tokens),
                abortSignal,
              },
              () => {
                // Pure-text internal compaction: do not stream into main answer
              },
            );

            runUsage = addUsage(runUsage, compactionResult.usage);
            session.addUsage(compactionResult.usage);

            if (abortSignal.aborted) {
              endReason = "stopped";
              emit({ type: "notice", text: "停止しました" });
              break;
            }

            // Record the attempt even if the model returned no summary, so a
            // persistently-over-threshold history cannot hammer the summarizer
            // on the very next turn.
            lastCompactionTurn = turn;
            const summary = compactionResult.text.trim();
            if (summary) {
              const handoff = buildResumeHandoff({
                scratchpad: session.scratchpad,
                fileChanges: session.fileChanges,
                recentAssistantText: lastAssistantText(session),
              });
              const summaryWithHandoff = ensureResumeHandoff(summary, handoff);
              session.compact(summaryWithHandoff, 2);
              // Compaction discards older messages, so outputs recorded by the
              // deduplicator no longer exist in history: forget them too.
              dedup.reset();
              // Make the very next turn resume immediately instead of idling,
              // unless the compacted history already ends with a user prompt.
              const tail = session.messages[session.messages.length - 1];
              if (!tail || tail.role !== "user") {
                session.push({ role: "user", content: COMPACTION_RESUME_PROMPT });
              }
              // Snapshot the post-compaction size (including any resume prompt)
              // so the "grew enough" guard counts only genuinely new messages.
              messagesAtLastCompaction = session.messages.length;

              const afterEstimatedTokens = estimateRunTokens(
                session.messages,
                fixedSystem,
              );
              lastTurnInputTokens = afterEstimatedTokens;
              lastTurnCachedInputTokens = 0;

              await logger.write({
                type: "compaction",
                timestamp: new Date().toISOString(),
                turn,
                beforeTokens,
                afterEstimatedTokens,
                summaryPreview: summaryWithHandoff.slice(0, 300),
              });

              emit({
                type: "compaction",
                turn,
                beforeTokens,
                afterTokens: afterEstimatedTokens,
                summary: summaryWithHandoff,
              });
              reporter?.compaction?.({
                turn,
                beforeTokens,
                afterTokens: afterEstimatedTokens,
              });
            }
          }
        }
      }

      applySteerMessages();
      const historyCheck = verifyToolCallResultHistory(session.messages);
      if (!historyCheck.ok) {
        endReason = "error";
        endError = historyCheck.summary;
        emit({ type: "error", text: historyCheck.summary });
        reporter?.error?.(historyCheck.summary);
        break;
      }
      const prompt = contextManager.buildPrompt(fixedSystem, session);
      const isForcedFinalWrapUp =
        turn === maxSteps && Boolean(params.finalTurnWrapUpPrompt);
      const turnMessages = isForcedFinalWrapUp
        ? [
            ...prompt.messages,
            {
              role: "user" as const,
              content: params.finalTurnWrapUpPrompt!,
            },
          ]
        : prompt.messages;
      const turnTools = isForcedFinalWrapUp ? {} : aiSdkTools;

      // Announce "thinking" the moment the request is sent, before any token
      // arrives, so the UI can show a spinner for providers with slow TTFT.
      const thinkingStartedAt = new Date().toISOString();
      thinkingStartedAtMs = Date.now();
      thinkingActive = true;
      emit({ type: "status", status: "thinking", startedAt: thinkingStartedAt });

      let emittedText = "";
      let suppressedPrefixBuffer = "";
      let sawOutputStream = false;
      let turnReasoning = "";
      let turnReasoningTruncated = false;
      let turnReasoningMetadata: Record<string, unknown> | undefined;
      const dedupeTarget = lastEmptyRetryText;
      const emitVisibleDelta = (chunk: string): void => {
        if (!chunk) return;
        if (!sawOutputStream) {
          sawOutputStream = true;
          endThinking();
          emit({ type: "status", status: "idle" });
        }
        emittedText += chunk;
        emit({ type: "delta", text: chunk });
      };
      const turnResult = await llmClient.streamTurn(
        {
          system: prompt.system,
          messages: turnMessages,
          tools: turnTools,
          maxTokens: effectiveMaxTokens,
          abortSignal,
        },
        asyncSafety.guardCallback(turnEpoch, (delta: string) => {
          if (dedupeTarget !== null && emittedText.length === 0) {
            // Right after an empty-turn retry, hold deltas ONLY while the
            // streamed output is still a prefix (or trailing-whitespace
            // match) of the previous turn's already-displayed text; flush
            // immediately the moment it diverges.
            suppressedPrefixBuffer += delta;
            const trimmedStart = suppressedPrefixBuffer.trimStart();
            if (
              dedupeTarget.startsWith(trimmedStart) ||
              suppressedPrefixBuffer.trim() === dedupeTarget
            ) {
              return;
            }
            const toFlush = suppressedPrefixBuffer;
            suppressedPrefixBuffer = "";
            emitVisibleDelta(toFlush);
            return;
          }
          emitVisibleDelta(delta);
        }),
        asyncSafety.guardCallback(
          turnEpoch,
          (reasoningDelta: string, providerMetadata?: Record<string, unknown>) => {
            turnReasoningMetadata = mergeProviderMetadata(
              turnReasoningMetadata,
              providerMetadata,
            );
            if (reasoningDelta.length === 0) return;
            // Accumulate this turn's reasoning up to MAX_SIGNED_REASONING_CHARS;
            // unsigned turns are capped to MAX_STORED_REASONING_CHARS on finalize
            // while signed turns drop the pair if ever truncated so a partial
            // thinking text is never replayed with an invalid signature.
            if (turnReasoning.length + reasoningDelta.length <= MAX_SIGNED_REASONING_CHARS) {
              turnReasoning += reasoningDelta;
            } else {
              turnReasoningTruncated = true;
              if (turnReasoning.length < MAX_SIGNED_REASONING_CHARS) {
                turnReasoning = (turnReasoning + reasoningDelta).slice(
                  0,
                  MAX_SIGNED_REASONING_CHARS,
                );
              }
            }
            // Reasoning is part of the "thinking" phase. Once visible text has
            // ended that phase, emitting another "thinking" status would leave the
            // UI stuck (no thinking-end follows), so ignore late reasoning deltas.
            if (!thinkingActive) return;
            emit({ type: "status", status: "thinking", reasoningDelta });
          },
        ),
      );

      // The model request finished (streamed text, tools-only, or reasoning
      // only): close the thinking phase even if no text delta ended it.
      endThinking();

      if (abortSignal.aborted || !asyncSafety.isEpochActive(turnEpoch)) {
        endReason = "stopped";
        emit({ type: "notice", text: "停止しました" });
        break;
      }

      // Progress narration: guarantee the text part reaches the UI before any
      // tool runs, even for providers that return the text without streaming it,
      // while suppressing exact duplicate final text repeated after an
      // empty-turn recovery nudge.
      const fullText = turnResult.text ?? "";
      const isExactRetryDuplicate =
        dedupeTarget !== null &&
        turnResult.toolCalls.length === 0 &&
        fullText.trim() === dedupeTarget;
      if (!isExactRetryDuplicate) {
        if (suppressedPrefixBuffer) {
          const toFlush = suppressedPrefixBuffer;
          suppressedPrefixBuffer = "";
          emitVisibleDelta(toFlush);
        }
        if (fullText && !emittedText) {
          emitVisibleDelta(fullText);
        } else if (
          fullText.length > emittedText.length &&
          fullText.startsWith(emittedText)
        ) {
          emitVisibleDelta(fullText.slice(emittedText.length));
        }
      }

      let calls: ToolCall[] = isForcedFinalWrapUp ? [] : turnResult.toolCalls;
      let parseErrors: string[] = [];
      if (!isForcedFinalWrapUp && calls.length === 0 && fullText) {
        if (protocol === "text") {
          const parsed = parseTextToolCallsDetailed(fullText);
          calls = parsed.calls;
          parseErrors = parsed.errors;
        } else if (containsTextToolCalls(fullText)) {
          // `openai` was requested but the provider embedded tool calls in
          // text. Switching is safe at any point in the session (a provider
          // that embeds once keeps embedding); the parse below still gates the
          // switch so a stray lookalike block never flips the protocol.
          const parsed = parseTextToolCallsDetailed(fullText);
          if (parsed.calls.length > 0 || parsed.errors.length > 0) {
            switchToTextProtocol(turn, "text-embedded tool calls detected");
            calls = parsed.calls;
            parseErrors = parsed.errors;
          }
        }
      }

      const sanitizedUsage = sanitizeTurnUsage(turnResult.usage);
      runUsage = addUsage(runUsage, sanitizedUsage);
      lastTurnInputTokens = finiteNonNegativeInt(sanitizedUsage.inputTokens);
      lastTurnCachedInputTokens = finiteNonNegativeInt(
        sanitizedUsage.cachedInputTokens ?? 0,
      );
      const cumulativeUsage = session.addUsage(sanitizedUsage);
      emit({
        type: "turn-status",
        turn,
        maxSteps,
        usage: sanitizedUsage,
        totalUsage: { ...cumulativeUsage },
        cost: calculateUsageCost(settings.model, cumulativeUsage, {
          provider: settings.provider,
        }),
      });
      reporter?.turnEnd?.({
        turn,
        usage: sanitizedUsage,
        totalUsage: cumulativeUsage,
        durationMs: Date.now() - turnStart,
      });

      const assistantMessage: Extract<Msg, { role: "assistant" }> = {
        role: "assistant",
        content: fullText || null,
        calls: protocol === "text" ? [] : calls,
      };
      // Keep thinking on every assistant turn (tool-call and non-tool-call)
      // while enforcing signature integrity: never pair truncated thinking text
      // with a cryptographic signature (drop both if over signed ceiling).
      const hasSignedThinking = hasSignedThinkingMetadata(turnReasoningMetadata);
      if (hasSignedThinking) {
        if (!turnReasoningTruncated) {
          if (turnReasoning.trim().length > 0) {
            assistantMessage.reasoning = turnReasoning;
          }
          if (turnReasoningMetadata !== undefined) {
            assistantMessage.reasoningProviderMetadata = turnReasoningMetadata;
          }
        }
      } else {
        if (turnReasoning.trim().length > 0) {
          assistantMessage.reasoning = turnReasoning.slice(
            0,
            MAX_STORED_REASONING_CHARS,
          );
        }
        if (turnReasoningMetadata !== undefined) {
          assistantMessage.reasoningProviderMetadata = turnReasoningMetadata;
        }
      }
      if (
        assistantMessage.reasoning !== undefined ||
        assistantMessage.reasoningProviderMetadata !== undefined
      ) {
        const activeModel = settings.model.trim();
        if (activeModel.length > 0) {
          assistantMessage.reasoningModel = activeModel;
        }
      }
      session.push(assistantMessage);

      await logger.write({
        type: "turn",
        timestamp: new Date().toISOString(),
        turn,
        assistantText: fullText || null,
        toolCalls: stripToolCallsForLog(calls),
        usage: turnResult.usage,
        durationMs: Date.now() - turnStart,
      });

      const recordCircuitFailure = async (
        toolName: string,
        args: unknown,
        errorText: (count: number) => string,
      ): Promise<boolean> => {
        const post = circuitBreaker.recordError(toolName, args);
        const cs = {
          state: post.tripped ? ("tripped" as const) : ("warning" as const),
          count: post.count,
          max: MAX_CIRCUIT_ERRORS,
          toolName,
        };
        session.setCircuitState(cs);
        emit({ type: "circuit-status", ...cs });

        if (!post.tripped) return false;

        endReason = "circuit_breaker";
        emit({ type: "error", text: errorText(post.count) });
        await logger.write({
          type: "circuit_breaker",
          timestamp: new Date().toISOString(),
          turn,
          toolName,
          argsKey: post.key,
          consecutiveErrors: post.count,
        });
        return true;
      };

      if (calls.length === 0 && parseErrors.length > 0) {
        // Retrying needs another turn. On the final turn, end as max_steps
        // instead of appending a request the model will never answer.
        if (turn >= maxSteps) {
          finishMaxSteps();
          break;
        }
        const errMsg = `ERROR: ${parseErrors.join("; ")}. JSON内のダブルクォート等を正しくエスケープするか、ファイル読み取りには read_file ツールを使って再試行してください。${modelProfile.parseErrorHint}`;
        await recordAdaptiveToolMetric({
          toolName: "parse_error",
          ok: false,
          output: errMsg,
          durationMs: 0,
          outputChars: errMsg.length,
          truncated: false,
          meta: { failureCategory: "parse_error" },
        });
        emit({
          type: "notice",
          text: `ツール呼び出し JSON のパースに失敗したため再試行します: ${parseErrors[0]}`,
        });
        session.push({
          role: "user",
          content: `TOOL RESULT (parse_error)\n${errMsg}`,
        });
        const tripped = await recordCircuitFailure(
          "parse_error",
          parseErrors[0],
          () => "サーキットブレーカー発動: ツール呼び出し JSON のパースエラーが連続したため停止しました",
        );
        if (tripped) {
          break;
        }
        continue;
      }

      if (calls.length === 0) {
        // Steer arrived while the model was streaming its would-be final answer.
        if (turn < maxSteps && applySteerMessages() > 0) {
          continue;
        }
        // No tools and no clear final answer: nudge the model to continue
        // instead of silently ending a half-finished task. After a successful
        // tool execution in this run, concise factual answers are accepted.
        // For pure greeting/small-talk user inputs, skip the nudge as long as
        // the model gave a real non-filler reply (blank/filler replies still retry).
        const latestUserInput = lastRealUserText(session.messages);
        const nonEmptySmallTalkReply =
          !toolSucceededThisRun &&
          !isBlankOrFillerReply(fullText) &&
          latestUserInput !== null &&
          isGreetingOrSmallTalkUserMessage(latestUserInput);
        const emptyTurn =
          !nonEmptySmallTalkReply &&
          isEmptyTurn(fullText, 0, toolSucceededThisRun);
        if (emptyTurn && emptyTurnRetries < MAX_EMPTY_TURN_RETRIES) {
          // A nudge only helps if there is another turn to consume it.
          if (turn >= maxSteps) {
            finishMaxSteps();
            break;
          }
          emptyTurnRetries += 1;
          lastEmptyRetryText = fullText.trim() || null;
          emit({
            type: "notice",
            text: `空振りターンを検知しました。続行を促します (${emptyTurnRetries}/${MAX_EMPTY_TURN_RETRIES})`,
          });
          await logger.write({
            type: "turn_recovery",
            timestamp: new Date().toISOString(),
            turn,
            attempt: emptyTurnRetries,
            maxAttempts: MAX_EMPTY_TURN_RETRIES,
            assistantText: fullText || null,
          });
          session.push({ role: "user", content: EMPTY_TURN_NUDGE });
          continue;
        }
        lastEmptyRetryText = null;
        // Auto-continue: when the GOAL system says work is still open, keep
        // driving the loop with a synthetic continuation instruction instead of
        // ending the run while tasks remain.
        if (turn < maxSteps) {
          const continued = await maybeAutoContinue(turn);
          if (continued) continue;
        } else if (autoContinueWouldFire()) {
          // Final turn: a continuation would demand a turn we do not have. Report
          // max_steps rather than leaving an unanswered synthetic user message.
          finishMaxSteps();
          break;
        }

        if (emptyTurn && isUnfinishedTurn(fullText)) {
          endReason = "error";
          endError = `モデルの応答が空振りのまま再試行上限 (${MAX_EMPTY_TURN_RETRIES} 回) に達しました。作業は未完了です。`;
          emit({ type: "error", text: endError });
          reporter?.error?.(endError);
          break;
        }

        // Frozen verification completion gate: ensure any frozen verification
        // spec passed against the live SHA-256 content hashes of all targets.
        const freshness = await session.verification.verifyPassFreshness(
          rootDir,
          turn,
        );
        await flushVerificationAudit(turn);
        if (!freshness.ok) {
          if (session.goal.status === "done") {
            session.setGoalState({ status: "working" });
            emit({ type: "goal-update", goal: session.goal });
          }
          if (verificationRetries >= maxVerificationRetries) {
            const failMsg = `[Verification Freeze] FAIL: 検証未通過/編集後失効のまま上限 (${maxVerificationRetries}) に達しました\n${freshness.detail}`;
            emit({ type: "error", text: failMsg });
            endReason = "audit_failed";
            endError = failMsg;
            break;
          }
          verificationRetries += 1;
          if (turn >= maxSteps) {
            emit({
              type: "notice",
              text: `[Verification Freeze] FAIL (${verificationRetries}/${maxVerificationRetries}): 最終ターンのため再検証できず終了しました\n${freshness.detail}`,
            });
            finishMaxSteps();
            break;
          }
          emit({
            type: "notice",
            text: `[Verification Freeze] 通過失効/未検証を検知しました (${verificationRetries}/${maxVerificationRetries}): ${freshness.reason}`,
          });
          session.push({
            role: "user",
            content: buildVerificationGateNudge(
              verificationRetries,
              maxVerificationRetries,
              freshness.detail,
              session.verification.getFrozenSpec()?.command,
            ),
          });
          continue;
        }

        // Independent Verification Auditor: when a verification contract is set
        // and this run either mutated the workspace, declared the goal done, or
        // is already in an audit retry cycle, verify empirically before accepting
        // completion. Never fail-open when retries are exhausted.
        const contract = session.goal.verificationContract.trim();
        const shouldAudit =
          params.runAuditor &&
          !abortSignal.aborted &&
          contract.length > 0 &&
          (mutatingToolUsedThisRun ||
            session.goal.status === "done" ||
            auditorRetries > 0);
        if (shouldAudit) {
          emit({
            type: "notice",
            text: "[Auditor] Verification Contract を独立検証中...",
          });
          let audit;
          try {
            audit = await params.runAuditor!({
              goal: session.goal.goal,
              verificationContract: contract,
              claimedSummary: fullText,
            });
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            audit = {
              passed: false,
              verdict: "error" as const,
              summary: `Auditor execution failed: ${msg}`,
              turns: 0,
              usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
            };
          }
          runUsage = addUsage(runUsage, audit.usage);
          const updatedTotal = session.addUsage(audit.usage);
          emit({
            type: "turn-status",
            turn,
            maxSteps,
            usage: audit.usage,
            totalUsage: { ...updatedTotal },
          });

          await logger.write({
            type: "auditor_result",
            timestamp: new Date().toISOString(),
            turn,
            passed: audit.passed,
            verdict: audit.verdict,
            auditorTurns: audit.turns,
            retry: auditorRetries,
            maxRetries: maxAuditorRetries,
            summary: audit.summary.slice(0, 2000),
          });

          if (abortSignal.aborted) {
            endReason = "stopped";
            break;
          }

          if (audit.passed) {
            emit({
              type: "notice",
              text: "[Auditor] PASS: Verification Contract の検証に合格しました",
            });
            endReason = "completed";
            break;
          }

          session.setGoalState({ status: "working" });
          emit({ type: "goal-update", goal: session.goal });
          const auditReason = audit.summary.trim().slice(0, 800);

          if (auditorRetries >= maxAuditorRetries) {
            const failMessage = auditReason
              ? `[Auditor] FAIL: 検証リトライ上限 (${maxAuditorRetries}) に達しましたが Verification Contract 未達のため未完了で終了しました\n${auditReason}`
              : `[Auditor] FAIL: 検証リトライ上限 (${maxAuditorRetries}) に達しましたが Verification Contract 未達のため未完了で終了しました`;
            emit({
              type: "error",
              text: failMessage,
            });
            endReason = "audit_failed";
            endError = failMessage;
            break;
          }

          auditorRetries += 1;
          if (turn >= maxSteps) {
            emit({
              type: "notice",
              text: auditReason
                ? `[Auditor] FAIL (${auditorRetries}/${maxAuditorRetries}): 最終ターンのため再修正できず終了しました\n${auditReason}`
                : `[Auditor] FAIL (${auditorRetries}/${maxAuditorRetries}): 最終ターンのため再修正できず終了しました`,
            });
            finishMaxSteps();
            break;
          }

          emit({
            type: "notice",
            text: auditReason
              ? `[Auditor] FAIL (${auditorRetries}/${maxAuditorRetries}): 検証未達のため修正を継続します\n${auditReason}`
              : `[Auditor] FAIL (${auditorRetries}/${maxAuditorRetries}): 検証未達のため修正を継続します`,
          });
          session.push({
            role: "user",
            content: [
              `[Auditor Feedback ${auditorRetries}/${maxAuditorRetries}]`,
              "独立検証 (Auditor) の結果、Verification Contract を満たしていない項目が検出されました。",
              "以下の指摘を修正し、再度検証を実行してから完了報告してください。",
              "",
              audit.summary,
            ].join("\n"),
          });
          continue;
        }

        endReason = "completed";
        break;
      }

      // Tool progress counts as forward motion: reset the empty-turn budget.
      emptyTurnRetries = 0;
      lastEmptyRetryText = null;

      const extractCheckpointTargetPaths = (
        toolName: string,
        args: unknown,
      ): string[] => {
        if (!args || typeof args !== "object" || Array.isArray(args)) return [];
        const rec = args as Record<string, unknown>;
        if (toolName === "write_file" || toolName === "edit_file") {
          return typeof rec.path === "string" && rec.path.trim()
            ? [rec.path.trim()]
            : [];
        }
        if (toolName === "edit_range") {
          const paths: string[] = [];
          const topPath =
            typeof rec.path === "string" && rec.path.trim()
              ? rec.path.trim()
              : undefined;
          if (Array.isArray(rec.edits)) {
            for (const edit of rec.edits) {
              if (
                edit !== null &&
                typeof edit === "object" &&
                !Array.isArray(edit)
              ) {
                const editPath = (edit as Record<string, unknown>).path;
                const chosen =
                  typeof editPath === "string" && editPath.trim()
                    ? editPath.trim()
                    : topPath;
                if (chosen) {
                  paths.push(chosen);
                }
              }
            }
          } else if (topPath) {
            paths.push(topPath);
          }
          return [...new Set(paths)];
        }
        if (toolName === "apply_patch") {
          const paths: string[] = [];
          // Actual `apply_patch` schema: { edits: [{ path, search, replace, ... }] }.
          if (Array.isArray(rec.edits)) {
            for (const edit of rec.edits) {
              if (
                edit !== null &&
                typeof edit === "object" &&
                !Array.isArray(edit)
              ) {
                const editPath = (edit as Record<string, unknown>).path;
                if (typeof editPath === "string" && editPath.trim()) {
                  paths.push(editPath.trim());
                }
              }
            }
          }
          // Unified-diff style payloads ({ patch } / { input }), kept for
          // compatibility in case a provider ever sends them.
          const patchText =
            typeof rec.patch === "string"
              ? rec.patch
              : typeof rec.input === "string"
                ? rec.input
                : "";
          if (patchText) {
            for (const line of patchText.split(/\r?\n/)) {
              const m = /^\*\*\*\s+(?:(?:Update|Add|Delete)\s+File|Move to):\s*(.+)$/.exec(
                line.trim(),
              );
              if (m && m[1]?.trim()) {
                paths.push(m[1].trim());
              }
            }
          }
          // One snapshot per unique path, edits may repeat the same file.
          return [...new Set(paths)];
        }
        return [];
      };

      const turnCheckpointId = params.checkpointStore
        ? params.checkpointStore.beginTurn(
            turn,
            `Turn ${turn}: ${calls
              .map((c) => c.name)
              .filter((v, idx, arr) => arr.indexOf(v) === idx)
              .slice(0, 3)
              .join(", ")}`,
          )
        : null;

      let trippedBreaker = false;
      let turnHadFailure = false;

      type ToolOutcome = {
        call: ToolCall;
        parsedArgs: unknown;
        ok: boolean;
        output: string;
        durationMs: number;
        deduplicated: boolean;
        usage?: TurnUsage;
        images?: ImageAttachment[];
        meta?: ToolExecutionMeta;
      };

      // Executes one tool (or a deduplicated stand-in) without touching history.
      const executeCall = async (
        call: ToolCall,
        parsedArgs: unknown,
      ): Promise<ToolOutcome> => {
        const toolStart = Date.now();
        const dup = dedup.findDuplicate(call.name, parsedArgs, turn);
        let consumedTokenDigest: string | undefined;
        if (!dup.duplicate) {
          const auth = asyncSafety.authorizeToolLaunch({
            turn,
            epoch: turnEpoch,
            callId: call.id,
            toolName: call.name,
            parsedArgs,
          });
          if (!auth.ok) {
            return {
              call,
              parsedArgs,
              ok: false,
              output: `ERROR: [async_safety:${auth.code}] ${auth.detail}`,
              durationMs: Date.now() - toolStart,
              deduplicated: false,
            };
          }
          consumedTokenDigest = auth.tokenDigest;
        }
        const targetPaths = !dup.duplicate
          ? extractCheckpointTargetPaths(call.name, parsedArgs)
          : [];
        if (!dup.duplicate && turnCheckpointId && params.checkpointStore) {
          for (const targetPath of targetPaths) {
            params.checkpointStore.snapshotFileIfNeeded(
              turnCheckpointId,
              rootDir,
              targetPath,
            );
          }
        }
        const journalBeforeHashes =
          !dup.duplicate && params.runJournal
            ? params.runJournal.recordToolIntent({
                turn,
                epoch: turnEpoch,
                ...(consumedTokenDigest !== undefined
                  ? { approvalTokenDigest: consumedTokenDigest }
                  : {}),
                callId: call.id,
                toolName: call.name,
                argsSummary: argsSummary(call.arguments),
                hasSideEffects: isWorkspaceMutatingTool(call.name),
                targetPaths,
                rootDir,
              })
            : undefined;
        const preEditSnapshots =
          !dup.duplicate && targetPaths.length > 0
            ? capturePreEditSnapshots(targetPaths, rootDir)
            : undefined;
        const rawResult = dup.duplicate
          ? { ok: true, output: duplicateResultMarker(call.name, dup.turn) }
          : await effectiveRegistry.execute(call.name, parsedArgs, toolCtx);
        // Epoch fence: if cancellation or epoch advance fired while this tool
        // was in-flight, drop stale post-execution side-effect recording so
        // late outcomes never commit into journal/verification under a dead epoch.
        if (!asyncSafety.isEpochActive(turnEpoch)) {
          return {
            call,
            parsedArgs,
            ok: false,
            output: `ERROR: [async_safety:stale_epoch_or_cancelled] tool result discarded after epoch advance/cancellation (turnEpoch=${turnEpoch}, currentEpoch=${asyncSafety.getEpoch()})`,
            durationMs: Date.now() - toolStart,
            deduplicated: false,
          };
        }
        let effectiveOk = rawResult.ok;
        let effectiveOutput = rawResult.output;
        if (!dup.duplicate && isWorkspaceMutatingTool(call.name)) {
          mutatingToolUsedThisRun = true;
          dedup.recordMutation(call.name, parsedArgs, turn);
          const post = await applyPostMutationVerification({
            controller: session.verification,
            toolName: call.name,
            parsedArgs,
            targetPaths,
            rawOk: rawResult.ok,
            rawOutput: rawResult.output,
            turn,
            durationMs: Date.now() - toolStart,
            rootDir,
            ...(preEditSnapshots !== undefined ? { preEditSnapshots } : {}),
          });
          effectiveOk = post.ok;
          effectiveOutput = post.output;
        }
        if (!dup.duplicate && params.runJournal) {
          params.runJournal.recordToolResult({
            turn,
            epoch: turnEpoch,
            callId: call.id,
            toolName: call.name,
            ok: effectiveOk,
            outputSummary: effectiveOutput,
            durationMs: Date.now() - toolStart,
            ...(journalBeforeHashes !== undefined
              ? { beforeHashes: journalBeforeHashes }
              : {}),
            rootDir,
          });
          const latestPass = session.verification.getLastPass();
          if (latestPass && latestPass.turn === turn) {
            params.runJournal.recordVerificationPassed({
              turn,
              revision: latestPass.revision,
              specHash: latestPass.specHash,
              command: latestPass.command,
              targetHashes: latestPass.targetHashes,
            });
          }
        }
        if (effectiveOk) {
          toolSucceededThisRun = true;
          dedup.record(call.name, parsedArgs, turn);
        }
        await flushVerificationAudit(turn);
        return {
          call,
          parsedArgs,
          ok: effectiveOk,
          output: effectiveOutput,
          durationMs: Date.now() - toolStart,
          deduplicated: dup.duplicate,
          ...(rawResult.usage !== undefined ? { usage: rawResult.usage } : {}),
          ...(rawResult.images !== undefined ? { images: rawResult.images } : {}),
          ...(rawResult.meta !== undefined ? { meta: rawResult.meta } : {}),
        };
      };

      const appendToTailToolMessage = (extra: string): void => {
        const idx = session.messages.length - 1;
        if (idx < 0) return;
        const tail = session.messages[idx];
        if (!tail) return;
        if (tail.role === "tool") {
          session.messages[idx] = { ...tail, output: `${tail.output}${extra}` };
        } else if (tail.role === "user") {
          session.messages[idx] = { ...tail, content: `${tail.content}${extra}` };
        }
      };

      // Applies one completed outcome to the UI, logger, and history in order.
      const commitOutcome = async (
        outcome: ToolOutcome,
        skipCircuitBreaker = false,
      ): Promise<boolean> => {
        if (!asyncSafety.isEpochActive(turnEpoch)) {
          return false;
        }
        const { call, parsedArgs, ok, output, durationMs, usage } = outcome;
        const truncated = contextManager.truncateOutput(
          output,
          effectiveMaxToolOutputChars,
        );

        if (usage) {
          runUsage = addUsage(runUsage, usage);
          const updatedTotal = session.addUsage(usage);
          emit({
            type: "turn-status",
            turn,
            maxSteps,
            usage,
            totalUsage: { ...updatedTotal },
            cost: calculateUsageCost(settings.model, updatedTotal, {
              provider: settings.provider,
            }),
          });
        }

        emit({
          type: "tool-end",
          id: call.id,
          name: call.name,
          output: truncated.text,
          ok,
          durationMs,
        });
        reporter?.toolEnd?.({
          name: call.name,
          ok,
          durationMs,
          outputSummary: output,
        });

        if (call.name === "update_scratchpad" && ok) {
          emit({
            type: "scratchpad-update",
            content: session.scratchpad,
            updatedAt: session.scratchpadUpdatedAt ?? new Date().toISOString(),
          });
        }
        if (call.name === "update_goal_state" && ok) {
          emit({ type: "goal-update", goal: { ...session.goal } });
        }
        if (call.name === "write_memory" && ok) {
          emit({ type: "memory-update", content: session.projectMemory });
        }

        for (const fileChange of extractFileChanges(
          call.name,
          parsedArgs,
          ok,
          output,
        )) {
          session.recordFileChange(fileChange);
          emit({ type: "file-change", ...fileChange });
        }

        await logger.write({
          type: "tool",
          timestamp: new Date().toISOString(),
          turn,
          name: call.name,
          args: call.arguments,
          ok,
          durationMs,
          outputChars: output.length,
          truncated: truncated.truncated,
          ...(ok ? {} : { error: truncated.text }),
        });

        await recordAdaptiveToolMetric({
          toolName: call.name,
          parsedArgs,
          ok,
          output,
          durationMs,
          outputChars: output.length,
          truncated: truncated.truncated,
          ...(outcome.meta !== undefined ? { meta: outcome.meta } : {}),
        });

        if (protocol === "text") {
          session.push({
            role: "user",
            content: `TOOL RESULT (${call.name})\n${truncated.text}`,
            ...(outcome.images && outcome.images.length > 0
              ? { images: outcome.images }
              : {}),
          });
        } else {
          session.push({
            role: "tool",
            id: call.id,
            name: call.name,
            output: truncated.text,
            ...(outcome.images && outcome.images.length > 0
              ? { images: outcome.images }
              : {}),
          });
        }

        if (skipCircuitBreaker || abortSignal.aborted) {
          return false;
        }

        if (ok) {
          circuitBreaker.recordSuccess(call.name, parsedArgs);
          // Mirror the breaker's real state instead of assuming it is "ok/0":
          // a reset here must always match what the next check will observe.
          const breakerState = circuitBreaker.getState();
          const cs = {
            state: breakerState.tripped ? ("tripped" as const) : ("ok" as const),
            count: breakerState.count,
            max: MAX_CIRCUIT_ERRORS,
          };
          session.setCircuitState(cs);
          emit({ type: "circuit-status", ...cs });
          return false;
        }

        return recordCircuitFailure(
          call.name,
          parsedArgs,
          (count) =>
            `サーキットブレーカー発動: ${call.name} が同一引数で ${count} 回連続エラーとなったため停止しました`,
        );
      };

      // Aborts the whole iteration: one abort breaks the entire call batch.
      const checkAbort = (): boolean => {
        if (!abortSignal.aborted && asyncSafety.isEpochActive(turnEpoch)) {
          return false;
        }
        endReason = "stopped";
        emit({ type: "notice", text: "停止しました" });
        trippedBreaker = true;
        return true;
      };

      let i = 0;
      try {
      while (i < calls.length && !trippedBreaker) {
        if (checkAbort()) break;

        const head = calls[i]!;
        const headArgs = safeParseArgs(head.arguments);
        const preCheck = circuitBreaker.check(head.name, headArgs);
        if (preCheck.tripped) {
          endReason = "circuit_breaker";
          const cs = {
            state: "tripped" as const,
            count: preCheck.count,
            max: MAX_CIRCUIT_ERRORS,
            toolName: head.name,
          };
          session.setCircuitState(cs);
          emit({ type: "circuit-status", ...cs });
          emit({
            type: "error",
            text: `サーキットブレーカー発動: ${head.name} が同一引数で ${preCheck.count} 回連続エラーとなったため停止しました`,
          });
          await logger.write({
            type: "circuit_breaker",
            timestamp: new Date().toISOString(),
            turn,
            toolName: head.name,
            argsKey: preCheck.key,
            consecutiveErrors: preCheck.count,
          });
          trippedBreaker = true;
          break;
        }

        if (PARALLEL_SAFE_TOOLS.has(head.name)) {
          // Gather the run of consecutive read-only calls and run them at once.
          const batch: Array<{ call: ToolCall; parsedArgs: unknown }> = [
            { call: head, parsedArgs: headArgs },
          ];
          let j = i + 1;
          while (
            j < calls.length &&
            PARALLEL_SAFE_TOOLS.has(calls[j]!.name)
          ) {
            const call = calls[j]!;
            const parsedArgs = safeParseArgs(call.arguments);
            if (circuitBreaker.check(call.name, parsedArgs).tripped) break;
            batch.push({ call, parsedArgs });
            j += 1;
          }

          endThinking();
          emit({
            type: "status",
            status: "tool-running",
            startedAt: new Date().toISOString(),
          });
          for (const item of batch) {
            emit({
              type: "tool-start",
              id: item.call.id,
              name: item.call.name,
              args: item.call.arguments,
            });
            reporter?.toolStart?.(
              item.call.name,
              argsSummary(item.call.arguments),
            );
          }

          const readsInFlight = new Map<string, Promise<ToolOutcome>>();
          const outcomes = await Promise.all(
            batch.map(({ call, parsedArgs }) => {
              const key = dedup.keyForRead(call.name, parsedArgs);
              if (key === null) return executeCall(call, parsedArgs);
              // Let the preceding read record success before checking for a duplicate.
              const earlier = readsInFlight.get(key);
              const pending = earlier
                ? earlier.then(() => executeCall(call, parsedArgs))
                : executeCall(call, parsedArgs);
              readsInFlight.set(key, pending);
              return pending;
            }),
          );

          for (const outcome of outcomes) {
            if (!outcome.ok) turnHadFailure = true;
            if (await commitOutcome(outcome, trippedBreaker)) {
              trippedBreaker = true;
            }
          }
          if (checkAbort()) break;
          i = j;
          continue;
        }

        // Mutating/execution tool: serial, committed immediately so the next
        // tool observes the side effects and history stays ordered.
        emit({
          type: "status",
          status: "tool-running",
          startedAt: new Date().toISOString(),
        });
        emit({
          type: "tool-start",
          id: head.id,
          name: head.name,
          args: head.arguments,
        });
        reporter?.toolStart?.(head.name, argsSummary(head.arguments));
        const earlierCallFailed = turnHadFailure;
        const outcome = await executeCall(head, headArgs);
        if (!outcome.ok) turnHadFailure = true;
        if (await commitOutcome(outcome)) {
          trippedBreaker = true;
          break;
        }
        if (checkAbort()) break;

        // Guarded Decision Reuse (single certified path): when `edit_file` or
        // `edit_range` declares `verify_on_success` and every strict
        // precondition passes, execute the pre-determined `bash` verification
        // directly without an intermediate model round-trip. Any failed or
        // ambiguous precondition fails closed and returns control immediately
        // to the model.
        if (head.name === "edit_file" || head.name === "edit_range") {
          const reuseSourceTool = head.name;
          const reuseEval = await evaluateEditVerifyReuse({
            parsedArgs: headArgs,
            editOk: outcome.ok,
            editDeduplicated: outcome.deduplicated,
            ...(outcome.meta?.editedFilePath !== undefined
              ? { editedFilePath: outcome.meta.editedFilePath }
              : {}),
            ...(outcome.meta?.editedFileSha256 !== undefined
              ? { editedFileSha256: outcome.meta.editedFileSha256 }
              : {}),
            ...(outcome.meta?.editedFiles !== undefined
              ? { editedFiles: outcome.meta.editedFiles }
              : {}),
            ...(outcome.meta?.hasDiagnosticErrors !== undefined
              ? { hasDiagnosticErrors: outcome.meta.hasDiagnosticErrors }
              : {}),
            isFinalCallInTurn: i === calls.length - 1,
            earlierCallFailedInTurn: earlierCallFailed,
            hasTurnParseErrors: parseErrors.length > 0,
            aborted: abortSignal.aborted,
            steeringPending: peekPendingSteer(),
            bashAvailable: effectiveRegistry.has("bash"),
            circuitBreakerTrippedForBash: (cmd) =>
              circuitBreaker.check("bash", { command: cmd }).tripped,
            rootDir,
            bashApprovalMode: toolCtx.bashApprovalMode,
            extraDirs: session.extraDirs,
            ...(doppoHome !== undefined ? { doppoHome } : {}),
          });

          if (reuseEval.reuse) {
            const freezeCheck =
              await session.verification.checkReuseAgainstFreeze(
                reuseEval.spec,
                rootDir,
                turn,
              );
            await flushVerificationAudit(turn);
            if (!freezeCheck.ok) {
              metricsDecisionReuseRejections[freezeCheck.reason] =
                (metricsDecisionReuseRejections[freezeCheck.reason] ?? 0) + 1;
              await logger.write({
                type: "decision_reuse",
                timestamp: new Date().toISOString(),
                turn,
                sourceTool: reuseSourceTool,
                targetTool: "bash",
                reused: false,
                reason: freezeCheck.reason,
              });
              appendToTailToolMessage(
                formatReuseSkippedNote(freezeCheck.reason, freezeCheck.detail),
              );
              i += 1;
              continue;
            }

            const reusedEditedPaths =
              outcome.meta?.editedFiles && outcome.meta.editedFiles.length > 0
                ? outcome.meta.editedFiles.map((f) => f.path)
                : [reuseEval.targetPath];
            if (session.verification.getStatus() === "none") {
              const autoFrozen =
                await session.verification.autoFreezeOnFirstReuse(
                  reuseEval.spec,
                  reusedEditedPaths,
                  rootDir,
                  turn,
                );
              await flushVerificationAudit(turn);
              if (!autoFrozen) {
                metricsDecisionReuseRejections["verifier_asset_modified"] =
                  (metricsDecisionReuseRejections["verifier_asset_modified"] ?? 0) + 1;
                await logger.write({
                  type: "decision_reuse",
                  timestamp: new Date().toISOString(),
                  turn,
                  sourceTool: reuseSourceTool,
                  targetTool: "bash",
                  reused: false,
                  reason: "verifier_asset_modified",
                });
                appendToTailToolMessage(
                  formatReuseSkippedNote(
                    "verifier_asset_modified",
                    "failed to capture frozen verifier asset hashes",
                  ),
                );
                i += 1;
                continue;
              }
            }

            const bashArgs: { command: string; timeout_ms?: number } = {
              command: reuseEval.spec.command,
              ...(reuseEval.spec.timeout_ms !== undefined
                ? { timeout_ms: reuseEval.spec.timeout_ms }
                : {}),
            };
            const bashArgsRaw = JSON.stringify(bashArgs);
            const verifyCallId = `${head.id}__verify`;
            emit({
              type: "tool-start",
              id: verifyCallId,
              name: "bash",
              args: bashArgsRaw,
            });
            reporter?.toolStart?.("bash", reuseEval.spec.command);

            const verifyStart = Date.now();
            const verifyAuth = asyncSafety.authorizeToolLaunch({
              turn,
              epoch: turnEpoch,
              callId: verifyCallId,
              toolName: "bash",
              parsedArgs: bashArgs,
            });
            const bashRaw = verifyAuth.ok
              ? await effectiveRegistry.execute("bash", bashArgs, toolCtx)
              : {
                  ok: false,
                  output: `ERROR: [async_safety:${verifyAuth.code}] ${verifyAuth.detail}`,
                };
            if (!asyncSafety.isEpochActive(turnEpoch)) {
              checkAbort();
              break;
            }
            const verifyDurationMs = Date.now() - verifyStart;
            dedup.recordMutation("bash", bashArgs, turn);
            const verifyRec =
              await session.verification.recordVerificationResult(
                {
                  command: reuseEval.spec.command,
                  ok: bashRaw.ok,
                  rawOutput: bashRaw.output,
                  turn,
                  durationMs: verifyDurationMs,
                  editedPaths: reusedEditedPaths,
                },
                rootDir,
              );
            await flushVerificationAudit(turn);
            if (params.runJournal && verifyRec.passed && verifyRec.pass) {
              params.runJournal.recordVerificationPassed({
                turn,
                revision: verifyRec.pass.revision,
                specHash: verifyRec.pass.specHash,
                command: verifyRec.pass.command,
                targetHashes: verifyRec.pass.targetHashes,
              });
            }
            const verifyOk = verifyRec.passed;
            if (verifyOk) {
              toolSucceededThisRun = true;
              mutatingToolUsedThisRun = true;
            } else {
              turnHadFailure = true;
            }

            const bashTruncated = contextManager.truncateOutput(
              bashRaw.output,
              effectiveMaxToolOutputChars,
            );
            const modelFacingVerifyOutput = verifyOk
              ? bashTruncated.text
              : (verifyRec.failureSummary ?? bashTruncated.text);
            emit({
              type: "tool-end",
              id: verifyCallId,
              name: "bash",
              output: modelFacingVerifyOutput,
              ok: verifyOk,
              durationMs: verifyDurationMs,
            });
            reporter?.toolEnd?.({
              name: "bash",
              ok: verifyOk,
              durationMs: verifyDurationMs,
              outputSummary: bashRaw.output,
            });

            await logger.write({
              type: "tool",
              timestamp: new Date().toISOString(),
              turn,
              name: "bash",
              args: bashArgsRaw,
              ok: verifyOk,
              durationMs: verifyDurationMs,
              outputChars: bashRaw.output.length,
              truncated: bashTruncated.truncated,
              ...(verifyOk ? {} : { error: bashTruncated.text }),
            });
            await logger.write({
              type: "decision_reuse",
              timestamp: new Date().toISOString(),
              turn,
              sourceTool: reuseSourceTool,
              targetTool: "bash",
              reused: true,
              command: reuseEval.spec.command,
              ok: verifyOk,
              durationMs: verifyDurationMs,
            });
            await recordAdaptiveToolMetric({
              toolName: "bash",
              ok: verifyOk,
              output: bashRaw.output,
              durationMs: verifyDurationMs,
              outputChars: bashRaw.output.length,
              truncated: bashTruncated.truncated,
              meta: { ...(bashRaw.meta ?? {}), reused: true },
            });

            metricsSkippedModelCalls += 1;
            appendToTailToolMessage(
              formatReusedVerificationBlock(
                reuseEval.spec.command,
                verifyOk,
                modelFacingVerifyOutput,
              ),
            );

            if (!abortSignal.aborted) {
              if (verifyOk) {
                circuitBreaker.recordSuccess("bash", bashArgs);
                const breakerState = circuitBreaker.getState();
                const cs = {
                  state: breakerState.tripped
                    ? ("tripped" as const)
                    : ("ok" as const),
                  count: breakerState.count,
                  max: MAX_CIRCUIT_ERRORS,
                };
                session.setCircuitState(cs);
                emit({ type: "circuit-status", ...cs });
              } else if (
                await recordCircuitFailure(
                  "bash",
                  bashArgs,
                  (count) =>
                    `サーキットブレーカー発動: bash が同一引数で ${count} 回連続エラーとなったため停止しました`,
                )
              ) {
                trippedBreaker = true;
                break;
              }
            }
            if (checkAbort()) break;
          } else if (reuseEval.requested) {
            metricsDecisionReuseRejections[reuseEval.reason] =
              (metricsDecisionReuseRejections[reuseEval.reason] ?? 0) + 1;
            await logger.write({
              type: "decision_reuse",
              timestamp: new Date().toISOString(),
              turn,
              sourceTool: reuseSourceTool,
              targetTool: "bash",
              reused: false,
              reason: reuseEval.reason,
            });
            appendToTailToolMessage(
              formatReuseSkippedNote(reuseEval.reason, reuseEval.detail),
            );
          }
        }
        i += 1;
      }
      } finally {
        if (turnCheckpointId && params.checkpointStore) {
          const finalized = params.checkpointStore.finalizeTurn(turnCheckpointId);
          if (finalized) {
            emit({ type: "checkpoint-created", checkpoint: finalized });
          }
        }
      }

      // All calls in this turn have resolved: leave the tool-running phase so
      // the UI stops showing "実行中" before the next model turn begins.
      emit({ type: "status", status: "idle" });

      if (trippedBreaker) {
        break;
      }

      // A turn can mix a valid text-protocol block with a malformed one. The
      // valid calls have already executed above; report the failure so the model
      // can correct it on the next turn instead of silently losing that call.
      if (parseErrors.length > 0 && turn < maxSteps) {
        const errMsg = `ERROR: ${parseErrors.join("; ")}. JSON内のダブルクォート等を正しくエスケープするか、ファイル読み取りには read_file ツールを使って再試行してください。${modelProfile.parseErrorHint}`;
        await recordAdaptiveToolMetric({
          toolName: "parse_error",
          ok: false,
          output: errMsg,
          durationMs: 0,
          outputChars: errMsg.length,
          truncated: false,
          meta: { failureCategory: "parse_error" },
        });
        emit({
          type: "notice",
          text: `一部のツール呼び出し JSON のパースに失敗しました（有効な呼び出しは実行済み）: ${parseErrors[0]}`,
        });
        session.push({
          role: "user",
          content: `TOOL RESULT (parse_error)\n${errMsg}`,
        });
        const tripped = await recordCircuitFailure(
          "parse_error",
          parseErrors[0],
          () =>
            "サーキットブレーカー発動: ツール呼び出し JSON のパースエラーが連続したため停止しました",
        );
        if (tripped) {
          break;
        }
      }

      if (turn === maxSteps) {
        finishMaxSteps();
      }
    }
    params.runJournal?.recordRunCompleted({
      endReason,
      totalTurns,
      ...(endError !== undefined ? { error: endError } : {}),
    });
  } catch (err) {
    endThinking();
    if (abortSignal.aborted) {
      endReason = "stopped";
      emit({ type: "notice", text: "停止しました" });
    } else {
      endReason = "error";
      endError = redactProviderSignaturesFromError(
        err instanceof Error ? err.message : String(err),
      );
      emit({ type: "error", text: endError });
      reporter?.error?.(endError);
    }
  } finally {
    // Always tear down any background processes started during this run so dev
    // servers / watchers never outlive the turn.
    backgroundProcesses.stopAll();
    unregisterBackgroundManager?.();
    if (ownsAsyncSafety) {
      asyncSafety.dispose();
    }

    // Integrity guard: never leave a trailing assistant(tool_calls) without its
    // results (abort, circuit-breaker trip, or unexpected exception). Closing the
    // block here keeps the next request from being rejected with a 400.
    const repairReason = abortSignal.aborted
      ? ABORT_TOOL_RESULT
      : INTERRUPTED_TOOL_RESULT;
    for (const msg of missingTailToolResults(session.messages, repairReason)) {
      session.push(msg);
    }

    // A run can end mid-thinking (abort/error/max steps); never leave the
    // thinking phase open when the terminal frames are emitted.
    endThinking();

    if (onComplete) {
      try {
        await onComplete({ endReason });
      } catch (err) {
        // Auto-apply failures must never break the run's terminal frames, but
        // they must never be silently swallowed either: surface the failure on
        // the event stream and the result. The session_end entry written right
        // below persists it best-effort via `endError`.
        const message = err instanceof Error ? err.message : String(err);
        const annotated = `[onComplete] ${message}`;
        if (endError === undefined) {
          endError = annotated;
        }
        emit({ type: "error", text: annotated });
        reporter?.error?.(annotated);
        console.warn(`[agent-loop] onComplete failed: ${message}`);
      }
    }

    if (params.adaptiveMetrics) {
      const hasReuseRejections =
        Object.keys(metricsDecisionReuseRejections).length > 0;
      try {
        await params.adaptiveMetrics.write({
          type: "run_metric",
          timestamp: new Date().toISOString(),
          modelFamily: modelProfile.family,
          provider: settings.provider,
          model: settings.model,
          endReason,
          turns: totalTurns,
          toolCalls: metricsToolCalls,
          toolFailures: metricsToolFailures,
          failureCounts: { ...metricsFailureCounts },
          indentAbsorptions: metricsIndentAbsorptions,
          ...(metricsShiftAbsorptions > 0
            ? { shiftAbsorptions: metricsShiftAbsorptions }
            : {}),
          skippedModelCalls: metricsSkippedModelCalls,
          ...(hasReuseRejections
            ? { decisionReuseRejections: { ...metricsDecisionReuseRejections } }
            : {}),
          usage: runUsage,
        });
      } catch (err) {
        console.warn(
          `[agent-loop] failed to write adaptive run metric: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    }

    try {
      await logger.write({
        type: "session_end",
        timestamp: new Date().toISOString(),
        reason: endReason,
        totalTurns,
        totalUsage: runUsage,
        ...(endError !== undefined ? { error: endError } : {}),
      });
    } finally {
      // Emit a definitive idle status as the last status frame so a client that
      // tracks only `status` (not `done`) can never be stuck on "thinking" after
      // completion, error, or abort — even when logger.write throws. `done`
      // closes the stream right after.
      emit({ type: "status", status: "idle" });
      emit({ type: "done" });
    }
  }

  return {
    endReason,
    totalTurns,
    skippedModelCalls: metricsSkippedModelCalls,
    usage: runUsage,
    ...(endError !== undefined ? { error: endError } : {}),
  };
}
