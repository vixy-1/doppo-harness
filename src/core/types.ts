import type { GoalState } from "./goal-store.js";
import type { CheckpointSummary } from "./checkpoint-store.js";
import type { CostBreakdown } from "./cost-tracker.js";

export interface ToolCall {
  id: string;
  name: string;
  arguments: string;
  /**
   * Provider-specific metadata that must ride back with this call (e.g.
   * Gemini's `google.thoughtSignature`). Dropping it makes the next request
   * fail with a 400 on reasoning models that sign their tool calls.
   */
  providerMetadata?: Record<string, unknown>;
}

/** Base64-encoded image attached to a user or tool message for multimodal models. */
export interface ImageAttachment {
  mediaType: string;
  base64: string;
  label?: string;
}

export type Msg =
  | { role: "system"; content: string }
  | { role: "user"; content: string; images?: ImageAttachment[] }
  | {
      role: "assistant";
      content: string | null;
      calls: ToolCall[];
      /**
       * Accumulated reasoning/thinking text for this assistant turn. Retained
       * on every assistant turn so providers that require `reasoning_content`
       * across the whole history (or signed thinking blocks) can receive it
       * back on the next request.
       */
      reasoning?: string;
      /**
       * Model id that emitted `reasoning` / `reasoningProviderMetadata`, used
       * to avoid replaying one model's reasoning payload or signatures to a
       * different model after a mid-thread switch.
       */
      reasoningModel?: string;
      /**
       * Provider-specific metadata for the reasoning block (Anthropic's
       * `anthropic.signature` / `anthropic.redactedData`, etc.). Required to
       * replay a thinking block verbatim; text alone cannot be sent back.
       */
      reasoningProviderMetadata?: Record<string, unknown>;
    }
  | {
      role: "tool";
      id: string;
      name: string;
      output: string;
      images?: ImageAttachment[];
    };

export interface FileChangeRecord {
  path: string;
  action: "edited" | "written" | "rolled_back";
  backupPath?: string;
  timestamp: string;
}

export interface CircuitState {
  state: "ok" | "warning" | "tripped";
  count: number;
  max: number;
  toolName?: string;
}

/** Coarse execution phase the UI renders as a live indicator. */
export type RunStatus = "thinking" | "tool-running" | "idle";

export type HarnessEvent =
  | { type: "delta"; text: string }
  | {
      type: "status";
      status: RunStatus;
      /** ISO timestamp when the current phase began (thinking/tool-running). */
      startedAt?: string;
      /** Reasoning/thinking token delta, streamed while `status` is "thinking". */
      reasoningDelta?: string;
    }
  | {
      /** Definitive end of a thinking phase (elapsed since it began). */
      type: "thinking-end";
      elapsedMs: number;
    }
  | { type: "tool-start"; id?: string; name: string; args: string }
  | {
      type: "tool-end";
      id?: string;
      name: string;
      output: string;
      ok?: boolean;
      durationMs?: number;
    }
  | {
      type: "turn-status";
      turn: number;
      maxSteps: number;
      usage: TurnUsage;
      totalUsage: TurnUsage;
      cost?: CostBreakdown;
    }
  | {
      type: "circuit-status";
      state: "ok" | "warning" | "tripped";
      count: number;
      max: number;
      toolName?: string;
    }
  | { type: "scratchpad-update"; content: string; updatedAt: string }
  | { type: "goal-update"; goal: GoalState }
  | { type: "memory-update"; content: string }
  | { type: "thread-title"; threadId: string; title: string }
  | {
      type: "file-change";
      path: string;
      action: "edited" | "written" | "rolled_back";
      backupPath?: string;
      timestamp: string;
    }
  | {
      type: "compaction";
      turn: number;
      beforeTokens: number;
      afterTokens: number;
      summary: string;
    }
  | { type: "notice"; text: string }
  | { type: "steer-applied"; text: string; images?: ImageAttachment[] }
  | { type: "checkpoint-created"; checkpoint: CheckpointSummary }
  | {
      type: "bash-approval-request";
      id: string;
      command: string;
      /** SHA-256 binding hash of command + working directory (integrity guard). */
      commandHash?: string;
      reasons: string[];
      timeoutMs: number;
    }
  | { type: "error"; text: string }
  | { type: "done" };

export interface TurnUsage {
  inputTokens: number;
  outputTokens: number;
  totalTokens: number;
  /** Input tokens served from the provider's prefix/prompt cache, when reported. */
  cachedInputTokens?: number;
}

/**
 * Normalizes a potentially missing/NaN/negative token counter from a provider
 * into a finite non-negative integer so broken responses never poison totals
 * or disable auto-compaction.
 */
export function finiteNonNegativeInt(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
    return 0;
  }
  return Math.floor(value);
}

/**
 * Sanitizes a raw provider usage object so every numeric field is guaranteed
 * finite and non-negative.
 */
export function sanitizeTurnUsage(usage: Partial<TurnUsage> | undefined | null): TurnUsage {
  const inputTokens = finiteNonNegativeInt(usage?.inputTokens);
  const outputTokens = finiteNonNegativeInt(usage?.outputTokens);
  const rawTotal = finiteNonNegativeInt(usage?.totalTokens);
  const totalTokens = rawTotal > 0 ? rawTotal : inputTokens + outputTokens;
  const result: TurnUsage = { inputTokens, outputTokens, totalTokens };
  if (
    usage?.cachedInputTokens !== undefined &&
    typeof usage.cachedInputTokens === "number" &&
    Number.isFinite(usage.cachedInputTokens) &&
    usage.cachedInputTokens >= 0
  ) {
    result.cachedInputTokens = Math.floor(usage.cachedInputTokens);
  }
  return result;
}

const EPHEMERAL_CONTEXT_MESSAGES = new WeakSet<Msg>();

/**
 * Marks a message as ephemeral tail-injected context (e.g. `<runtime>`,
 * `<scratchpad>`, `<goal>`) without mutating its enumerable shape. Used so
 * DeepSeek tool-reasoning replay still identifies the true active user turn.
 */
export function markEphemeralContextMessage<T extends Msg>(msg: T): T {
  EPHEMERAL_CONTEXT_MESSAGES.add(msg);
  return msg;
}

export function isEphemeralContextMessage(msg: Msg): boolean {
  return EPHEMERAL_CONTEXT_MESSAGES.has(msg);
}

/**
 * Ephemeral execution state (active workspace, current task) that is injected
 * at the message tail only — never in the static system prefix — so the prefix
 * cache stays warm across turns.
 */
export interface RuntimeContext {
  workspaceName?: string;
  workspacePath?: string;
  workspaceSourcePath?: string;
  /** e.g. "default-workspace" or "local-directory". */
  workspaceMode?: string;
  task?: string;
}

export interface SessionState {
  readonly messages: readonly Msg[];
  readonly scratchpad: string;
  readonly runtime?: RuntimeContext;
  /**
   * Structured goal/task/progress state (GOAL system). Tail-injected only —
   * never part of the static system prefix.
   */
  readonly goal?: GoalState;
  /**
   * Ephemeral mirror of the project's persistent memory body, set per run and
   * refreshed by write_memory. Tail-injected (inline or as an index) only.
   */
  readonly projectMemory?: string;
  /** Ephemeral mirror of the global (cross-project) user memory body. */
  readonly globalMemory?: string;
  /** Topic file index for project-scoped memory. */
  readonly projectMemoryTopics?: readonly { topic: string; chars: number; lines: number; updatedAt: string }[];
  /** Topic file index for global-scoped memory. */
  readonly globalMemoryTopics?: readonly { topic: string; chars: number; lines: number; updatedAt: string }[];
  /** Discovered repository-local rules (AGENTS.md / CLAUDE.md / .doppo/rules.md). */
  readonly projectRules?: string;
  /** Extra read-only directories registered via /add-dir (absolute paths). */
  readonly extraDirs?: readonly string[];
  /** Skill applied to this thread via /skills; injected at the tail only. */
  readonly activeSkill?: ActiveSkill | null;
  /** Deterministic crash-recovery journal context injected at the tail on resume. */
  readonly recoveryContext?: string;
  /** Persistent task-memory context (fresh traces, notebook, scope-matched lessons) injected at the tail. */
  readonly taskMemoryContext?: string;
}

/** A skill body loaded on demand (/skills or read_skill) for this thread. */
export interface ActiveSkill {
  name: string;
  content: string;
}

/**
 * Extension point for injecting contextual blocks (e.g. Scratchpad, runtime
 * state) right before the latest message without invalidating the fixed system
 * prompt cache.
 */
export interface ContextProvider {
  readonly name: string;
  provide(session: SessionState): string | null | undefined;
}
