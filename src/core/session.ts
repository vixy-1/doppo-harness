import path from "node:path";
import {
  sanitizeTurnUsage,
  type ActiveSkill,
  type CircuitState,
  type FileChangeRecord,
  type ImageAttachment,
  type Msg,
  type RuntimeContext,
  type SessionState,
  type TurnUsage,
} from "./types.js";
import {
  applyGoalPatch,
  defaultGoalState,
  normalizeGoalState,
  type AgentGoalPatch,
  type GoalState,
  type GoalStatus,
} from "./goal-store.js";
import { VerificationFreezeController } from "./verification-freeze.js";

export interface RenderedMessage {
  role: string;
  content?: string;
  images?: ImageAttachment[];
  calls?: Array<{ name: string; args: string }>;
  name?: string;
  output?: string;
}

export interface InspectorSnapshot {
  scratchpad: string;
  scratchpadUpdatedAt: string | null;
  fileChanges: FileChangeRecord[];
  totalUsage: TurnUsage;
  lastTurn: number;
  maxSteps: number;
  circuitState: CircuitState;
  goal: GoalState;
  /** Extra read-only directories registered via /add-dir. */
  extraDirs: string[];
  /** Name of the skill applied via /skills, or null. */
  activeSkillName: string | null;
}

const DEFAULT_CIRCUIT_STATE: CircuitState = {
  state: "ok",
  count: 0,
  max: 3,
};

/**
 * Finds the safe slice index that preserves the last `keepRecentTurns` assistant
 * turns (plus their paired tool results) without splitting any assistant/tool pair.
 */
export function findRecentTurnsSplitIndex(
  messages: readonly Msg[],
  keepRecentTurns = 2,
): number {
  if (messages.length === 0 || keepRecentTurns <= 0) {
    return messages.length;
  }
  let assistantTurnsSeen = 0;
  for (let i = messages.length - 1; i >= 0; i--) {
    if (messages[i]?.role === "assistant") {
      assistantTurnsSeen += 1;
      if (assistantTurnsSeen >= keepRecentTurns) {
        return i;
      }
    }
  }
  return 0;
}

/**
 * Conversation history, mutable scratchpad, and inspector metadata for the running harness.
 */
export class Session implements SessionState {
  messages: Msg[] = [];
  scratchpad = "";
  scratchpadUpdatedAt: string | null = null;
  /** Ephemeral execution state, injected only at the message tail. */
  runtime: RuntimeContext = {};
  /** Structured GOAL state, persisted per thread, injected only at the tail. */
  goal: GoalState = defaultGoalState();
  /** Ephemeral mirror of the project memory body (never persisted here). */
  projectMemory = "";
  /** Ephemeral mirror of the global (cross-project) user memory body. */
  globalMemory = "";
  /** Ephemeral index of project memory topic files. */
  projectMemoryTopics: { topic: string; chars: number; lines: number; updatedAt: string }[] = [];
  /** Ephemeral index of global memory topic files. */
  globalMemoryTopics: { topic: string; chars: number; lines: number; updatedAt: string }[] = [];
  /** Ephemeral mirror of discovered repository-local rules (AGENTS.md / CLAUDE.md etc.). */
  projectRules = "";
  /** Extra read-only reference directories (/add-dir), persisted per thread. */
  extraDirs: string[] = [];
  /** Skill applied to this thread (/skills), persisted per thread. */
  activeSkill: ActiveSkill | null = null;
  /** Deterministic crash-recovery context injected at the tail on resume. */
  recoveryContext = "";
  /** Persistent task-memory tail context (fresh traces, notebook, scoped lessons). */
  taskMemoryContext = "";
  fileChanges: FileChangeRecord[] = [];
  totalUsage: TurnUsage = { inputTokens: 0, outputTokens: 0, totalTokens: 0 };
  lastTurn = 0;
  maxSteps = 60;
  circuitState: CircuitState = { ...DEFAULT_CIRCUIT_STATE };
  /** Normalized absolute paths the agent has read in full this session (read-before-edit). */
  readonly readTracker = new Set<string>();
  /** 1-based inclusive line ranges read from files that were only read partially. */
  private readonly partialReads = new Map<string, Array<[number, number]>>();
  /** Frozen verification specification and content-hash-bound pass ledger. */
  verification = new VerificationFreezeController();

  push(msg: Msg): void {
    this.messages.push(msg);
  }

  /** Marks the whole file as read (full read). */
  markRead(absPath: string): void {
    this.readTracker.add(absPath);
    this.partialReads.delete(absPath);
  }

  /**
   * Marks only the [startLine, endLine] (1-based, inclusive) slice of the file
   * as read. `hasRead` stays false, so whole-file operations still require a
   * full read; range edits use `hasReadRange`.
   */
  markPartialRead(
    absPath: string,
    startLine: number,
    endLine: number,
  ): void {
    if (endLine < startLine) return;
    const ranges = this.partialReads.get(absPath) ?? [];
    ranges.push([startLine, endLine]);
    this.partialReads.set(absPath, ranges);
  }

  hasRead(absPath: string): boolean {
    return this.readTracker.has(absPath);
  }

  /**
   * True when the file was read in full, or every line in
   * [startLine, endLine] (1-based, inclusive) falls inside a read range.
   */
  hasReadRange(absPath: string, startLine: number, endLine: number): boolean {
    if (this.readTracker.has(absPath)) return true;
    const ranges = this.partialReads.get(absPath);
    if (!ranges) return false;
    const start = Math.min(startLine, endLine);
    const end = Math.max(startLine, endLine);
    return ranges.some(([from, to]) => from <= start && to >= end);
  }

  setScratchpad(content: string): void {
    this.scratchpad = content;
    this.scratchpadUpdatedAt = new Date().toISOString();
  }

  setRuntime(patch: Partial<RuntimeContext>): void {
    this.runtime = { ...this.runtime, ...patch };
  }

  setProjectMemory(content: string): void {
    this.projectMemory = typeof content === "string" ? content : "";
  }

  setGlobalMemory(content: string): void {
    this.globalMemory = typeof content === "string" ? content : "";
  }

  setMemoryTopics(
    projectTopics: readonly { topic: string; chars: number; lines: number; updatedAt: string }[],
    globalTopics: readonly { topic: string; chars: number; lines: number; updatedAt: string }[] = [],
  ): void {
    this.projectMemoryTopics = projectTopics.map((t) => ({ ...t }));
    this.globalMemoryTopics = globalTopics.map((t) => ({ ...t }));
  }

  setProjectRules(content: string): void {
    this.projectRules = typeof content === "string" ? content : "";
  }

  /** Registers / replaces the extra read-only directories (/add-dir). */
  setExtraDirs(dirs: readonly string[]): string[] {
    this.extraDirs = dirs.map((d) => path.resolve(d));
    return [...this.extraDirs];
  }

  /** Applies a skill to this thread (replaces any previous one). */
  setActiveSkill(skill: ActiveSkill | null): void {
    this.activeSkill = skill ? { name: skill.name, content: skill.content } : null;
  }

  /** Attaches or clears deterministic crash-recovery context for tail injection. */
  setRecoveryContext(content: string): void {
    this.recoveryContext = typeof content === "string" ? content : "";
  }

  /** Attaches or clears persistent task-memory context for tail injection. */
  setTaskMemoryContext(content: string): void {
    this.taskMemoryContext = typeof content === "string" ? content : "";
  }

  /**
   * /clear semantics: wipe the conversation history and token aggregates while
   * keeping settings-independent state (scratchpad, GOAL, staged file changes,
   * workspace runtime). Workspace and persistent memory live outside the
   * session and are untouched by construction.
   */
  clearConversation(): void {
    this.messages = [];
    this.totalUsage = { inputTokens: 0, outputTokens: 0, totalTokens: 0 };
    this.lastTurn = 0;
    this.circuitState = { ...DEFAULT_CIRCUIT_STATE };
    this.readTracker.clear();
    // Partial-read authorization is conversation-scoped: without this, a
    // stale range map would keep authorizing edits for files never read in
    // the fresh conversation.
    this.partialReads.clear();
    this.recoveryContext = "";
    this.taskMemoryContext = "";
    this.verification.resetForClear();
  }

  /** Deep copy for /fork: a genuinely independent thread state. */
  clone(): Session {
    const next = new Session();
    next.messages = this.messages.map((m) => structuredClone(m));
    next.scratchpad = this.scratchpad;
    next.scratchpadUpdatedAt = this.scratchpadUpdatedAt;
    next.runtime = { ...this.runtime };
    next.goal = normalizeGoalState({
      ...this.goal,
      tasks: this.goal.tasks.map((t) => ({ ...t })),
      progress: { ...this.goal.progress },
    });
    next.projectMemory = this.projectMemory;
    next.globalMemory = this.globalMemory;
    next.projectMemoryTopics = this.projectMemoryTopics.map((t) => ({ ...t }));
    next.globalMemoryTopics = this.globalMemoryTopics.map((t) => ({ ...t }));
    next.projectRules = this.projectRules;
    next.extraDirs = [...this.extraDirs];
    next.activeSkill = this.activeSkill ? { ...this.activeSkill } : null;
    next.recoveryContext = this.recoveryContext;
    next.taskMemoryContext = this.taskMemoryContext;
    next.fileChanges = this.fileChanges.map((f) => ({ ...f }));
    next.totalUsage = { ...this.totalUsage };
    next.lastTurn = this.lastTurn;
    next.maxSteps = this.maxSteps;
    next.circuitState = { ...this.circuitState };
    // Preserve read-before-edit knowledge so a fork may edit already-read files.
    for (const absPath of this.readTracker) {
      next.readTracker.add(absPath);
    }
    // Deep-copy partial-read ranges so a forked session preserves the exact
    // partial-read authorization state (fresh arrays, never shared mutations).
    for (const [absPath, ranges] of this.partialReads) {
      next.partialReads.set(
        absPath,
        ranges.map(([from, to]) => [from, to] as [number, number]),
      );
    }
    next.verification = this.verification.clone();
    return next;
  }

  /**
   * Applies a goal patch from either side of the system (agent tool or human
   * API). When a full `tasks` array replacement is included, it is applied
   * BEFORE `applyGoalPatch` runs the completion guard so setting `status:"done"`
   * alongside open tasks cannot bypass the guard.
   */
  setGoalState(patch: AgentGoalPatch | Partial<GoalState>): {
    state: GoalState;
    warnings: string[];
  } {
    const tasks = (patch as Partial<GoalState>).tasks;
    const base = Array.isArray(tasks)
      ? normalizeGoalState({ ...this.goal, tasks })
      : this.goal;
    const result = applyGoalPatch(base, patch as AgentGoalPatch);
    this.goal = result.state;
    return { state: this.goal, warnings: result.warnings };
  }

  getGoalStatus(): GoalStatus {
    return this.goal.status;
  }

  recordFileChange(change: FileChangeRecord): void {
    this.fileChanges.push(change);
  }

  addUsage(delta: TurnUsage): TurnUsage {
    const safeAcc = sanitizeTurnUsage(this.totalUsage);
    const safeDelta = sanitizeTurnUsage(delta);
    this.totalUsage = {
      inputTokens: safeAcc.inputTokens + safeDelta.inputTokens,
      outputTokens: safeAcc.outputTokens + safeDelta.outputTokens,
      totalTokens: safeAcc.totalTokens + safeDelta.totalTokens,
      cachedInputTokens:
        (safeAcc.cachedInputTokens ?? 0) + (safeDelta.cachedInputTokens ?? 0),
    };
    return this.totalUsage;
  }

  setTurnStatus(turn: number, maxSteps: number): void {
    this.lastTurn = turn;
    this.maxSteps = maxSteps;
  }

  setCircuitState(state: CircuitState): void {
    this.circuitState = state;
  }

  /**
   * Replaces older messages with a single structured handoff summary while
   * keeping the most recent `keepRecentTurns` turns intact and preserving
   * scratchpad / fileChanges / usage metadata.
   */
  compact(summary: string, keepRecentTurns = 2): void {
    const splitIndex = findRecentTurnsSplitIndex(this.messages, keepRecentTurns);
    const recent = this.messages.slice(splitIndex);
    const summaryMsg: Msg = {
      role: "user",
      content: [
        "[COMPACTED CONVERSATION SUMMARY]",
        "以下はこれまでの会話履歴を自動圧縮した引き継ぎ要約です。この文脈を引き継いで作業を継続してください。",
        "",
        summary.trim(),
      ].join("\n"),
    };
    this.messages = [summaryMsg, ...recent];
  }

  clear(): void {
    this.messages = [];
    this.scratchpad = "";
    this.scratchpadUpdatedAt = null;
    this.runtime = {};
    this.goal = defaultGoalState();
    this.projectMemory = "";
    this.globalMemory = "";
    this.projectMemoryTopics = [];
    this.globalMemoryTopics = [];
    this.projectRules = "";
    this.extraDirs = [];
    this.activeSkill = null;
    this.fileChanges = [];
    this.totalUsage = { inputTokens: 0, outputTokens: 0, totalTokens: 0 };
    this.lastTurn = 0;
    this.circuitState = { ...DEFAULT_CIRCUIT_STATE };
    this.readTracker.clear();
    this.partialReads.clear();
    this.recoveryContext = "";
    this.taskMemoryContext = "";
    this.verification.resetForClear();
  }

  getInspectorSnapshot(fallbackMaxSteps: number): InspectorSnapshot {
    return {
      scratchpad: this.scratchpad,
      scratchpadUpdatedAt: this.scratchpadUpdatedAt,
      fileChanges: [...this.fileChanges],
      totalUsage: { ...this.totalUsage },
      lastTurn: this.lastTurn,
      maxSteps: this.lastTurn > 0 ? this.maxSteps : fallbackMaxSteps,
      circuitState: { ...this.circuitState },
      goal: normalizeGoalState({
        ...this.goal,
        tasks: this.goal.tasks.map((t) => ({ ...t })),
        progress: { ...this.goal.progress },
      }),
      extraDirs: [...this.extraDirs],
      activeSkillName: this.activeSkill?.name ?? null,
    };
  }

  renderForUi(): RenderedMessage[] {
    return this.messages.map((m) => {
      switch (m.role) {
        case "system":
          return { role: "system", content: m.content };
        case "user":
          return {
            role: "user",
            content: m.content,
            ...(m.images && m.images.length > 0 ? { images: m.images } : {}),
          };
        case "assistant":
          return {
            role: "assistant",
            content: m.content ?? "",
            calls: m.calls.map((c) => ({ name: c.name, args: c.arguments })),
          };
        case "tool":
          return { role: "tool", name: m.name, output: m.output };
      }
    });
  }
}
