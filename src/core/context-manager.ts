import { findRecentTurnsSplitIndex } from "./session.js";
import { sanitizeToolPairing } from "./message-integrity.js";
import { buildGoalContextBlock } from "./goal-store.js";
import {
  GLOBAL_MEMORY_INLINE_LIMIT,
  formatTopicIndex,
  summarizeMemory,
} from "./memory-store.js";
import {
  markEphemeralContextMessage,
  type ContextProvider,
  type Msg,
  type SessionState,
} from "./types.js";
import { estimateProviderMetadataChars } from "./provider-metadata.js";

export const DEFAULT_MAX_OUTPUT_CHARS = 16_000;

export const COMPACTION_RESUME_HEADING = "## 5. 再開手順";

export const COMPACTION_SYSTEM_PROMPT = [
  "あなたはコーディングエージェントのコンテキスト圧縮担当です。",
  "与えられた会話履歴を、次のターンから作業を漏れなく継続できる構造化Markdown要約へ圧縮してください。",
  "ツール呼び出しは一切行わず、以下の5見出しを必ず含めて簡潔かつ具体的に出力してください：",
  "## 1. ユーザーの目的・ゴール",
  "## 2. 完了した作業・変更済みファイル",
  "## 3. 重要な発見・前提条件・エラー経緯",
  "## 4. 次に実行すべきアクション",
  `${COMPACTION_RESUME_HEADING}`,
  "「## 5. 再開手順」には、圧縮直前までに完了した作業と、次に実行すべき具体的なアクション（使うツール名・対象パスを含む）を箇条書きで必ず引き継いでください。",
].join("\n");

export function estimateStringTokens(text: string): number {
  let tokens = 0;
  for (let i = 0; i < text.length; i++) {
    tokens += text.charCodeAt(i) > 0x7f ? 0.7 : 0.25;
  }
  return Math.ceil(tokens);
}

const IMAGE_TOKENS_ESTIMATE = 1_000;

/**
 * Fast, deterministic token estimator for mixed Japanese/code conversations.
 */
export function estimateTokens(
  messages: readonly Msg[],
  systemPrompt = "",
): number {
  return sumMessageTokens(messages, systemPrompt, estimateMessageTokens);
}

/** Reuses estimates across turns for messages that are immutable after insertion. */
export function createTokenEstimator(): (
  messages: readonly Msg[],
  systemPrompt: string,
) => number {
  const cache = new WeakMap<Msg, number>();
  const cachedEstimate = (message: Msg): number => {
    let tokens = cache.get(message);
    if (tokens === undefined) {
      tokens = estimateMessageTokens(message);
      cache.set(message, tokens);
    }
    return tokens;
  };
  return (messages, systemPrompt) => sumMessageTokens(messages, systemPrompt, cachedEstimate);
}

function sumMessageTokens(
  messages: readonly Msg[],
  systemPrompt: string,
  estimateMessage: (message: Msg) => number,
): number {
  let total = estimateStringTokens(systemPrompt);
  for (const m of messages) {
    total += estimateMessage(m);
  }
  return total;
}

function estimateMessageTokens(m: Msg): number {
  let total = 4; // per-message framing overhead
  switch (m.role) {
    case "system":
      total += estimateStringTokens(m.content);
      break;
    case "user":
      total += estimateStringTokens(m.content);
      if (m.images && m.images.length > 0) {
        total += m.images.length * IMAGE_TOKENS_ESTIMATE;
      }
      break;
    case "assistant":
      if (m.content) total += estimateStringTokens(m.content);
      if (m.reasoning) total += estimateStringTokens(m.reasoning);
      if (m.reasoningProviderMetadata) {
        total += Math.ceil(
          estimateProviderMetadataChars(m.reasoningProviderMetadata) / 4,
        );
      }
      for (const c of m.calls) {
        total += estimateStringTokens(c.name) + estimateStringTokens(c.arguments);
        if (c.providerMetadata) {
          total += Math.ceil(
            estimateProviderMetadataChars(c.providerMetadata) / 4,
          );
        }
      }
      break;
    case "tool":
      total += estimateStringTokens(m.name) + estimateStringTokens(m.output);
      if (m.images && m.images.length > 0) {
        total += m.images.length * IMAGE_TOKENS_ESTIMATE;
      }
      break;
  }
  return total;
}

/**
 * Splits history into older messages to summarize and recent turns to keep verbatim.
 */
export function splitMessagesForCompaction(
  messages: readonly Msg[],
  keepRecentTurns = 2,
): { older: Msg[]; recent: Msg[] } {
  const splitIdx = findRecentTurnsSplitIndex(messages, keepRecentTurns);
  return {
    older: messages.slice(0, splitIdx),
    recent: messages.slice(splitIdx),
  };
}

export interface PruneToolOutputsOptions {
  /** Number of recent turns to keep completely untouched (default 3). */
  keepRecentTurns?: number;
  /** Minimum char length before a tool output is eligible for pruning (default 2000). */
  minCharsToPrune?: number;
  /** Preview chars kept at the start of a pruned tool output (default 200). */
  headChars?: number;
}

const PRUNED_MARKER_PREFIX = "[pruned tool output:";

/**
 * Micro-Compaction: replaces bulky older `tool` outputs (and stale image
 * attachments) with compact placeholders while preserving the most recent
 * turns verbatim. Reduces context bloat and "lost in the middle" degradation
 * before a full LLM compaction becomes necessary.
 */
export function pruneOldToolOutputs(
  messages: readonly Msg[],
  opts: PruneToolOutputsOptions = {},
): { messages: Msg[]; prunedCount: number; savedChars: number } {
  const keepRecentTurns = Math.max(1, opts.keepRecentTurns ?? 3);
  const minCharsToPrune = Math.max(200, opts.minCharsToPrune ?? 2_000);
  const headChars = Math.max(40, opts.headChars ?? 200);

  const splitIdx = findRecentTurnsSplitIndex(messages, keepRecentTurns);
  if (splitIdx <= 0) {
    return { messages: [...messages], prunedCount: 0, savedChars: 0 };
  }

  let prunedCount = 0;
  let savedChars = 0;
  const out: Msg[] = messages.map((m, idx) => {
    if (idx >= splitIdx) return m;

    if (m.role === "tool") {
      const hasImages = Boolean(m.images && m.images.length > 0);
      const isBulky =
        m.output.length >= minCharsToPrune &&
        !m.output.startsWith(PRUNED_MARKER_PREFIX);
      if (!isBulky && !hasImages) return m;

      prunedCount += 1;
      let nextOutput = m.output;
      if (isBulky) {
        const lineCount = m.output.split("\n").length;
        const preview = Array.from(m.output).slice(0, headChars).join("").trimEnd();
        const compacted = `${PRUNED_MARKER_PREFIX} ${m.name} (${m.output.length} chars, ${lineCount} lines) — re-read if needed]\n${preview}…`;
        savedChars += Math.max(0, m.output.length - compacted.length);
        nextOutput = compacted;
      }
      if (hasImages) {
        savedChars += m.images!.reduce((sum, img) => sum + img.base64.length, 0);
      }
      return {
        role: "tool",
        id: m.id,
        name: m.name,
        output: nextOutput,
      };
    }

    if (m.role === "user" && m.images && m.images.length > 0) {
      prunedCount += 1;
      savedChars += m.images.reduce((sum, img) => sum + img.base64.length, 0);
      return { role: "user", content: m.content };
    }

    return m;
  });

  return { messages: out, prunedCount, savedChars };
}

/**
 * Formats older messages + current scratchpad into a pure-text compaction user prompt.
 */
export function buildCompactionUserPrompt(
  olderMessages: readonly Msg[],
  scratchpad: string,
): string {
  const lines: string[] = [
    "以下の会話履歴を、指定された5項目（## 1〜5）のMarkdown要約に圧縮してください。",
    "",
  ];

  if (scratchpad.trim()) {
    lines.push("[現在の Scratchpad]", scratchpad.trim(), "");
  }

  lines.push("[圧縮対象の会話履歴]");
  for (const m of olderMessages) {
    if (m.role === "user") {
      const { text } = truncateHeadTail(m.content, 2_000);
      const imgSuffix =
        m.images && m.images.length > 0
          ? ` [添付画像: ${m.images.map((img) => img.label || img.mediaType).join(", ")}]`
          : "";
      lines.push(`USER: ${text}${imgSuffix}`);
    } else if (m.role === "assistant") {
      const body = m.content ? truncateHeadTail(m.content, 2_000).text : "";
      const calls =
        m.calls.length > 0
          ? ` [calls: ${m.calls.map((c) => `${c.name}(${c.arguments.slice(0, 120)})`).join(", ")}]`
          : "";
      lines.push(`ASSISTANT: ${body}${calls}`);
    } else if (m.role === "tool") {
      const { text } = truncateHeadTail(m.output, 1_200);
      const imgSuffix =
        m.images && m.images.length > 0
          ? ` [添付画像: ${m.images.map((img) => img.label || img.mediaType).join(", ")}]`
          : "";
      lines.push(`TOOL (${m.name}): ${text}${imgSuffix}`);
    }
  }

  return lines.join("\n");
}

function countNewlines(chars: string[], from: number, to: number): number {
  let count = 0;
  for (let i = from; i < to; i++) {
    if (chars[i] === "\n") count += 1;
  }
  return count;
}

/**
 * Truncates long tool outputs preserving 60% head and 40% tail on codepoint
 * boundaries — and, whenever a budget window contains a newline, snaps both
 * cut points to line boundaries so a line-numbered `read_file` result never
 * ends (or resumes) mid-line. Text without usable newlines falls back to the
 * raw codepoint cut, matching the previous behavior.
 */
export function truncateHeadTail(
  text: string,
  maxChars = DEFAULT_MAX_OUTPUT_CHARS,
): { text: string; truncated: boolean } {
  // A zero/negative (or non-finite) limit has no room for any content; without
  // this guard the head/tail slices go negative and the "omitted" count can
  // exceed the original length, making the result grow instead of shrink.
  const limit = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 0;
  if (limit === 0) {
    return { text: "", truncated: text.length > 0 };
  }
  // Fast path: UTF-16 length is an upper bound on the codepoint count, so a
  // string under the limit needs no array allocation at all.
  if (text.length <= limit) {
    return { text, truncated: false };
  }
  const chars = Array.from(text);
  if (chars.length <= limit) {
    return { text, truncated: false };
  }
  const maxMarkerLength = ("\n…(" + chars.length + " 文字省略)…\n").length;
  let budget = limit - maxMarkerLength;
  while (budget > 1) {
    const headLen = Math.max(1, Math.floor(budget * 0.6));
    const tailLen = budget - headLen;

    // Snap to complete lines when the windows can retain content.
    let headEndIdx = headLen;
    for (let i = headLen - 1; i > 0; i--) {
      if (chars[i] === "\n") {
        headEndIdx = i;
        break;
      }
    }
    let tailStartIdx = chars.length - tailLen;
    for (let i = tailStartIdx; i < chars.length - 1; i++) {
      if (chars[i] === "\n") {
        tailStartIdx = i + 1;
        break;
      }
    }

    const omitted = tailStartIdx - headEndIdx;
    const lineCount = headEndIdx < headLen && tailStartIdx > chars.length - tailLen
      ? countNewlines(chars, headEndIdx, tailStartIdx) - 1
      : 0;
    const marker = lineCount > 0
      ? "\n…(" + omitted + " 文字 / " + lineCount + " 行省略)…\n"
      : "\n…(" + omitted + " 文字省略)…\n";
    const excess = chars.length - omitted + marker.length - limit;
    if (excess <= 0) {
      return {
        text: chars.slice(0, headEndIdx).join("") + marker + chars.slice(tailStartIdx).join(""),
        truncated: true,
      };
    }
    budget -= excess;
  }

  // Tiny limits cannot fit both a marker and content.
  const lastNewline = chars.lastIndexOf("\n", limit - 1);
  return { text: chars.slice(0, lastNewline > 0 ? lastNewline : limit).join(""), truncated: true };
}

export class ScratchpadContextProvider implements ContextProvider {
  readonly name = "scratchpad";
  provide(session: SessionState): string | null {
    const trimmed = session.scratchpad.trim();
    if (!trimmed) return null;
    return `<scratchpad>\n${trimmed}\n</scratchpad>`;
  }
}

/**
 * Injects ephemeral execution state (active workspace, current task) at the
 * message tail, mirroring the scratchpad. Keeping it out of the static system
 * prompt is what lets the prefix cache survive workspace/task changes.
 */
export class RuntimeContextProvider implements ContextProvider {
  readonly name = "runtime";

  provide(session: SessionState): string | null {
    const rt = session.runtime;
    if (!rt) return null;
    const lines: string[] = [];
    if (rt.workspaceMode) {
      lines.push(`- ワークスペースモード: ${rt.workspaceMode}`);
    }
    if (rt.workspacePath) {
      const label = rt.workspaceName ? `${rt.workspaceName} (${rt.workspacePath})` : rt.workspacePath;
      lines.push(`- ワークスペース: ${label}`);
    }
    if (rt.workspaceSourcePath) {
      lines.push(`- 反映先の元フォルダー: ${rt.workspaceSourcePath}`);
      lines.push("変更報告では作業フォルダーと元フォルダーを示し、元フォルダーへの反映は結果を確認できた場合にだけ報告してください。");
    }
    if (rt.task && rt.task.trim()) {
      const task = rt.task.trim().replace(/\s+/g, " ");
      const chars = Array.from(task);
      lines.push(
        `- 進行中タスク: ${chars.length <= 200 ? task : `${chars.slice(0, 199).join("")}…`}`,
      );
    }
    if (lines.length === 0) return null;
    return `<runtime>\n${lines.join("\n")}\n</runtime>`;
  }
}

/**
 * Injects the structured GOAL state (goal / verification contract / open tasks
 * / progress / auto-continue budget) at the message tail only — the same rule
 * as scratchpad/runtime. This is what keeps the static prefix byte-stable even
 * when the agent updates tasks mid-run.
 */
export class GoalContextProvider implements ContextProvider {
  readonly name = "goal";

  provide(session: SessionState): string | null {
    const goal = session.goal;
    if (!goal) return null;
    return buildGoalContextBlock(goal);
  }
}

/**
 * Injects the project persistent memory (MEMORY system) at the message tail:
 * the full body while it is short enough to inline, otherwise a compact
 * headings/size index that the agent can expand via `read_memory`. The body is
 * never folded into the static system prompt.
 */
export class MemoryContextProvider implements ContextProvider {
  readonly name = "memory";

  provide(session: SessionState): string | null {
    const blocks: string[] = [];

    const globalMemory = (session.globalMemory ?? "").trim();
    const globalTopics = session.globalMemoryTopics ?? [];
    if (globalMemory || globalTopics.length > 0) {
      const globalSummary = globalMemory
        ? summarizeMemory(globalMemory, GLOBAL_MEMORY_INLINE_LIMIT)
        : "";
      const isGlobalIndexed = Boolean(globalMemory && globalSummary !== globalMemory);
      const parts: string[] = [];
      if (globalSummary) parts.push(globalSummary);
      if (globalTopics.length > 0) {
        parts.push(`[topics (global)]\n${formatTopicIndex(globalTopics, "global")}`);
      }
      blocks.push(
        isGlobalIndexed
          ? `<global-memory index>\n${parts.join("\n\n")}\n</global-memory>`
          : `<global-memory>\n${parts.join("\n\n")}\n</global-memory>`,
      );
    }

    const memory = (session.projectMemory ?? "").trim();
    const projectTopics = session.projectMemoryTopics ?? [];
    if (memory || projectTopics.length > 0) {
      const index = memory ? summarizeMemory(memory) : "";
      const isIndexed = Boolean(memory && index !== memory);
      const parts: string[] = [];
      if (index) parts.push(index);
      if (projectTopics.length > 0) {
        parts.push(`[topics (project)]\n${formatTopicIndex(projectTopics, "project")}`);
      }
      blocks.push(
        isIndexed
          ? `<project-memory index>\n${parts.join("\n\n")}\n</project-memory>`
          : `<project-memory>\n${parts.join("\n\n")}\n</project-memory>`,
      );
    }

    return blocks.length > 0 ? blocks.join("\n\n") : null;
  }
}

/**
 * Injects repository-local instruction files (`AGENTS.md`, `CLAUDE.md`,
 * `.doppo/rules.md`, etc.) at the message tail only so switching workspaces
 * never invalidates the static system prompt prefix cache.
 */
export class ProjectRulesContextProvider implements ContextProvider {
  readonly name = "project-rules";

  provide(session: SessionState): string | null {
    const rules = (session.projectRules ?? "").trim();
    if (!rules) return null;
    return `<project-rules>\n${rules}\n</project-rules>`;
  }
}

/**
 * Injects the skill body applied via /skills (or read_skill) at the message
 * tail only. The static skill index in the system prompt is untouched — the
 * full SKILL.md body travels as ephemeral tail context, exactly like the
 * scratchpad, so the prefix cache stays byte-stable.
 */
export class SkillContextProvider implements ContextProvider {
  readonly name = "skill";

  provide(session: SessionState): string | null {
    const skill = session.activeSkill;
    if (!skill || !skill.content.trim()) return null;
    return `<active-skill name="${skill.name}">\n${skill.content.trim()}\n</active-skill>`;
  }
}

export interface ContextManagerOptions {
  maxOutputChars?: number;
  providers?: ContextProvider[];
}

/**
 * Builds the request prompt without mutating prior history, so the provider's
 * prefix cache stays warm across turns.
 *
 * 1. The stored, append-only history is copied.
 * 2. A structural sanitizer guarantees no `[assistant(tool_calls), user, tool]`
 *    order and closes any dangling tool calls.
 * 3. Dynamic context (scratchpad, environment) is appended at the absolute tail
 *    as an ephemeral message; it is never persisted.
 *
 * Context reduction happens elsewhere: immediate truncation at tool execution,
 * then bulk auto-compaction at the threshold (OpenCode "prefix-cache-safe" model).
 */
export class RecoveryContextProvider implements ContextProvider {
  readonly name = "journal-recovery";

  provide(session: SessionState): string | null {
    const content = session.recoveryContext?.trim();
    if (!content) return null;
    return content;
  }
}

export class TaskMemoryContextProvider implements ContextProvider {
  readonly name = "task-memory";

  provide(session: SessionState): string | null {
    const content = session.taskMemoryContext?.trim();
    if (!content) return null;
    return content;
  }
}

export class ContextManager {
  private readonly maxOutputChars: number;
  private readonly providers: ContextProvider[];

  constructor(opts: ContextManagerOptions = {}) {
    this.maxOutputChars = opts.maxOutputChars ?? DEFAULT_MAX_OUTPUT_CHARS;
    this.providers =
      opts.providers ??
      [
        new ScratchpadContextProvider(),
        new RuntimeContextProvider(),
        new GoalContextProvider(),
        new ProjectRulesContextProvider(),
        new MemoryContextProvider(),
        new SkillContextProvider(),
        new RecoveryContextProvider(),
        new TaskMemoryContextProvider(),
      ];
  }

  /**
   * Truncates a tool output to the manager default, or to a per-model override
   * (`maxCharsOverride`) when supplied. Omitting the override is fully
   * backward-compatible with the existing default.
   */
  truncateOutput(
    output: string,
    maxCharsOverride?: number,
  ): { text: string; truncated: boolean } {
    return truncateHeadTail(output, maxCharsOverride ?? this.maxOutputChars);
  }

  buildPrompt(
    systemPrompt: string,
    session: SessionState,
  ): { system: string; messages: Msg[] } {
    const { messages } = sanitizeToolPairing(session.messages);

    const injectedBlocks = this.providers
      .map((p) => p.provide(session))
      .filter((v): v is string => typeof v === "string" && v.trim().length > 0);

    if (injectedBlocks.length > 0 && messages.length > 0) {
      messages.push(
        markEphemeralContextMessage({
          role: "user",
          content: injectedBlocks.join("\n\n"),
        }),
      );
    }

    return {
      system: systemPrompt,
      messages,
    };
  }
}
