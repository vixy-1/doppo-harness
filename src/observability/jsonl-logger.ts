import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import {
  redactProviderSignaturesFromError,
  stripToolCallsForLog,
} from "../core/provider-metadata.js";
import type { ToolCall, TurnUsage } from "../core/types.js";

export type LogEntry = { subagentId?: string } & (
  | {
      type: "session_start";
      timestamp: string;
      model: string;
      endpointUrl: string;
      toolProtocol: string;
      maxSteps: number;
    }
  | {
      type: "turn";
      timestamp: string;
      turn: number;
      assistantText: string | null;
      toolCalls: ToolCall[];
      usage: TurnUsage;
      durationMs: number;
    }
  | {
      type: "tool";
      timestamp: string;
      turn: number;
      name: string;
      args: string;
      ok: boolean;
      durationMs: number;
      outputChars: number;
      truncated: boolean;
      error?: string;
    }
  | {
      type: "circuit_breaker";
      timestamp: string;
      turn: number;
      toolName: string;
      argsKey: string;
      consecutiveErrors: number;
    }
  | {
      type: "auditor_result";
      timestamp: string;
      turn: number;
      passed: boolean;
      verdict: "pass" | "fail" | "error";
      auditorTurns: number;
      retry: number;
      maxRetries: number;
      summary: string;
    }
  | {
      type: "compaction";
      timestamp: string;
      turn: number;
      beforeTokens: number;
      afterEstimatedTokens: number;
      summaryPreview: string;
    }
  | {
      type: "turn_recovery";
      timestamp: string;
      turn: number;
      attempt: number;
      maxAttempts: number;
      assistantText: string | null;
    }
  | {
      type: "protocol_fallback";
      timestamp: string;
      turn: number;
      reason: string;
    }
  | {
      type: "auto_continue";
      timestamp: string;
      turn: number;
      used: number;
      max: number;
      stopped_by_cap?: boolean;
    }
  | {
      type: "title_summary";
      timestamp: string;
      threadId: string;
      usage: TurnUsage;
      status: "ok" | "empty" | "aborted" | "error";
    }
  | {
      type: "decision_reuse";
      timestamp: string;
      turn: number;
      sourceTool: "edit_file" | "edit_range";
      targetTool: "bash";
      reused: boolean;
      command?: string;
      reason?: string;
      ok?: boolean;
      durationMs?: number;
    }
  | {
      type: "gate_decision";
      timestamp: string;
      turn: number;
      toolName: string;
      gate: string;
      state: "allow" | "deny" | "indeterminate";
      code?: string;
      reason?: string;
      error?: string;
    }
  | {
      type: "verification_freeze";
      timestamp: string;
      turn?: number;
      action:
        | "freeze"
        | "unfreeze"
        | "refreeze"
        | "unfreeze_denied"
        | "tamper_rejected"
        | "pass_recorded"
        | "pass_invalidated"
        | "completion_blocked"
        | "goal_contract_locked"
        | "goal_contract_tamper_rejected";
      actor: "harness" | "model";
      revision?: number;
      specHash?: string;
      command?: string;
      targets?: string[];
      reason?: string;
      detail?: string;
    }
  | {
      type: "behavioral_rubric";
      timestamp: string;
      turn?: number;
      id: string;
      title: string;
      scope: "project" | "global";
      topic: string;
      goal: string;
      appliesWhen: string;
      boundary: string;
      evidence: string;
      structural: string;
      guidance: string;
      selected: "structural" | "guidance" | "both";
      rationale: string;
      complete: boolean;
    }
  | {
      type: "session_end";
      timestamp: string;
      reason:
        | "completed"
        | "max_steps"
        | "stopped"
        | "audit_failed"
        | "circuit_breaker"
        | "error";
      totalTurns: number;
      totalUsage: TurnUsage;
      error?: string;
    }
);

export interface LogWriter {
  readonly filePath: string;
  write(entry: LogEntry): Promise<void>;
  forSubagent?(subagentId: string): LogWriter;
}

/**
 * Removes secrets from an endpoint URL before it is persisted: userinfo
 * (`user:pass@`), the entire query string (e.g. `?api_key=...`) plus the
 * fragment are dropped. Non-http(s) or unparseable strings fall back to a
 * conservative strip that also removes bare `userinfo@host` patterns without
 * a `//` separator.
 */
export function sanitizeEndpointUrl(raw: string): string {
  if (!raw) return raw;
  try {
    const url = new URL(raw);
    if (url.protocol === "http:" || url.protocol === "https:") {
      url.username = "";
      url.password = "";
      url.search = "";
      url.hash = "";
      return url.toString();
    }
  } catch {
    // fall through to the conservative strip below
  }
  return raw
    .replace(/\/\/[^/@]*@/g, "//")
    .replace(
      /[A-Za-z0-9+._~-]+(?::[A-Za-z0-9+._~!$&'()*+,;=%/-]+)?@(?=[A-Za-z0-9.-]+(?:[:/]|$))/g,
      "",
    )
    .replace(/[?#].*$/, "");
}

/**
 * A caller-supplied session id becomes part of a file name, so reduce it to a
 * safe token: strip path separators / traversal / control characters and cap its
 * length. An id that sanitizes to nothing falls back to the random suffix.
 */
function safeSessionId(sessionId?: string): string | undefined {
  if (!sessionId) return undefined;
  const cleaned = sessionId
    .replace(/[^A-Za-z0-9._-]/g, "")
    .replace(/^\.+/, "")
    .slice(0, 48);
  return cleaned || undefined;
}

function buildSessionFileName(sessionId?: string): string {
  const stamp = new Date()
    .toISOString()
    .replace(/[-:]/g, "")
    .replace(/\..+$/, "")
    .replace("T", "-");
  const suffix = safeSessionId(sessionId) ?? crypto.randomBytes(4).toString("hex");
  return `session-${stamp}-${suffix}.jsonl`;
}

/**
 * Appends structured per-turn, tool, and token-usage events as JSONL lines.
 */
export class JsonlLogger implements LogWriter {
  readonly filePath: string;
  private dirReady = false;
  private writeChain: Promise<void> = Promise.resolve();

  constructor(
    private readonly logsDir: string,
    sessionId?: string,
  ) {
    this.filePath = path.join(logsDir, buildSessionFileName(sessionId));
  }

  forSubagent(subagentId: string): LogWriter {
    return {
      filePath: this.filePath,
      write: (entry: LogEntry) => this.write({ ...entry, subagentId }),
    };
  }

  write(entry: LogEntry): Promise<void> {
    // Never persist endpoint credentials, query-string secrets, or opaque
    // provider thinking/tool-call signatures in JSONL logs.
    let safeEntry: LogEntry = entry;
    if (entry.type === "session_start") {
      safeEntry = {
        ...entry,
        endpointUrl: sanitizeEndpointUrl(entry.endpointUrl),
      };
    } else if (entry.type === "turn") {
      safeEntry = {
        ...entry,
        toolCalls: stripToolCallsForLog(entry.toolCalls),
      };
    } else if (entry.type === "tool" && entry.error !== undefined) {
      safeEntry = {
        ...entry,
        error: redactProviderSignaturesFromError(entry.error),
      };
    } else if (entry.type === "auditor_result") {
      safeEntry = {
        ...entry,
        summary: redactProviderSignaturesFromError(entry.summary),
      };
    } else if (entry.type === "session_end" && entry.error !== undefined) {
      safeEntry = {
        ...entry,
        error: redactProviderSignaturesFromError(entry.error),
      };
    } else if (entry.type === "gate_decision" && entry.error !== undefined) {
      safeEntry = {
        ...entry,
        error: redactProviderSignaturesFromError(entry.error),
      };
    }
    const next = this.writeChain.then(async () => {
      // Serialize inside the async chain so a serialization failure rejects
      // the returned Promise instead of throwing synchronously.
      const line = `${JSON.stringify(safeEntry)}\n`;
      if (!this.dirReady) {
        await fs.mkdir(this.logsDir, { recursive: true });
        this.dirReady = true;
      }
      try {
        // Session logs contain prompts and tool output: owner-only on POSIX.
        await fs.appendFile(this.filePath, line, {
          encoding: "utf8",
          mode: 0o600,
        });
      } catch (err) {
        // The logs directory may have been deleted after we cached its
        // existence; reset so the next write recreates it.
        if (
          typeof err === "object" &&
          err !== null &&
          typeof (err as Record<string, unknown>).code === "string" &&
          (err as Record<string, unknown>).code === "ENOENT"
        ) {
          this.dirReady = false;
        }
        throw err;
      }
    });
    // Keep the chain alive after a failure: a single rejected write must not
    // poison every subsequent write. The caller still sees the real rejection.
    this.writeChain = next.catch(() => undefined);
    return next;
  }
}
