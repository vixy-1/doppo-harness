import crypto from "node:crypto";
import type { BashApprovalDecision, BashApprovalRequest } from "../tools/registry.js";
import type { Msg } from "./types.js";

/**
 * Deterministic canonical JSON serialization for cryptographic binding of tool
 * launch approval tokens to exact `(toolName, parsedArgs)`.
 */
function canonicalizeValue(value: unknown, depth = 0): unknown {
  if (depth > 32 || value === null || typeof value !== "object") {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item, depth + 1));
  }
  const sorted: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>).sort()) {
    const v = (value as Record<string, unknown>)[key];
    if (v !== undefined) {
      sorted[key] = canonicalizeValue(v, depth + 1);
    }
  }
  return sorted;
}

export function computeToolArgsHash(toolName: string, parsedArgs: unknown): string {
  const payload = JSON.stringify({
    toolName,
    args: canonicalizeValue(parsedArgs),
  });
  return crypto.createHash("sha256").update(payload, "utf8").digest("hex");
}

/** Never persist raw approval tokens to journals/logs — only their SHA-256 digest. */
export function hashApprovalToken(rawToken: string): string {
  return crypto.createHash("sha256").update(rawToken, "utf8").digest("hex");
}

export interface AsyncSafetyJournalSink {
  recordEpochAdvanced(params: {
    epoch: number;
    turn: number;
    reason: string;
  }): void;
  recordApprovalTokenIssued(params: {
    epoch: number;
    turn: number;
    callId: string;
    toolName: string;
    tokenDigest: string;
    argsHash: string;
  }): void;
  recordApprovalTokenConsumed(params: {
    epoch: number;
    turn: number;
    callId: string;
    toolName: string;
    tokenDigest: string;
  }): void;
  recordApprovalTokenRevoked(params: {
    epoch: number;
    reason: string;
    tokenDigests: string[];
  }): void;
}

export interface ToolApprovalToken {
  readonly token: string;
  readonly tokenDigest: string;
  readonly epoch: number;
  readonly turn: number;
  readonly callId: string;
  readonly toolName: string;
  readonly argsHash: string;
  readonly issuedAt: string;
}

export type ApprovalTokenIssueResult =
  | { ok: true; approval: ToolApprovalToken }
  | { ok: false; code: "stale_epoch_or_cancelled"; detail: string };

export type ApprovalTokenConsumeErrorCode =
  | "stale_epoch_or_cancelled"
  | "token_unknown"
  | "token_already_used"
  | "token_revoked"
  | "token_revoked_on_recovery"
  | "token_binding_mismatch";

export type ApprovalTokenConsumeResult =
  | { ok: true; tokenDigest: string; epoch: number }
  | { ok: false; code: ApprovalTokenConsumeErrorCode; detail: string };

interface StoredTokenRecord {
  readonly tokenDigest: string;
  readonly epoch: number;
  readonly turn: number;
  readonly callId: string;
  readonly toolName: string;
  readonly argsHash: string;
  status: "issued" | "consumed" | "revoked";
}

export interface AsyncSafetyRecoveryInput {
  readonly nextSafeEpoch: number;
  readonly revokedOnRecoveryTokenDigests: readonly string[];
  readonly consumedTokenDigests: readonly string[];
}

export interface AsyncSafetyControllerOptions {
  readonly initialEpoch?: number;
  readonly abortSignal?: AbortSignal;
  readonly journal?: AsyncSafetyJournalSink;
  readonly revokedTokenDigests?: readonly string[];
}

/**
 * Enforces two core async-safety invariants per run (vHarness contract):
 * 1. Monotonic turn `epoch` that immediately advances on cancellation or resend,
 *    invalidating all callbacks, approvals, and late results from prior epochs.
 * 2. Single-use cryptographic approval tokens required before launching any
 *    tool call; tokens cannot be reused, are revoked on cancellation/resend,
 *    and are persisted as digests in the run journal so crash recovery never
 *    revives pre-crash approvals.
 */
export class AsyncSafetyController {
  private epoch: number;
  private currentTurn = 0;
  private cancelled = false;
  private cancelReason: string | null = null;
  private droppedCallbacksCount = 0;
  private readonly tokensByDigest = new Map<string, StoredTokenRecord>();
  private readonly permanentlyRevokedDigests = new Set<string>();
  private readonly journal: AsyncSafetyJournalSink | undefined;
  private readonly abortSignal: AbortSignal | undefined;
  private readonly onAbortListener: (() => void) | undefined;

  constructor(options: AsyncSafetyControllerOptions = {}) {
    const startEpoch =
      options.initialEpoch !== undefined && Number.isInteger(options.initialEpoch) && options.initialEpoch >= 0
        ? options.initialEpoch
        : 0;
    this.epoch = startEpoch;
    this.journal = options.journal;
    this.abortSignal = options.abortSignal;

    for (const digest of options.revokedTokenDigests ?? []) {
      if (digest.trim().length > 0) {
        this.permanentlyRevokedDigests.add(digest.trim());
      }
    }

    if (this.abortSignal) {
      if (this.abortSignal.aborted) {
        this.cancel("abort_signal_pre_aborted");
      } else {
        this.onAbortListener = () => {
          this.cancel("abort_signal");
        };
        this.abortSignal.addEventListener("abort", this.onAbortListener, {
          once: true,
        });
      }
    }
  }

  /**
   * Builds a fresh controller after crash recovery: starts on a strictly higher
   * epoch than any recorded pre-crash epoch and permanently blacklists every
   * pre-crash issued/consumed approval token digest so old approvals can never
   * revive.
   */
  static fromRecoveryReport(
    report: AsyncSafetyRecoveryInput,
    options: Omit<
      AsyncSafetyControllerOptions,
      "initialEpoch" | "revokedTokenDigests"
    > = {},
  ): AsyncSafetyController {
    return new AsyncSafetyController({
      ...options,
      initialEpoch: Math.max(1, report.nextSafeEpoch),
      revokedTokenDigests: [
        ...report.revokedOnRecoveryTokenDigests,
        ...report.consumedTokenDigests,
      ],
    });
  }

  getEpoch(): number {
    return this.epoch;
  }

  isCancelled(): boolean {
    return this.cancelled;
  }

  getCancelReason(): string | null {
    return this.cancelReason;
  }

  getDroppedCallbacksCount(): number {
    return this.droppedCallbacksCount;
  }

  /** True ONLY when `capturedEpoch` matches the live epoch and run is not cancelled. */
  isEpochActive(capturedEpoch: number): boolean {
    return !this.cancelled && capturedEpoch === this.epoch;
  }

  /**
   * Advances `epoch` monotonically for a new turn / resend and revokes any
   * unconsumed approval tokens left over from earlier epochs.
   */
  beginTurn(turn: number, reason = "turn_start"): number {
    if (this.cancelled) {
      return this.epoch;
    }
    this.currentTurn = turn;
    this.epoch += 1;
    this.revokeAllIssuedTokens(`epoch_${this.epoch}_${reason}`);
    this.journal?.recordEpochAdvanced({
      epoch: this.epoch,
      turn,
      reason,
    });
    return this.epoch;
  }

  /**
   * Advances `epoch` monotonically on cancellation, marks the controller
   * cancelled, and immediately revokes all outstanding approval tokens.
   */
  cancel(reason = "cancelled"): number {
    if (this.cancelled) {
      return this.epoch;
    }
    this.cancelled = true;
    this.cancelReason = reason;
    this.epoch += 1;
    this.revokeAllIssuedTokens(`cancelled:${reason}`);
    this.journal?.recordEpochAdvanced({
      epoch: this.epoch,
      turn: this.currentTurn,
      reason: `cancelled:${reason}`,
    });
    return this.epoch;
  }

  private revokeAllIssuedTokens(reason: string): void {
    const revokedDigests: string[] = [];
    for (const rec of this.tokensByDigest.values()) {
      if (rec.status === "issued") {
        rec.status = "revoked";
        revokedDigests.push(rec.tokenDigest);
      }
    }
    if (revokedDigests.length > 0) {
      this.journal?.recordApprovalTokenRevoked({
        epoch: this.epoch,
        reason,
        tokenDigests: revokedDigests,
      });
    }
  }

  /**
   * Wraps an async/stream callback so invocations arriving after epoch advance
   * or cancellation are deterministically dropped.
   */
  guardCallback<TArgs extends unknown[]>(
    capturedEpoch: number,
    callback: (...args: TArgs) => void,
  ): (...args: TArgs) => boolean {
    return (...args: TArgs): boolean => {
      if (!this.isEpochActive(capturedEpoch)) {
        this.droppedCallbacksCount += 1;
        return false;
      }
      callback(...args);
      return true;
    };
  }

  /**
   * Wraps an interactive approval handler so approvals requested in an old
   * epoch — or settling AFTER cancellation/epoch advance — fail closed as
   * denied (`stale_epoch_cancelled`).
   */
  wrapApprovalHandler(
    getCapturedEpoch: () => number,
    handler: (req: BashApprovalRequest) => Promise<BashApprovalDecision>,
  ): (req: BashApprovalRequest) => Promise<BashApprovalDecision> {
    return async (req: BashApprovalRequest): Promise<BashApprovalDecision> => {
      const capturedEpoch = getCapturedEpoch();
      if (!this.isEpochActive(capturedEpoch)) {
        this.droppedCallbacksCount += 1;
        return {
          approved: false,
          reason: `stale_epoch_cancelled (captured=${capturedEpoch}, current=${this.epoch})`,
        };
      }
      const decision = await handler(req);
      if (!this.isEpochActive(capturedEpoch)) {
        this.droppedCallbacksCount += 1;
        return {
          approved: false,
          reason: `stale_epoch_cancelled (captured=${capturedEpoch}, current=${this.epoch})`,
        };
      }
      return decision;
    };
  }

  /**
   * Issues a single-use approval token bound to `(turn, epoch, callId, toolName, argsHash)`.
   * Refuses fail-closed if the epoch is stale or the run has been cancelled.
   */
  issueToolApprovalToken(params: {
    turn: number;
    epoch: number;
    callId: string;
    toolName: string;
    parsedArgs: unknown;
  }): ApprovalTokenIssueResult {
    if (!this.isEpochActive(params.epoch)) {
      return {
        ok: false,
        code: "stale_epoch_or_cancelled",
        detail: `cannot issue tool approval token for stale/cancelled epoch (requested=${params.epoch}, current=${this.epoch}, cancelled=${this.cancelled})`,
      };
    }

    const token = crypto.randomBytes(16).toString("hex");
    const tokenDigest = hashApprovalToken(token);
    const argsHash = computeToolArgsHash(params.toolName, params.parsedArgs);
    const record: StoredTokenRecord = {
      tokenDigest,
      epoch: params.epoch,
      turn: params.turn,
      callId: params.callId,
      toolName: params.toolName,
      argsHash,
      status: "issued",
    };
    this.tokensByDigest.set(tokenDigest, record);
    this.journal?.recordApprovalTokenIssued({
      epoch: params.epoch,
      turn: params.turn,
      callId: params.callId,
      toolName: params.toolName,
      tokenDigest,
      argsHash,
    });

    return {
      ok: true,
      approval: {
        token,
        tokenDigest,
        epoch: params.epoch,
        turn: params.turn,
        callId: params.callId,
        toolName: params.toolName,
        argsHash,
        issuedAt: new Date().toISOString(),
      },
    };
  }

  /**
   * Atomically validates and consumes a single-use approval token before tool
   * launch. Rejects reuse, revoked tokens, pre-crash recovered digests, stale
   * epochs, and mismatched tool/args bindings.
   */
  consumeToolApprovalToken(
    rawToken: string,
    expected: {
      turn: number;
      epoch: number;
      callId: string;
      toolName: string;
      parsedArgs: unknown;
    },
  ): ApprovalTokenConsumeResult {
    if (!this.isEpochActive(expected.epoch)) {
      return {
        ok: false,
        code: "stale_epoch_or_cancelled",
        detail: `refusing tool launch in stale/cancelled epoch (expected=${expected.epoch}, current=${this.epoch}, cancelled=${this.cancelled})`,
      };
    }

    const tokenDigest = hashApprovalToken(rawToken);
    if (this.permanentlyRevokedDigests.has(tokenDigest)) {
      return {
        ok: false,
        code: "token_revoked_on_recovery",
        detail: `approval token digest ${tokenDigest.slice(0, 12)} was revoked on crash recovery and cannot be revived`,
      };
    }

    const record = this.tokensByDigest.get(tokenDigest);
    if (!record) {
      return {
        ok: false,
        code: "token_unknown",
        detail: `unknown tool approval token (${tokenDigest.slice(0, 12)})`,
      };
    }
    if (record.status === "consumed") {
      return {
        ok: false,
        code: "token_already_used",
        detail: `single-use approval token (${tokenDigest.slice(0, 12)}) was already consumed and cannot be reused`,
      };
    }
    if (record.status === "revoked") {
      return {
        ok: false,
        code: "token_revoked",
        detail: `approval token (${tokenDigest.slice(0, 12)}) was revoked by cancellation or epoch advance`,
      };
    }
    if (record.epoch !== this.epoch || record.epoch !== expected.epoch) {
      return {
        ok: false,
        code: "stale_epoch_or_cancelled",
        detail: `approval token epoch (${record.epoch}) does not match active epoch (${this.epoch})`,
      };
    }

    const expectedArgsHash = computeToolArgsHash(
      expected.toolName,
      expected.parsedArgs,
    );
    if (
      record.turn !== expected.turn ||
      record.callId !== expected.callId ||
      record.toolName !== expected.toolName ||
      record.argsHash !== expectedArgsHash
    ) {
      return {
        ok: false,
        code: "token_binding_mismatch",
        detail: `approval token binding mismatch for tool ${expected.toolName} (callId=${expected.callId})`,
      };
    }

    // Consume atomically BEFORE tool execution launches.
    record.status = "consumed";
    this.journal?.recordApprovalTokenConsumed({
      epoch: record.epoch,
      turn: record.turn,
      callId: record.callId,
      toolName: record.toolName,
      tokenDigest: record.tokenDigest,
    });
    return { ok: true, tokenDigest: record.tokenDigest, epoch: record.epoch };
  }

  /**
   * Mints and atomically consumes a single-use approval token for an active
   * epoch right before launching a tool call. Fails closed if cancelled or
   * if the epoch has advanced.
   */
  authorizeToolLaunch(params: {
    turn: number;
    epoch: number;
    callId: string;
    toolName: string;
    parsedArgs: unknown;
  }): ApprovalTokenConsumeResult {
    const issued = this.issueToolApprovalToken(params);
    if (!issued.ok) return issued;
    return this.consumeToolApprovalToken(issued.approval.token, params);
  }

  dispose(): void {
    if (this.abortSignal && this.onAbortListener) {
      this.abortSignal.removeEventListener("abort", this.onAbortListener);
    }
  }
}

export type HistoryViolationKind =
  | "orphan_tool_result"
  | "duplicate_tool_call_id"
  | "duplicate_tool_result"
  | "tool_name_mismatch"
  | "missing_tool_result"
  | "dangling_tool_calls";

export interface HistoryCorrespondenceViolation {
  readonly kind: HistoryViolationKind;
  readonly messageIndex: number;
  readonly callId: string;
  readonly detail: string;
}

export type HistoryCorrespondenceResult =
  | { ok: true }
  | {
      ok: false;
      code: "history_correspondence_violation";
      violations: readonly HistoryCorrespondenceViolation[];
      summary: string;
    };

/**
 * Pure deterministic invariant check over conversation history enforcing strict
 * 1:1 correspondence between assistant `tool_call` blocks and immediately
 * following `tool` result messages:
 * - No orphan `tool` results without a preceding matching assistant `calls` block
 * - No duplicate `call.id` within an assistant message
 * - No duplicate `tool` results for the same `call.id`
 * - Matching `tool.name === call.name`
 * - No missing `tool` results before a subsequent `user` / `assistant` turn
 * - No dangling unclosed `tool_call` at the tail (unless `allowTrailingOpenCalls`)
 */
export function verifyToolCallResultHistory(
  messages: readonly Msg[],
  options: { allowTrailingOpenCalls?: boolean } = {},
): HistoryCorrespondenceResult {
  const violations: HistoryCorrespondenceViolation[] = [];
  let openCalls: Map<string, { name: string; assistantIndex: number }> | null =
    null;
  let seenResultsForOpenBlock = new Set<string>();

  const closeOpenBlock = (atIndex: number, trailing: boolean): void => {
    if (!openCalls) return;
    for (const [callId, info] of openCalls) {
      if (!seenResultsForOpenBlock.has(callId)) {
        violations.push({
          kind: trailing ? "dangling_tool_calls" : "missing_tool_result",
          messageIndex: atIndex,
          callId,
          detail: trailing
            ? `assistant message #${info.assistantIndex} has dangling tool_call ${callId} (${info.name}) with no tool result`
            : `assistant message #${info.assistantIndex} tool_call ${callId} (${info.name}) was missing its tool result before message #${atIndex}`,
        });
      }
    }
    openCalls = null;
    seenResultsForOpenBlock = new Set<string>();
  };

  for (let i = 0; i < messages.length; i++) {
    const msg = messages[i];
    if (!msg) continue;

    if (msg.role === "assistant") {
      closeOpenBlock(i, false);
      if (msg.calls.length > 0) {
        const block = new Map<string, { name: string; assistantIndex: number }>();
        for (const call of msg.calls) {
          if (block.has(call.id)) {
            violations.push({
              kind: "duplicate_tool_call_id",
              messageIndex: i,
              callId: call.id,
              detail: `assistant message #${i} declares duplicate tool_call id ${call.id}`,
            });
            continue;
          }
          block.set(call.id, { name: call.name, assistantIndex: i });
        }
        openCalls = block;
        seenResultsForOpenBlock = new Set<string>();
      }
      continue;
    }

    if (msg.role === "tool") {
      if (!openCalls) {
        violations.push({
          kind: "orphan_tool_result",
          messageIndex: i,
          callId: msg.id,
          detail: `tool result #${i} (id=${msg.id}, name=${msg.name}) has no preceding open assistant tool_call block`,
        });
        continue;
      }
      const expected = openCalls.get(msg.id);
      if (!expected) {
        violations.push({
          kind: "orphan_tool_result",
          messageIndex: i,
          callId: msg.id,
          detail: `tool result #${i} (id=${msg.id}, name=${msg.name}) does not match any call id in preceding assistant message`,
        });
        continue;
      }
      if (seenResultsForOpenBlock.has(msg.id)) {
        violations.push({
          kind: "duplicate_tool_result",
          messageIndex: i,
          callId: msg.id,
          detail: `duplicate tool result #${i} for call id ${msg.id}`,
        });
        continue;
      }
      if (expected.name !== msg.name) {
        violations.push({
          kind: "tool_name_mismatch",
          messageIndex: i,
          callId: msg.id,
          detail: `tool result #${i} name "${msg.name}" does not match assistant call name "${expected.name}" for id ${msg.id}`,
        });
      }
      seenResultsForOpenBlock.add(msg.id);
      if (seenResultsForOpenBlock.size === openCalls.size) {
        openCalls = null;
        seenResultsForOpenBlock = new Set<string>();
      }
      continue;
    }

    // `role === "user"`
    closeOpenBlock(i, false);
  }

  if (!options.allowTrailingOpenCalls) {
    closeOpenBlock(messages.length, true);
  }

  if (violations.length === 0) {
    return { ok: true };
  }
  const summary = `Async safety history invariant violation (${violations.length}): ${violations
    .slice(0, 5)
    .map((v) => `[${v.kind}] ${v.detail}`)
    .join("; ")}`;
  return {
    ok: false,
    code: "history_correspondence_violation",
    violations,
    summary,
  };
}
