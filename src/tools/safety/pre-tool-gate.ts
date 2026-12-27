import { z } from "zod";
import type { BashApprovalDecision, BashApprovalRequest } from "../registry.js";

export type GateState = "allow" | "deny" | "indeterminate";

export type GateDecision =
  | {
      state: "allow";
      gate: string;
      code?: string;
      reason?: string;
    }
  | {
      state: "deny";
      gate: string;
      code: string;
      reason: string;
    }
  | {
      state: "indeterminate";
      gate: string;
      code: string;
      reason: string;
      error?: string;
    };

export interface GateDecisionRecord {
  timestamp: string;
  toolName: string;
  gate: string;
  state: GateState;
  code?: string;
  reason?: string;
  error?: string;
}

export type OnGateDecisionFn = (record: GateDecisionRecord) => void;

export const BashApprovalModeSchema = z.enum(["always", "dangerous", "never"]);

export const BashApprovalDecisionSchema = z
  .object({
    approved: z.boolean(),
    reason: z.string().optional(),
    timedOut: z.boolean().optional(),
  })
  .strict();

export function isGateAllowed(decision: GateDecision): boolean {
  return decision.state === "allow";
}

export function extractErrnoCode(err: unknown): string | undefined {
  if (typeof err !== "object" || err === null) return undefined;
  const code = (err as { code?: unknown }).code;
  return typeof code === "string" ? code : undefined;
}

export function formatGateError(
  decision: Extract<GateDecision, { state: "deny" | "indeterminate" }>,
): string {
  const tag =
    decision.state === "indeterminate"
      ? `[gate:indeterminate:${decision.gate}:${decision.code}]`
      : `[gate:deny:${decision.gate}:${decision.code}]`;
  const errorSuffix =
    decision.state === "indeterminate" && decision.error
      ? ` (${decision.error})`
      : "";
  return `ERROR: ${tag} ${decision.reason}${errorSuffix}`;
}

export function recordGateDecision(
  onGateDecision: OnGateDecisionFn | undefined,
  toolName: string,
  decision: GateDecision,
): void {
  if (!onGateDecision) return;
  onGateDecision({
    timestamp: new Date().toISOString(),
    toolName,
    gate: decision.gate,
    state: decision.state,
    ...(decision.state !== "allow"
      ? { code: decision.code, reason: decision.reason }
      : {
          ...(decision.code !== undefined ? { code: decision.code } : {}),
          ...(decision.reason !== undefined ? { reason: decision.reason } : {}),
        }),
    ...(decision.state === "indeterminate" && decision.error !== undefined
      ? { error: decision.error }
      : {}),
  });
}

export interface BashApprovalGateContext {
  abortSignal: AbortSignal;
  requestBashApproval?: (
    req: BashApprovalRequest,
  ) => Promise<BashApprovalDecision>;
  onGateDecision?: OnGateDecisionFn;
}

/**
 * Evaluates an interactive bash approval request as a strict 3-value gate.
 * Only an explicit `{ approved: true }` (strict boolean) allows execution.
 * Missing handlers, thrown errors, timeouts, and malformed responses all
 * resolve to `indeterminate` (fail-closed) and are logged.
 */
export async function evaluateBashApprovalDecision(
  ctx: BashApprovalGateContext,
  toolName: string,
  command: string,
  reasons: string[],
): Promise<GateDecision> {
  if (!ctx.requestBashApproval) {
    const decision: GateDecision = {
      state: "indeterminate",
      gate: "bash_approval",
      code: "handler_missing",
      reason: "承認ハンドラが利用できないため実行を拒否しました。",
    };
    recordGateDecision(ctx.onGateDecision, toolName, decision);
    return decision;
  }

  let rawDecision: unknown;
  try {
    rawDecision = await ctx.requestBashApproval({ command, reasons });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const decision: GateDecision = {
      state: "indeterminate",
      gate: "bash_approval",
      code: "handler_error",
      reason: "承認ハンドラで例外が発生したため実行を拒否しました。",
      error: msg,
    };
    recordGateDecision(ctx.onGateDecision, toolName, decision);
    return decision;
  }

  if (ctx.abortSignal.aborted) {
    const decision: GateDecision = {
      state: "deny",
      gate: "bash_approval",
      code: "aborted",
      reason: "aborted by stop signal",
    };
    recordGateDecision(ctx.onGateDecision, toolName, decision);
    return decision;
  }

  const parsed = BashApprovalDecisionSchema.safeParse(rawDecision);
  if (!parsed.success) {
    const detail = parsed.error.issues
      .map((i) => `${i.path.join(".") || "root"}: ${i.message}`)
      .join("; ");
    const decision: GateDecision = {
      state: "indeterminate",
      gate: "bash_approval",
      code: "malformed_decision",
      reason: "承認応答の形式が不正なため実行を拒否しました。",
      error: detail,
    };
    recordGateDecision(ctx.onGateDecision, toolName, decision);
    return decision;
  }

  if (parsed.data.timedOut === true) {
    const decision: GateDecision = {
      state: "indeterminate",
      gate: "bash_approval",
      code: "approval_timeout",
      reason: "承認待ちがタイムアウトしました",
    };
    recordGateDecision(ctx.onGateDecision, toolName, decision);
    return decision;
  }

  if (!parsed.data.approved) {
    const decision: GateDecision = {
      state: "deny",
      gate: "bash_approval",
      code: "user_denied",
      reason: parsed.data.reason?.trim() || "ユーザーにより拒否されました",
    };
    recordGateDecision(ctx.onGateDecision, toolName, decision);
    return decision;
  }

  const allowDecision: GateDecision = {
    state: "allow",
    gate: "bash_approval",
    reason: parsed.data.reason?.trim() || "approved",
  };
  recordGateDecision(ctx.onGateDecision, toolName, allowDecision);
  return allowDecision;
}
