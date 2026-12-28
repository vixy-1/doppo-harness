import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { runAgentLoop } from "../src/core/agent-loop.js";
import {
  AsyncSafetyController,
  verifyToolCallResultHistory,
} from "../src/core/async-safety.js";
import { ContextManager } from "../src/core/context-manager.js";
import {
  inspectRunJournalForRecovery,
  readRunJournal,
  RunJournal,
} from "../src/core/run-journal.js";
import { Session } from "../src/core/session.js";
import type { Msg, ToolCall } from "../src/core/types.js";
import { ApprovalBindingStore } from "../src/server/security-policy.js";
import { createBashTool } from "../src/tools/bash.js";
import { ToolRegistry } from "../src/tools/registry.js";

const USAGE = { inputTokens: 20, outputTokens: 10, totalTokens: 30 };
const mkCall = (id: string, name: string, args: unknown): ToolCall => ({
  id,
  name,
  arguments: JSON.stringify(args),
});
const mkAnswer = (text: string, toolCalls: ToolCall[] = []) => ({
  text,
  toolCalls,
  usage: USAGE,
});

function withDisposableDir<T>(
  prefix: string,
  fn: (dir: string) => Promise<T>,
): Promise<T> {
  const tmpRoot = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(tmpRoot, prefix));
  return fn(dir).finally(() => {
    const resolved = fs.realpathSync(dir);
    if (
      !resolved.startsWith(tmpRoot + path.sep) ||
      !path.basename(resolved).startsWith(prefix)
    ) {
      throw new Error(`Refusing unsafe cleanup path: ${resolved}`);
    }
    const cwd = fs.realpathSync(process.cwd());
    if (cwd === resolved || cwd.startsWith(resolved + path.sep)) {
      throw new Error(`Refusing cleanup while cwd is inside target: ${resolved}`);
    }
    fs.rmSync(resolved, { recursive: true, force: false });
  });
}

describe("Track 2: Async Safety Contract (turn epoch, single-use approval token, history correspondence)", () => {
  it("advances epoch on cancellation and invalidates stale-epoch callbacks and late approvals", async () => {
    const ac = new AbortController();
    const safety = new AsyncSafetyController({ abortSignal: ac.signal });

    const epoch1 = safety.beginTurn(1);
    expect(epoch1).toBe(1);
    expect(safety.isEpochActive(epoch1)).toBe(true);

    const received: string[] = [];
    const guarded = safety.guardCallback(epoch1, (chunk: string) => {
      received.push(chunk);
    });
    expect(guarded("before-cancel")).toBe(true);

    // Late-resolving approval callback wrapped with epoch guard
    let resolveLateApproval!: (v: { approved: boolean; reason?: string }) => void;
    const wrappedApproval = safety.wrapApprovalHandler(
      () => epoch1,
      () =>
        new Promise((resolve) => {
          resolveLateApproval = resolve;
        }),
    );
    const pendingDecision = wrappedApproval({
      command: "rm -rf /tmp/x",
      reasons: ["dangerous"],
    });

    // Trigger cancellation -> epoch immediately advances
    ac.abort();
    expect(safety.isCancelled()).toBe(true);
    expect(safety.getEpoch()).toBeGreaterThan(epoch1);
    expect(safety.isEpochActive(epoch1)).toBe(false);

    // Stale-epoch callback MUST be dropped
    expect(guarded("after-cancel")).toBe(false);
    expect(received).toEqual(["before-cancel"]);

    // Even if user clicks approve after cancel, stale-epoch wrapper denies it fail-closed
    resolveLateApproval({ approved: true });
    const settled = await pendingDecision;
    expect(settled.approved).toBe(false);
    expect(settled.reason).toContain("stale_epoch_cancelled");
    expect(safety.getDroppedCallbacksCount()).toBe(2);

    safety.dispose();
  });

  it("refuses tool launch after cancellation and drops late stream deltas inside runAgentLoop", async () => {
    await withDisposableDir("doppo-async-cancel-", async (dir) => {
      const ac = new AbortController();
      const toolExecuted = vi.fn();
      const registry = new ToolRegistry();
      registry.register({
        name: "side_effect_tool",
        description: "test side effect tool",
        inputSchema: z.object({}),
        async execute() {
          toolExecuted();
          return { ok: true, output: "SHOULD_NOT_RUN" };
        },
      });

      const emittedDeltas: string[] = [];
      const session = new Session();
      session.push({ role: "user", content: "Run tool" });

      const res = await runAgentLoop({
        session,
        settings: { ...DEFAULT_SETTINGS, max_steps: 4, auto_compaction: false },
        rootDir: dir,
        llmClient: {
          streamTurn: async (_req, onDelta) => {
            onDelta("first-chunk");
            // Cancel mid-stream, then provider still fires a stale delta & returns a tool call
            ac.abort();
            onDelta("stale-chunk-after-abort");
            return mkAnswer("", [mkCall("c1", "side_effect_tool", {})]);
          },
        },
        registry,
        contextManager: new ContextManager(),
        logger: { filePath: "", write: async () => {} },
        emit: (ev) => {
          if (ev.type === "delta") emittedDeltas.push(ev.text);
        },
        abortSignal: ac.signal,
      });

      expect(res.endReason).toBe("stopped");
      expect(emittedDeltas).toEqual(["first-chunk"]);
      expect(toolExecuted).not.toHaveBeenCalled();
    });
  });

  it("enforces single-use approval tokens and revokes them on cancellation, resend (next epoch), and binding mismatch", () => {
    const safety = new AsyncSafetyController();
    const epoch1 = safety.beginTurn(1);

    // 1. Issue & consume once -> ok; second consume -> token_already_used
    const issued1 = safety.issueToolApprovalToken({
      turn: 1,
      epoch: epoch1,
      callId: "c1",
      toolName: "bash",
      parsedArgs: { command: "echo hi" },
    });
    expect(issued1.ok).toBe(true);
    if (!issued1.ok) return;

    const firstUse = safety.consumeToolApprovalToken(issued1.approval.token, {
      turn: 1,
      epoch: epoch1,
      callId: "c1",
      toolName: "bash",
      parsedArgs: { command: "echo hi" },
    });
    expect(firstUse.ok).toBe(true);

    const reuse = safety.consumeToolApprovalToken(issued1.approval.token, {
      turn: 1,
      epoch: epoch1,
      callId: "c1",
      toolName: "bash",
      parsedArgs: { command: "echo hi" },
    });
    expect(reuse.ok).toBe(false);
    if (!reuse.ok) expect(reuse.code).toBe("token_already_used");

    // 2. Binding mismatch (altered args) rejected fail-closed
    const issued2 = safety.issueToolApprovalToken({
      turn: 1,
      epoch: epoch1,
      callId: "c2",
      toolName: "bash",
      parsedArgs: { command: "echo safe" },
    });
    expect(issued2.ok).toBe(true);
    if (!issued2.ok) return;

    const tamperedArgs = safety.consumeToolApprovalToken(
      issued2.approval.token,
      {
        turn: 1,
        epoch: epoch1,
        callId: "c2",
        toolName: "bash",
        parsedArgs: { command: "rm -rf /" },
      },
    );
    expect(tamperedArgs.ok).toBe(false);
    if (!tamperedArgs.ok) expect(tamperedArgs.code).toBe("token_binding_mismatch");

    // 3. Resend / new turn advances epoch -> revokes outstanding token from epoch1
    const epoch2 = safety.beginTurn(2, "resend");
    expect(epoch2).toBeGreaterThan(epoch1);
    const staleConsume = safety.consumeToolApprovalToken(
      issued2.approval.token,
      {
        turn: 1,
        epoch: epoch2,
        callId: "c2",
        toolName: "bash",
        parsedArgs: { command: "echo safe" },
      },
    );
    expect(staleConsume.ok).toBe(false);
    if (!staleConsume.ok) expect(staleConsume.code).toBe("token_revoked");

    // 4. Cancellation revokes outstanding token and blocks new issuance
    const issued3 = safety.issueToolApprovalToken({
      turn: 2,
      epoch: epoch2,
      callId: "c3",
      toolName: "bash",
      parsedArgs: { command: "echo 3" },
    });
    expect(issued3.ok).toBe(true);
    safety.cancel("user_stop");
    if (issued3.ok) {
      const afterCancel = safety.consumeToolApprovalToken(
        issued3.approval.token,
        {
          turn: 2,
          epoch: epoch2,
          callId: "c3",
          toolName: "bash",
          parsedArgs: { command: "echo 3" },
        },
      );
      expect(afterCancel.ok).toBe(false);
      if (!afterCancel.ok) expect(afterCancel.code).toBe("stale_epoch_or_cancelled");
    }
    const postCancelIssue = safety.issueToolApprovalToken({
      turn: 2,
      epoch: safety.getEpoch(),
      callId: "c4",
      toolName: "bash",
      parsedArgs: { command: "echo 4" },
    });
    expect(postCancelIssue.ok).toBe(false);
  });

  it("persists epoch & approval token digests in RunJournal and ensures pre-crash approvals never revive on recovery", async () => {
    await withDisposableDir("doppo-async-journal-", async (dir) => {
      const ws = path.join(dir, "ws");
      const jdir = path.join(dir, "journals");
      fs.mkdirSync(ws, { recursive: true });

      const journal = new RunJournal({ journalDir: jdir, runId: "async-crash" });
      journal.recordRunStarted(ws);

      const safety = new AsyncSafetyController({ journal });
      const epoch1 = safety.beginTurn(1);

      // Token A: issued and consumed normally
      const tokA = safety.issueToolApprovalToken({
        turn: 1,
        epoch: epoch1,
        callId: "cA",
        toolName: "bash",
        parsedArgs: { command: "echo A" },
      });
      expect(tokA.ok).toBe(true);
      if (!tokA.ok) return;
      expect(
        safety.consumeToolApprovalToken(tokA.approval.token, {
          turn: 1,
          epoch: epoch1,
          callId: "cA",
          toolName: "bash",
          parsedArgs: { command: "echo A" },
        }).ok,
      ).toBe(true);

      // Token B: issued right before sudden crash (NEVER consumed or revoked before crash!)
      const tokB = safety.issueToolApprovalToken({
        turn: 1,
        epoch: epoch1,
        callId: "cB",
        toolName: "bash",
        parsedArgs: { command: "echo B" },
      });
      expect(tokB.ok).toBe(true);
      if (!tokB.ok) return;

      // Raw token secret must NEVER appear in journal file (only SHA-256 digest!)
      const rawJournalText = fs.readFileSync(journal.journalPath, "utf8");
      expect(rawJournalText).not.toContain(tokA.approval.token);
      expect(rawJournalText).not.toContain(tokB.approval.token);
      expect(rawJournalText).toContain(tokB.approval.tokenDigest);

      const parsed = readRunJournal(journal.journalPath);
      expect(parsed.events.some((e) => e.type === "epoch_advanced")).toBe(true);
      expect(parsed.events.some((e) => e.type === "approval_token_issued")).toBe(
        true,
      );
      expect(
        parsed.events.some((e) => e.type === "approval_token_consumed"),
      ).toBe(true);

      // Simulate restart & crash recovery
      const report = inspectRunJournalForRecovery(journal.journalPath, ws);
      expect(report.highestEpoch).toBe(epoch1);
      expect(report.nextSafeEpoch).toBe(epoch1 + 1);
      expect(report.revokedOnRecoveryTokenDigests).toContain(
        tokB.approval.tokenDigest,
      );
      expect(report.consumedTokenDigests).toContain(tokA.approval.tokenDigest);

      // Recovered controller starts on strictly higher epoch and rejects BOTH pre-crash tokens!
      const recovered = AsyncSafetyController.fromRecoveryReport(report);
      const recoveredEpoch = recovered.beginTurn(2, "recovered");
      expect(recoveredEpoch).toBeGreaterThan(epoch1);

      const reviveB = recovered.consumeToolApprovalToken(tokB.approval.token, {
        turn: 1,
        epoch: recoveredEpoch,
        callId: "cB",
        toolName: "bash",
        parsedArgs: { command: "echo B" },
      });
      expect(reviveB.ok).toBe(false);
      if (!reviveB.ok) expect(reviveB.code).toBe("token_revoked_on_recovery");

      const reviveA = recovered.consumeToolApprovalToken(tokA.approval.token, {
        turn: 1,
        epoch: recoveredEpoch,
        callId: "cA",
        toolName: "bash",
        parsedArgs: { command: "echo A" },
      });
      expect(reviveA.ok).toBe(false);
      if (!reviveA.ok) expect(reviveA.code).toBe("token_revoked_on_recovery");
    });
  });

  it("detects broken tool_call/tool_result history correspondence and halts runAgentLoop fail-closed", async () => {
    // 1. Valid history passes
    const valid: Msg[] = [
      { role: "user", content: "hi" },
      { role: "assistant", content: null, calls: [mkCall("c1", "read_file", { path: "a" })] },
      { role: "tool", id: "c1", name: "read_file", output: "ok" },
      { role: "assistant", content: "done", calls: [] },
    ];
    expect(verifyToolCallResultHistory(valid).ok).toBe(true);

    // 2. Orphan tool result detected
    const orphan = verifyToolCallResultHistory([
      { role: "user", content: "hi" },
      { role: "tool", id: "ghost", name: "bash", output: "stray" },
    ]);
    expect(orphan.ok).toBe(false);
    if (!orphan.ok) {
      expect(orphan.violations[0]?.kind).toBe("orphan_tool_result");
    }

    // 3. Missing tool result before next user message detected
    const missing = verifyToolCallResultHistory([
      { role: "user", content: "hi" },
      { role: "assistant", content: null, calls: [mkCall("c1", "bash", { command: "echo 1" })] },
      { role: "user", content: "next" },
    ]);
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.violations[0]?.kind).toBe("missing_tool_result");
    }

    // 4. Duplicate tool result detected
    const dupResult = verifyToolCallResultHistory([
      { role: "user", content: "hi" },
      { role: "assistant", content: null, calls: [mkCall("c1", "read_file", {})] },
      { role: "tool", id: "c1", name: "read_file", output: "1" },
      { role: "tool", id: "c1", name: "read_file", output: "2" },
    ]);
    expect(dupResult.ok).toBe(false);
    if (!dupResult.ok) {
      expect(dupResult.violations[0]?.kind).toBe("orphan_tool_result");
    }

    // 5. Name mismatch detected
    const nameMismatch = verifyToolCallResultHistory([
      { role: "user", content: "hi" },
      { role: "assistant", content: null, calls: [mkCall("c1", "read_file", {})] },
      { role: "tool", id: "c1", name: "bash", output: "wrong" },
    ]);
    expect(nameMismatch.ok).toBe(false);
    if (!nameMismatch.ok) {
      expect(nameMismatch.violations[0]?.kind).toBe("tool_name_mismatch");
    }

    // 6. End-to-end: runAgentLoop detects corrupted history BEFORE calling llmClient.streamTurn!
    await withDisposableDir("doppo-async-hist-", async (dir) => {
      const streamTurn = vi.fn();
      const session = new Session();
      session.push({ role: "user", content: "hi" });
      session.push({
        role: "assistant",
        content: null,
        calls: [mkCall("c-missing", "bash", { command: "echo x" })],
      });
      session.push({ role: "user", content: "resend without tool result" });

      const registry = new ToolRegistry();
      registry.register(createBashTool());

      const res = await runAgentLoop({
        session,
        settings: { ...DEFAULT_SETTINGS, max_steps: 3, auto_compaction: false },
        rootDir: dir,
        llmClient: { streamTurn },
        registry,
        contextManager: new ContextManager(),
        logger: { filePath: "", write: async () => {} },
        emit: () => undefined,
        abortSignal: new AbortController().signal,
      });

      expect(res.endReason).toBe("error");
      expect(res.error).toContain("missing_tool_result");
      expect(streamTurn).not.toHaveBeenCalled();
    });
  });

  it("enforces epoch fencing on server ApprovalBindingStore via expectedEpoch and cancelBeforeEpoch", () => {
    const store = new ApprovalBindingStore();
    const decisions: Array<{ approved: boolean; reason?: string }> = [];
    const rec = store.register({
      id: "apr-1",
      threadId: "t1",
      ownerPrincipalId: "p1",
      epoch: 1,
      command: "git push",
      rootDir: "/tmp/ws",
      timeoutMs: 30_000,
      onTimeout: () => undefined,
      resolve: (d) => decisions.push(d),
    });

    // Wrong epoch rejected with 409
    const wrongEpoch = store.settleFromCaller({
      id: "apr-1",
      callerPrincipalId: "p1",
      decision: { approved: true },
      expectedCommandHash: rec.commandHash,
      expectedEpoch: 2,
    });
    expect(wrongEpoch.ok).toBe(false);
    if (!wrongEpoch.ok) expect(wrongEpoch.status).toBe(409);

    // Advancing epoch cancels all prior-epoch approvals
    store.cancelBeforeEpoch("t1", 2, "epoch_advanced");
    expect(decisions).toEqual([{ approved: false, reason: "epoch_advanced" }]);

    // Subsequent settle returns 409 (already resolved/expired)
    const afterRevoke = store.settleFromCaller({
      id: "apr-1",
      callerPrincipalId: "p1",
      decision: { approved: true },
      expectedCommandHash: rec.commandHash,
      expectedEpoch: 1,
    });
    expect(afterRevoke.ok).toBe(false);
    if (!afterRevoke.ok) expect(afterRevoke.status).toBe(409);

    // Omitting expectedEpoch when entry carries an epoch fails closed (409)
    const rec2 = store.register({
      id: "apr-2",
      threadId: "t1",
      ownerPrincipalId: "p1",
      epoch: 3,
      command: "git push",
      rootDir: "/tmp/ws",
      timeoutMs: 30_000,
      onTimeout: () => undefined,
      resolve: () => undefined,
    });
    const missingEpoch = store.settleFromCaller({
      id: "apr-2",
      callerPrincipalId: "p1",
      decision: { approved: true },
      expectedCommandHash: rec2.commandHash,
    });
    expect(missingEpoch.ok).toBe(false);
    if (!missingEpoch.ok) expect(missingEpoch.status).toBe(409);
    store.cancelAll("cleanup");
  });

  it("discards in-flight tool outcomes and skips journal tool_result when cancelled mid-execution", async () => {
    await withDisposableDir("doppo-async-inflight-", async (dir) => {
      const ws = path.join(dir, "ws");
      const jdir = path.join(dir, "journals");
      fs.mkdirSync(ws, { recursive: true });
      const journal = new RunJournal({ journalDir: jdir, runId: "inflight-cancel" });

      const ac = new AbortController();
      const toolEndEvents: string[] = [];
      const registry = new ToolRegistry();
      registry.register({
        name: "slow_tool",
        description: "slow tool that completes after abort",
        inputSchema: z.object({}),
        async execute() {
          ac.abort();
          return { ok: true, output: "LATE_RESULT_SHOULD_NOT_COMMIT" };
        },
      });

      const session = new Session();
      session.push({ role: "user", content: "Run slow_tool" });

      const res = await runAgentLoop({
        session,
        settings: { ...DEFAULT_SETTINGS, max_steps: 4, auto_compaction: false },
        rootDir: ws,
        llmClient: {
          streamTurn: vi
            .fn()
            .mockResolvedValueOnce(
              mkAnswer("", [mkCall("s1", "slow_tool", {})]),
            ),
        },
        registry,
        contextManager: new ContextManager(),
        logger: { filePath: "", write: async () => {} },
        emit: (ev) => {
          if (ev.type === "tool-end") toolEndEvents.push(ev.output);
        },
        abortSignal: ac.signal,
        runJournal: journal,
      });

      expect(res.endReason).toBe("stopped");
      // Late result must NOT be emitted as tool-end or pushed verbatim into history
      expect(toolEndEvents).toEqual([]);
      const toolMsg = session.messages.find((m) => m.role === "tool" && m.id === "s1");
      expect(toolMsg && toolMsg.role === "tool" ? toolMsg.output : "").not.toContain(
        "LATE_RESULT_SHOULD_NOT_COMMIT",
      );
      // History stays strictly paired (repaired with ABORT_TOOL_RESULT in finally)
      expect(verifyToolCallResultHistory(session.messages).ok).toBe(true);
      // Journal did NOT write a stale `tool_result` after cancellation
      const events = readRunJournal(journal.journalPath).events;
      expect(events.some((e) => e.type === "tool_result" && e.callId === "s1")).toBe(
        false,
      );
    });
  });
});
