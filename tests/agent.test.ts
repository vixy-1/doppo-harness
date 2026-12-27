import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { DEFAULT_SETTINGS, resolveEffectiveApiKey } from "../src/config/settings.js";
import {
  runAgentLoop,
  shouldApplyMicroCompaction,
  type RunAgentLoopParams,
} from "../src/core/agent-loop.js";
import { AUDITOR_MAX_STEPS, runAuditor } from "../src/core/auditor.js";
import { CheckpointStore } from "../src/core/checkpoint-store.js";
import { COMPACTION_SYSTEM_PROMPT, ContextManager } from "../src/core/context-manager.js";
import { calculateUsageCost, lookupModelPricing } from "../src/core/cost-tracker.js";
import {
  consumeStreamParts,
  shouldReplayToolReasoning,
  toModelMessages,
  type LlmStreamPart,
} from "../src/core/llm-client.js";
import { ThreadStore } from "../src/core/thread-store.js";
import {
  adaptRegistryForModel,
  applyEditFormatToProfile,
  filterRegistryForEditFormat,
  getModelProfile,
  resolveEffectiveMaxTokens,
} from "../src/core/model-adapter.js";
import {
  classifyToolFailure,
  JsonlAdaptiveMetricsWriter,
  summarizeAdaptiveMetrics,
  type AdaptiveMetricEntry,
} from "../src/observability/adaptive-metrics.js";
import {
  buildBenchmarkRunResult,
  buildBenchmarkSuiteReport,
  calculateRequiredRuns,
  computePairedDifferenceCI,
  computePilotVariancePlan,
  computeSampleSd,
  computeSuitePassPowK,
  computeTaskPassPowK,
  computeTokenBreakdown,
  computeWelchDifferenceCI,
  evaluateBenchmarkGate,
  formatGateResultMarkdown,
  formatPilotPlanMarkdown,
  parseBenchmarkReport,
  redactEndpointForDisplay,
  resolveLiveBenchmarkSettings,
  studentTCritical,
  type BenchmarkRunResult,
  type BenchmarkSuiteReport,
  type BenchmarkTaskResult,
} from "../src/observability/bench-eval.js";
import { createAuditorRegistry, createDefaultRegistry } from "../src/tools/index.js";
import { createWorkerRegistry } from "../src/core/worker-subagent.js";
import { Session } from "../src/core/session.js";
import { runSubagent } from "../src/core/subagent.js";
import {
  isConclusiveAnswer,
  isEmptyTurn,
  isGreetingOrSmallTalkUserMessage,
  isUnfinishedTurn,
} from "../src/core/turn-recovery.js";
import type { HarnessEvent, ToolCall } from "../src/core/types.js";
import { createApplyPatchTool } from "../src/tools/apply-patch.js";
import { bashDescriptionForPlatform, createBashTool } from "../src/tools/bash.js";
import { createEditFileTool } from "../src/tools/edit-file.js";
import { createEditRangeTool } from "../src/tools/edit-range.js";
import { createReadFileTool } from "../src/tools/read-file.js";
import { sanitizeToolPairing } from "../src/core/message-integrity.js";
import { ToolRegistry } from "../src/tools/registry.js";

const usage = { inputTokens: 30, outputTokens: 5, totalTokens: 35, cachedInputTokens: 10 };
const call = (id: string, name: string, args: string): ToolCall => ({ id, name, arguments: args });
const answer = (text: string, toolCalls: ToolCall[] = []) => ({ text, toolCalls, usage });

function setup(overrides: Partial<RunAgentLoopParams> = {}) {
  const session = new Session();
  session.push({ role: "user", content: "Inspect and report." });
  const events: HarnessEvent[] = [];
  const run = () => runAgentLoop({
    session,
    rootDir: process.cwd(),
    settings: { ...DEFAULT_SETTINGS, max_steps: 8, auto_compaction: false },
    llmClient: { streamTurn: async () => answer("Inspection completed.") },
    registry: new ToolRegistry(),
    contextManager: new ContextManager(),
    logger: { filePath: "", write: async () => {} },
    emit: (event) => events.push(event),
    abortSignal: new AbortController().signal,
    ...overrides,
  });
  return { run, session, events };
}

describe("run lifecycle", () => {
  it("recovers from invalid tool arguments and coalesces a repeated read", async () => {
    const registry = new ToolRegistry();
    const execute = vi.fn(async () => ({ ok: true, output: "Verified contents" }));
    registry.register({
      name: "read_file", description: "Read a file",
      inputSchema: z.object({ path: z.string() }), execute,
    });
    const streamTurn = vi.fn()
      .mockResolvedValueOnce(answer("", [call("bad", "read_file", '{"path":12}')]))
      .mockResolvedValueOnce(answer("", [
        call("a", "read_file", '{"path":"notes.txt"}'),
        call("b", "read_file", '{ "path": "notes.txt" }'),
      ]))
      .mockResolvedValueOnce(answer("Inspection complete."));
    const { run, session, events } = setup({ registry, llmClient: { streamTurn } });

    expect((await run()).endReason).toBe("completed");
    expect(streamTurn).toHaveBeenCalledTimes(3);
    expect(execute).toHaveBeenCalledTimes(1);
    const tools = session.messages.filter((message) => message.role === "tool");
    expect(tools.map(({ id }) => id)).toEqual(["bad", "a", "b"]);
    expect(tools.map(({ output }) => output)).toEqual([
      expect.stringContaining("invalid arguments"),
      "Verified contents",
      expect.stringContaining("Deduplicated"),
    ]);
    expect(session.totalUsage).toEqual({ inputTokens: 90, outputTokens: 15, totalTokens: 105, cachedInputTokens: 30 });
    expect(events.at(-1)?.type).toBe("done");
  });

  it("bounds repeated tool failures and stores a result for every issued ID", async () => {
    const registry = new ToolRegistry();
    const execute = vi.fn(async () => ({ ok: false, output: "No such file." }));
    registry.register({ name: "read_file", description: "Read", inputSchema: z.object({}), execute });
    let id = 0;
    const { run, session, events } = setup({
      registry,
      llmClient: { streamTurn: async () => answer("", [call(String(++id), "read_file", "{}")]) },
    });
    expect((await run()).endReason).toBe("circuit_breaker");
    expect(execute).toHaveBeenCalledTimes(3);
    expect(session.messages.filter((m) => m.role === "tool").map((m) => m.id)).toEqual(["1", "2", "3"]);
    expect(events.at(-1)?.type).toBe("done");
  });

  it("a stalled provider read cannot prevent Stop and the terminal event", async () => {
    const controller = new AbortController();
    let blocked!: () => void;
    const blockedRead = new Promise<void>((resolve) => { blocked = resolve; });
    const close = vi.fn(() => new Promise<IteratorResult<LlmStreamPart>>(() => {}));
    const stream: AsyncIterable<LlmStreamPart> = {
      [Symbol.asyncIterator]: () => ({
        next: () => {
          blocked();
          return new Promise<IteratorResult<LlmStreamPart>>(() => {});
        },
        return: close,
      }),
    };
    const { run, events } = setup({
      abortSignal: controller.signal,
      llmClient: {
        async streamTurn(request, onDelta) {
          return answer(await consumeStreamParts(stream, { onDelta, abortSignal: request.abortSignal }));
        },
      },
    });
    const running = run();
    await blockedRead;
    controller.abort();
    expect((await running).endReason).toBe("stopped");
    expect(close).toHaveBeenCalledOnce();
    expect(events.at(-1)?.type).toBe("done");
  }, 2_000);

  it("reports repeated unfinished replies as an error rather than committing partial work", async () => {
    const streamTurn = vi.fn(async () => answer("うーん"));
    const onComplete = vi.fn();
    const { run, events } = setup({ llmClient: { streamTurn }, onComplete });
    expect((await run()).endReason).toBe("error");
    expect(streamTurn).toHaveBeenCalledTimes(3);
    expect(onComplete).toHaveBeenCalledWith({ endReason: "error" });
    expect(events.at(-1)?.type).toBe("done");
  });

  it("does not immediately compact again when recent retained turns are still large", async () => {
    const session = new Session();
    session.push({ role: "user", content: "Continue the review." });
    for (const resultId of ["older", "previous", "latest"]) {
      session.push({ role: "assistant", content: null, calls: [call(resultId, "read_file", "{}")] });
      session.push({ role: "tool", id: resultId, name: "read_file", output: "notes ".repeat(8000) });
    }
    const registry = new ToolRegistry();
    registry.register({
      name: "read_file", description: "Read", inputSchema: z.object({}),
      execute: async () => ({ ok: true, output: "Review evidence" }),
    });
    let mainTurns = 0;
    const { run, events } = setup({
      session, registry,
      settings: { ...DEFAULT_SETTINGS, max_steps: 6, auto_compaction: true, compaction_threshold_tokens: 4_000 },
      llmClient: {
        async streamTurn({ system }) {
          if (system === COMPACTION_SYSTEM_PROMPT) return answer("## 5. 再開手順\nReview the remaining file.");
          if (mainTurns++ === 0) return answer("", [call("remaining", "read_file", "{}")]);
          return answer("Review finished.");
        },
      },
    });
    expect((await run()).endReason).toBe("completed");
    expect(events.filter(({ type }) => type === "compaction")).toHaveLength(1);
    expect(mainTurns).toBe(2);
  });

  it("forces a tool-less wrap-up on the final turn when finalTurnWrapUpPrompt is set", async () => {
    const registry = new ToolRegistry();
    registry.register({
      name: "read_file",
      description: "Read",
      inputSchema: z.object({}),
      execute: async () => ({ ok: true, output: "evidence" }),
    });
    const seenToolCounts: number[] = [];
    const seenLastUserMessages: string[] = [];
    const streamTurn = vi.fn(async ({ tools, messages }) => {
      seenToolCounts.push(Object.keys(tools).length);
      const last = messages[messages.length - 1];
      seenLastUserMessages.push(typeof last?.content === "string" ? last.content : "");
      if (seenToolCounts.length === 1) {
        return answer("", [call("t1", "read_file", "{}")]);
      }
      return answer("Final report completed.");
    });
    const { run, session } = setup({
      registry,
      settings: { ...DEFAULT_SETTINGS, max_steps: 2, auto_compaction: false },
      llmClient: { streamTurn },
      finalTurnWrapUpPrompt: "Wrap up now without tools.",
    });

    const result = await run();
    expect(result.endReason).toBe("completed");
    expect(seenToolCounts).toEqual([1, 0]);
    expect(seenLastUserMessages[1]).toBe("Wrap up now without tools.");
    // Wrap-up prompt is ephemeral and must not pollute persisted session history.
    expect(
      session.messages.some(
        (m) => m.role === "user" && m.content === "Wrap up now without tools.",
      ),
    ).toBe(false);
  });

  it("emits an error event with audit summary and logs auditor_result on audit_failed", async () => {
    const logged: Array<Record<string, unknown>> = [];
    const { run, session, events } = setup({
      maxAuditorRetries: 0,
      logger: {
        filePath: "",
        write: async (entry) => {
          logged.push(entry as unknown as Record<string, unknown>);
        },
      },
      runAuditor: async () => ({
        passed: false,
        verdict: "fail",
        summary: "Missing regression test for edge case X.\nVERDICT: FAIL",
        turns: 2,
        usage,
      }),
    });
    session.setGoalState({
      goal: "Ship fix",
      verificationContract: "npm test must pass",
      status: "done",
    });

    const result = await run();
    expect(result.endReason).toBe("audit_failed");
    expect(session.goal.status).toBe("working");
    const errEvent = events.find((e) => e.type === "error");
    expect(errEvent).toBeDefined();
    expect(errEvent && "text" in errEvent ? errEvent.text : "").toContain(
      "Missing regression test for edge case X.",
    );
    expect(logged.some((entry) => entry.type === "auditor_result" && entry.passed === false)).toBe(true);
  });

  it("retains reasoning on assistant turns that make no tool calls", async () => {
    const { run, session } = setup({
      llmClient: {
        async streamTurn(_req, onDelta, onReasoning) {
          onReasoning?.("I should answer directly.");
          onReasoning?.("", { anthropic: { signature: "sig-1" } });
          onDelta?.("Done.");
          return answer("Done.");
        },
      },
    });
    expect((await run()).endReason).toBe("completed");
    const assistant = session.messages.find((m) => m.role === "assistant");
    expect(assistant).toMatchObject({
      role: "assistant",
      content: "Done.",
      reasoning: "I should answer directly.",
      reasoningProviderMetadata: { anthropic: { signature: "sig-1" } },
    });
  });

  it("forwards metadata-only reasoning deltas (Anthropic signature / redacted thinking)", async () => {
    const seen: Array<{ text: string; metadata?: Record<string, unknown> }> = [];
    const parts: LlmStreamPart[] = [
      { type: "reasoning-start", providerMetadata: { anthropic: { redactedData: "redacted" } } },
      { type: "reasoning-delta", text: "thinking" },
      { type: "reasoning-delta", text: "", providerMetadata: { anthropic: { signature: "sig-1" } } },
    ];
    const stream: AsyncIterable<LlmStreamPart> = {
      async *[Symbol.asyncIterator]() {
        for (const part of parts) yield part;
      },
    };
    await consumeStreamParts(stream, {
      onDelta: () => undefined,
      onReasoning: (text, metadata) => {
        seen.push({ text, ...(metadata !== undefined ? { metadata } : {}) });
      },
    });
    expect(seen).toEqual([
      { text: "", metadata: { anthropic: { redactedData: "redacted" } } },
      { text: "thinking" },
      { text: "", metadata: { anthropic: { signature: "sig-1" } } },
    ]);
  });
});

describe("apply_patch checkpoint integration", () => {
  let rootDir: string;

  beforeEach(() => {
    rootDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-apply-patch-"));
  });

  afterEach(() => {
    fs.rmSync(rootDir, { recursive: true, force: true });
  });

  it("records a real rollback checkpoint for apply_patch edits and restores the file", async () => {
    fs.writeFileSync(path.join(rootDir, "notes.txt"), "alpha\nbeta\n");
    const registry = new ToolRegistry();
    registry.register(createReadFileTool());
    registry.register(createApplyPatchTool());
    const checkpoints = new CheckpointStore();
    const streamTurn = vi.fn()
      .mockResolvedValueOnce(answer("", [call("read-1", "read_file", '{"path":"notes.txt"}')]))
      .mockResolvedValueOnce(
        answer("", [
          call("patch-1", "apply_patch", '{"edits":[{"path":"notes.txt","search":"beta","replace":"gamma"}]}'),
        ]),
      )
      .mockResolvedValueOnce(answer("Patch applied; verification completed."));
    const { run, events } = setup({
      registry,
      llmClient: { streamTurn },
      rootDir,
      checkpointStore: checkpoints,
    });

    expect((await run()).endReason).toBe("completed");
    expect(fs.readFileSync(path.join(rootDir, "notes.txt"), "utf8")).toBe("alpha\ngamma\n");

    // A checkpoint-created event must have been emitted for the edit turn.
    expect(events.some((e) => e.type === "checkpoint-created")).toBe(true);
    const listed = checkpoints.list(rootDir);
    expect(listed).toHaveLength(1);
    expect(listed[0]!.files).toContain("notes.txt");

    // Rolling back to that checkpoint restores the pre-edit content.
    const rollback = checkpoints.rollbackTo(listed[0]!.id, rootDir);
    expect(rollback).toMatchObject({ ok: true, restored: ["notes.txt"] });
    expect(fs.readFileSync(path.join(rootDir, "notes.txt"), "utf8")).toBe("alpha\nbeta\n");
  });
});

describe("auditor and subagent strict contracts", () => {
  it("runAuditor disables tools on its final turn so it emits a verdict instead of hitting max_steps", async () => {
    let calls = 0;
    let finalTurnToolCount = -1;
    const result = await runAuditor(
      {
        rootDir: process.cwd(),
        settings: { ...DEFAULT_SETTINGS, auto_compaction: false },
        llmClient: {
          async streamTurn({ tools }) {
            calls += 1;
            if (calls < AUDITOR_MAX_STEPS) {
              return answer("", [call(`c${calls}`, "list_dir", '{"path":"."}')]);
            }
            finalTurnToolCount = Object.keys(tools).length;
            return answer("All checks passed.\nVERDICT: PASS");
          },
        },
        logger: { filePath: "", write: async () => {} },
        abortSignal: new AbortController().signal,
      },
      {
        goal: "Verify build",
        verificationContract: "Check workspace files",
        claimedSummary: "Done",
      },
    );

    expect(calls).toBe(AUDITOR_MAX_STEPS);
    expect(finalTurnToolCount).toBe(0);
    expect(result.passed).toBe(true);
    expect(result.verdict).toBe("pass");
  });

  it("runSubagent reports ok: false when it exits without a final report", async () => {
    const result = await runSubagent(
      {
        rootDir: process.cwd(),
        settings: { ...DEFAULT_SETTINGS, auto_compaction: false },
        llmClient: {
          async streamTurn() {
            return answer("うーん");
          },
        },
        logger: { filePath: "", write: async () => {} },
        abortSignal: new AbortController().signal,
      },
      { task: "Inspect repository" },
    );

    expect(result.ok).toBe(false);
  });
});

describe("turn-recovery strictness", () => {
  it("does not misclassify Japanese reporting/closing sentences as unfinished intent", () => {
    const report =
      "ワークスペースと反映状況\n確認できた適用結果がないため、元フォルダは未変更と報告します（編集前の各ファイルは .bak で保存済み）。";
    expect(isConclusiveAnswer(report)).toBe(true);
    expect(isUnfinishedTurn(report)).toBe(false);
    expect(isEmptyTurn(report, 0, true)).toBe(false);

    for (const complete of [
      "修正を完了します。",
      "見る限り問題ありません。",
      "確認する必要はありません。",
      "Let me know if you need anything else.",
      "I will note that all tests passed. Review finished.",
    ]) {
      expect(isConclusiveAnswer(complete)).toBe(true);
      expect(isEmptyTurn(complete, 0, true)).toBe(false);
    }
  });

  it("still flags genuine forward-looking narration and bare fragments as empty turns", () => {
    for (const unfinished of [
      "次にテストを実行します。",
      "ファイルを確認します。",
      "了解です。ではこれから確認します。",
      "I will check the file now.",
      "Let me inspect src/index.ts",
      "うーん",
    ]) {
      expect(isUnfinishedTurn(unfinished)).toBe(true);
      expect(isEmptyTurn(unfinished, 0, true)).toBe(true);
    }
  });

  it("does not treat a mid-task 'needs more tests' statement as a final answer", () => {
    // Neither a completion marker nor forward-looking intent: this bare
    // "〜が必要です" statement must not be classified as a conclusive answer.
    const text = "この修正には追加のテストが必要です。";
    expect(isConclusiveAnswer(text)).toBe(false);
    // Mid-task with prior work and no tool call it is an empty turn that the
    // loop must nudge, not a completion to accept.
    expect(isEmptyTurn(text, 0, true)).toBe(true);
  });

  it("accepts greeting replies with conditional awaiting-user endings while keeping real unfinished statements caught", async () => {
    // Actual DeepSeek V4.1 Flash greeting reply that previously triggered a false empty-turn nudge.
    const deepseekGreeting = [
      "こんにちは！ワークスペース `ai-harness` への作業をお手伝いします。",
      "",
      "今のところ具体的なご依頼は見当たりませんでしたので、次にやりたいことを教えてください。たとえば:",
      "",
      "- コードベースの調査・レビュー(構成の把握、特定機能の実装箇所の特定)",
      "- 実装・修正・リファクタリング(パッチ適用とビルド/テストでの検証まで)",
      "- ビルドやテストの実行・エラー調査",
      "- 開発サーバーの起動確認 など",
      "",
      "なお現在は shadow-staging モードです。ご依頼をいただければ、まず対象箇所を把握するところから始めます。",
    ].join("\n");

    expect(isUnfinishedTurn(deepseekGreeting)).toBe(false);
    expect(isConclusiveAnswer(deepseekGreeting)).toBe(true);
    expect(isEmptyTurn(deepseekGreeting, 0, false)).toBe(false);

    // Other conditional awaiting-user replies must also complete cleanly.
    for (const waiting of [
      "詳細を教えていただければ確認します。",
      "ご指示いただけたら実行します。",
      "よろしければ進めます。",
      "If you share the error log, I'll check it.",
    ]) {
      expect(isUnfinishedTurn(waiting), waiting).toBe(false);
      expect(isEmptyTurn(waiting, 0, false), waiting).toBe(false);
    }

    // Autonomous forward-intent (no user-input condition) MUST still be caught as empty turns.
    for (const stillUnfinished of [
      "まず対象箇所を把握します。",
      "これから始めます。",
      "問題なければこのまま修正します。",
      "必要であればこのままテストを実行します。",
    ]) {
      expect(isUnfinishedTurn(stillUnfinished), stillUnfinished).toBe(true);
      expect(isEmptyTurn(stillUnfinished, 0, false), stillUnfinished).toBe(true);
    }

    // Greeting/small-talk user-input classification is strict.
    for (const chat of ["こんにちは", "こんにちは！", "hello", "ありがとうございます。", "何ができますか？"]) {
      expect(isGreetingOrSmallTalkUserMessage(chat), chat).toBe(true);
    }
    for (const task of [
      "src/core/agent-loop.ts を修正して",
      "こんにちは、バグを直してください",
      "テストを実行して",
      "sum.mjs のバグの原因は何ですか？",
    ]) {
      expect(isGreetingOrSmallTalkUserMessage(task), task).toBe(false);
    }

    // Mock LLM: greeting input -> normal greeting reply finishes in 1 turn with zero nudges/tool calls.
    const greetSession = new Session();
    greetSession.push({ role: "user", content: "こんにちは" });
    const repoOverviewSpy = vi.fn(async () => ({ ok: true, output: "should not run" }));
    const greetRegistry = new ToolRegistry();
    greetRegistry.register({
      name: "repo_overview",
      description: "Overview",
      inputSchema: z.object({}),
      execute: repoOverviewSpy,
    });
    const greetLlm = vi.fn(async () => answer(deepseekGreeting));
    const greetRun = setup({
      session: greetSession,
      registry: greetRegistry,
      llmClient: { streamTurn: greetLlm },
    });
    const greetOutcome = await greetRun.run();
    expect(greetOutcome.endReason).toBe("completed");
    expect(greetOutcome.totalTurns).toBe(1);
    expect(greetLlm).toHaveBeenCalledTimes(1);
    expect(repoOverviewSpy).not.toHaveBeenCalled();
    expect(
      greetRun.events.filter((e) => e.type === "notice" && e.text.includes("空振りターン")),
    ).toHaveLength(0);

    // Mock LLM: greeting input -> truly blank reply STILL triggers empty-turn recovery and retries.
    const blankSession = new Session();
    blankSession.push({ role: "user", content: "こんにちは" });
    const blankLlm = vi
      .fn()
      .mockResolvedValueOnce(answer(""))
      .mockResolvedValueOnce(answer("こんにちは！何かお手伝いできることはありますか？"));
    const blankRun = setup({
      session: blankSession,
      llmClient: { streamTurn: blankLlm },
    });
    const blankOutcome = await blankRun.run();
    expect(blankOutcome.endReason).toBe("completed");
    expect(blankOutcome.totalTurns).toBe(2);
    expect(blankLlm).toHaveBeenCalledTimes(2);
    expect(
      blankRun.events.filter((e) => e.type === "notice" && e.text.includes("空振りターン")),
    ).toHaveLength(1);
  });
});

describe("cache-aware micro-compaction gating", () => {
  it("skips pruning when prefix cache is warm and context is well below full compaction threshold", () => {
    expect(
      shouldApplyMicroCompaction({
        beforeTokens: 120_000, // 67% of 180k
        compactionThresholdTokens: 180_000,
        lastTurnInputTokens: 120_000,
        lastTurnCachedInputTokens: 110_000, // 91.7% warm cache
        turn: 15,
        lastMicroCompactionTurn: 0,
        prunedCount: 5,
        savedChars: 40_000,
        savedTokensEstimate: 12_000,
      }),
    ).toBe(false);
  });

  it("allows pruning when prefix cache is warm only near threshold with substantial savings", () => {
    expect(
      shouldApplyMicroCompaction({
        beforeTokens: 160_000, // 89% of 180k
        compactionThresholdTokens: 180_000,
        lastTurnInputTokens: 160_000,
        lastTurnCachedInputTokens: 150_000,
        turn: 20,
        lastMicroCompactionTurn: 0,
        prunedCount: 8,
        savedChars: 140_000,
        savedTokensEstimate: 40_000, // 25% saved
      }),
    ).toBe(true);

    // Enforces 6-turn cooldown while cache is warm.
    expect(
      shouldApplyMicroCompaction({
        beforeTokens: 160_000,
        compactionThresholdTokens: 180_000,
        lastTurnInputTokens: 160_000,
        lastTurnCachedInputTokens: 150_000,
        turn: 24,
        lastMicroCompactionTurn: 20,
        prunedCount: 8,
        savedChars: 140_000,
        savedTokensEstimate: 40_000,
      }),
    ).toBe(false);
  });

  it("allows earlier pruning when prefix cache is cold, but never right at full compaction threshold", () => {
    expect(
      shouldApplyMicroCompaction({
        beforeTokens: 120_000,
        compactionThresholdTokens: 180_000,
        lastTurnInputTokens: 120_000,
        lastTurnCachedInputTokens: 0,
        turn: 10,
        lastMicroCompactionTurn: 0,
        prunedCount: 5,
        savedChars: 50_000,
        savedTokensEstimate: 15_000,
      }),
    ).toBe(true);

    expect(
      shouldApplyMicroCompaction({
        beforeTokens: 180_000,
        compactionThresholdTokens: 180_000,
        lastTurnInputTokens: 180_000,
        lastTurnCachedInputTokens: 0,
        turn: 10,
        lastMicroCompactionTurn: 0,
        prunedCount: 5,
        savedChars: 50_000,
        savedTokensEstimate: 15_000,
      }),
    ).toBe(false);
  });
});

describe("session partial-read lifecycle", () => {
  it("clear()/clearConversation() drops partial-read authorization while clone() preserves it", () => {
    const file = path.join(os.tmpdir(), "doppo-notes.txt");
    const session = new Session();
    session.markPartialRead(file, 1, 4);
    expect(session.hasReadRange(file, 1, 2)).toBe(true);
    expect(session.hasReadRange(file, 4, 4)).toBe(true);
    expect(session.hasReadRange(file, 5, 9)).toBe(false);

    // A fork preserves the exact partial-read authorization state.
    const fork = session.clone();
    expect(fork.hasReadRange(file, 1, 4)).toBe(true);

    // The fork's ranges are an independent copy: clearing one side never
    // affects the other, and clearConversation wipes the stale range map.
    fork.clearConversation();
    expect(fork.hasReadRange(file, 1, 2)).toBe(false);
    expect(session.hasReadRange(file, 1, 2)).toBe(true);

    session.markRead(file);
    expect(session.hasRead(file)).toBe(true);
    session.clear();
    expect(session.hasRead(file)).toBe(false);
    expect(session.hasReadRange(file, 1, 2)).toBe(false);
  });
});

describe("cost, token-budget, and settings boundary regressions", () => {
  it("resolves OpenRouter :free routing to zero-cost pricing, never the paid base model", () => {
    const free = lookupModelPricing("openai/gpt-4o:free");
    expect(free).toEqual({ inputPerMillion: 0, cachedInputPerMillion: 0, outputPerMillion: 0 });
    const breakdown = calculateUsageCost("openai/gpt-4o:free", {
      inputTokens: 1_000_000,
      outputTokens: 500_000,
      totalTokens: 1_500_000,
    });
    expect(breakdown.totalUsd).toBe(0);
    expect(breakdown.knownPricing).toBe(true);
    // The paid counterpart must NOT be free, proving `:free` did not fall
    // through to the base model's entry.
    const paid = calculateUsageCost("openai/gpt-4o", {
      inputTokens: 1_000_000,
      outputTokens: 500_000,
      totalTokens: 1_500_000,
    });
    expect(paid.totalUsd).toBeGreaterThan(0);
  });

  it("keeps the effective max_tokens finite and positive for NaN/Infinity inputs", () => {
    const base = {
      provider: "openai-compatible",
      model: "gpt-4.1-mini",
      reasoning_effort: "none",
      compat_provider: "openai-compatible",
    } as const;
    for (const bad of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -1024]) {
      const value = resolveEffectiveMaxTokens({ ...base, max_tokens: bad });
      expect(Number.isFinite(value), `max_tokens=${String(bad)}`).toBe(true);
      expect(value).toBeGreaterThan(0);
    }
    // A reasoning model clamps the safe fallback up to its reasoning floor.
    const reasoning = resolveEffectiveMaxTokens({
      ...base,
      model: "o3-mini",
      max_tokens: Number.NaN,
    });
    expect(reasoning).toBe(16_384);
  });

  it("never releases an env API key to an arbitrary third-party endpoint", () => {
    const env = { OPENAI_API_KEY: "sk-env-secret" };
    const settings = {
      provider: "openai-compatible",
      api_key: "",
      provider_keys: {},
      endpoint_url: "https://api.openai.com/v1",
    };
    // Official origin: the env key is released.
    expect(resolveEffectiveApiKey(settings, "openai-compatible", env)).toBe("sk-env-secret");
    // A caller-supplied third-party target origin must never receive it.
    expect(
      resolveEffectiveApiKey(settings, "openai-compatible", env, "https://evil.example.com/v1"),
    ).toBe("");
    // Nor may another provider's default origin release it.
    expect(
      resolveEffectiveApiKey(settings, "anthropic-compatible", env, "https://evil.example.com/v1"),
    ).toBe("");
  });

  it("treats an explicit recorded origin as the only release authority for stored keys", () => {
    // Key explicitly bound to a proxy origin: the provider's OFFICIAL default
    // origin must not receive it via the providerDefaultOrigin fallback.
    const proxyBound = {
      provider: "openai-compatible",
      api_key: "sk-proxy-bound",
      provider_keys: { "openai-compatible": "sk-proxy-bound" },
      endpoint_url: "https://proxy.example.com/v1",
      provider_key_origins: { "openai-compatible": "https://proxy.example.com" },
    };
    expect(
      resolveEffectiveApiKey(proxyBound, "openai-compatible", {}, "https://api.openai.com/v1"),
    ).toBe("");
    // The recorded origin itself still authorizes the release.
    expect(
      resolveEffectiveApiKey(proxyBound, "openai-compatible", {}, "https://proxy.example.com/v1"),
    ).toBe("sk-proxy-bound");

    // Key bound to the official endpoint: a proxy target must not get it via
    // the settings' own endpoint either.
    const officialBound = {
      provider: "openai-compatible",
      api_key: "sk-official",
      provider_keys: { "openai-compatible": "sk-official" },
      endpoint_url: "https://api.openai.com/v1",
      provider_key_origins: { "openai-compatible": "https://api.openai.com" },
    };
    expect(
      resolveEffectiveApiKey(officialBound, "openai-compatible", {}, "https://proxy.example.com/v1"),
    ).toBe("");
    expect(
      resolveEffectiveApiKey(officialBound, "openai-compatible", {}, "https://api.openai.com/v1"),
    ).toBe("sk-official");
  });

  it("keeps ambient env keys off any custom origin, even one recorded for stored keys", () => {
    const env = { OPENAI_API_KEY: "sk-env-secret" };
    const settings = {
      provider: "openai-compatible",
      api_key: "",
      provider_keys: {},
      endpoint_url: "https://api.openai.com/v1",
      provider_key_origins: { "openai-compatible": "https://proxy.example.com" },
    };
    // A recorded proxy origin authorizes stored keys only — never the env key.
    expect(
      resolveEffectiveApiKey(settings, "openai-compatible", env, "https://proxy.example.com/v1"),
    ).toBe("");
  });

  it("ships DEFAULT_SETTINGS deeply frozen", () => {
    expect(Object.isFrozen(DEFAULT_SETTINGS)).toBe(true);
    expect(Object.isFrozen(DEFAULT_SETTINGS.provider_keys)).toBe(true);
    expect(Object.isFrozen(DEFAULT_SETTINGS.provider_key_origins)).toBe(true);
    expect(Object.isFrozen(DEFAULT_SETTINGS.bash_env_allowlist)).toBe(true);
    expect(Object.isFrozen(DEFAULT_SETTINGS.mcp_servers)).toBe(true);
    expect(Object.isFrozen(DEFAULT_SETTINGS.mcp_servers[0])).toBe(true);
    expect(Object.isFrozen(DEFAULT_SETTINGS.mcp_servers[0]!.args)).toBe(true);
  });
});

describe("model-adaptive harness enhancements", () => {
  it("accepts concise factual answers after successful tool execution without empty-turn retries", async () => {
    for (const concise of [
      "v2.4.1",
      "src/deep/nested/target-needle.txt",
      "lib/billing.mjs",
      "このAPIには認証が必要です。",
      "No jobs are in progress",
    ]) {
      expect(isEmptyTurn(concise, 0, true), concise).toBe(false);
    }

    const registry = new ToolRegistry();
    registry.register({
      name: "read_file",
      description: "Read",
      inputSchema: z.object({ path: z.string() }),
      execute: async () => ({ ok: true, output: '{"apiVersion":"v2.4.1"}' }),
    });
    const streamTurn = vi
      .fn()
      .mockResolvedValueOnce(answer("", [call("r1", "read_file", '{"path":"config.json"}')]))
      .mockResolvedValueOnce(answer("v2.4.1"));
    const { run, events } = setup({ registry, llmClient: { streamTurn } });

    const outcome = await run();
    expect(outcome.endReason).toBe("completed");
    expect(outcome.totalTurns).toBe(2);
    expect(streamTurn).toHaveBeenCalledTimes(2);
    expect(
      events.filter((e) => e.type === "notice" && e.text.includes("空振りターン")),
    ).toHaveLength(0);
  });

  it("suppresses duplicate final text deltas when a retry turn repeats the exact same text", async () => {
    let calls = 0;
    const { run, events } = setup({
      llmClient: {
        async streamTurn(_req, onDelta) {
          calls += 1;
          // Turn 1 triggers empty-turn nudge ("確認します"); Turn 2 repeats with trailing newline.
          const text = calls === 1 ? "確認します" : "確認します\n";
          onDelta(text);
          return answer(text);
        },
      },
    });

    const outcome = await run();
    expect(outcome.endReason).toBe("error");
    expect(calls).toBe(3);
    const deltas = events
      .filter((e): e is Extract<HarnessEvent, { type: "delta" }> => e.type === "delta")
      .map((e) => e.text);
    // The identical text must only be emitted once (on Turn 1), never duplicated on retries.
    expect(deltas).toEqual(["確認します"]);
  });

  it("configures DeepSeek profile with simplified tool surface and edit_file directive", () => {
    const profile = getModelProfile({
      provider: "deepseek",
      model: "deepseek-chat",
      compat_provider: "",
    });
    expect(profile.family).toBe("deepseek");
    expect(profile.preferredEditTool).toBe("edit_file");
    expect(profile.maxToolOutputChars).toBe(16_000);
    expect(profile.excludedTools).toEqual(
      expect.arrayContaining(["apply_patch", "spawn_subagent", "spawn_worker"]),
    );
    expect(profile.promptDirective).toContain("edit_file");
    expect(profile.promptDirective).toContain("12 | ");

    const adapted = adaptRegistryForModel(createDefaultRegistry(), profile);
    expect(adapted.has("edit_file")).toBe(true);
    expect(adapted.has("apply_patch")).toBe(false);
    expect(adapted.has("spawn_subagent")).toBe(false);
    expect(adapted.has("spawn_worker")).toBe(false);
  });

  it("records local adaptive metrics per model family and resists __proto__ keys", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-adaptive-metrics-"));
    try {
      const metricsPath = path.join(tmpDir, "adaptive-metrics.jsonl");
      const writer = new JsonlAdaptiveMetricsWriter(metricsPath);
      const registry = new ToolRegistry();
      registry.register({
        name: "edit_file",
        description: "Edit",
        inputSchema: z.object({}),
        execute: async () => ({
          ok: true,
          output: "edited a.ts [インデント差異を吸収して適用しました]",
          meta: { matchMode: "indent" },
        }),
      });
      registry.register({
        name: "failing_tool",
        description: "Fail",
        inputSchema: z.object({}),
        execute: async () => ({
          ok: false,
          output: "ERROR: validation error: missing field",
        }),
      });
      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(
          answer("", [
            call("c1", "edit_file", "{}"),
            call("c2", "failing_tool", "{}"),
          ]),
        )
        .mockResolvedValueOnce(answer("完了しました。"));

      const { run } = setup({
        registry,
        settings: {
          ...DEFAULT_SETTINGS,
          provider: "deepseek",
          model: "deepseek-chat",
          max_steps: 4,
          auto_compaction: false,
        },
        llmClient: { streamTurn },
        adaptiveMetrics: writer,
      });

      expect((await run()).endReason).toBe("completed");
      const lines = fs
        .readFileSync(metricsPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as AdaptiveMetricEntry);
      const summary = summarizeAdaptiveMetrics(lines);
      expect(summary.deepseek?.runs).toBe(1);
      expect(summary.deepseek?.toolCalls).toBe(2);
      expect(summary.deepseek?.toolFailures).toBe(1);
      expect(summary.deepseek?.indentAbsorptions).toBe(1);
      expect(summary.deepseek?.failureCounts.invalid_args).toBe(1);

      expect(classifyToolFailure("x", "ERROR: validation error: bad")).toBe("invalid_args");
      // Prototype-key safety in summarizeAdaptiveMetrics:
      const protoSummary = summarizeAdaptiveMetrics([
        {
          type: "tool_metric",
          timestamp: new Date().toISOString(),
          modelFamily: "deepseek",
          provider: "deepseek",
          model: "deepseek-chat",
          toolName: "__proto__",
          ok: false,
          failureCategory: "other",
          durationMs: 1,
          outputChars: 10,
          truncated: false,
        },
      ]);
      expect(protoSummary.deepseek?.perTool["__proto__"]?.calls).toBe(1);
      expect(({} as Record<string, unknown>).calls).toBeUndefined();
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

describe("guarded decision reuse (edit_file -> bash verification)", () => {
  function createEditVerifyRegistry(): ToolRegistry {
    const registry = new ToolRegistry();
    registry.register(createReadFileTool());
    registry.register(createEditFileTool());
    registry.register(createBashTool());
    return registry;
  }

  it("reuses pre-declared verification command on edit_file success, skips 1 model call, and records adaptive metrics", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-reuse-hit-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "double.mjs"),
        "export function double(x) { return x + 1; }\n",
        "utf8",
      );
      fs.writeFileSync(
        path.join(tmpDir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './double.mjs';\nassert.equal(double(5), 10);\nconsole.log('REUSE_OK');\n",
        "utf8",
      );
      const metricsPath = path.join(tmpDir, "adaptive-metrics.jsonl");
      const writer = new JsonlAdaptiveMetricsWriter(metricsPath);
      const seenMessages: unknown[] = [];

      const streamTurn = vi
        .fn()
        .mockImplementationOnce(async () =>
          answer("", [call("c1", "read_file", JSON.stringify({ path: "double.mjs" }))]),
        )
        .mockImplementationOnce(async () =>
          answer("", [
            call(
              "c2",
              "edit_file",
              JSON.stringify({
                path: "double.mjs",
                search: "return x + 1;",
                replace: "return x * 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]),
        )
        .mockImplementationOnce(async (req: { messages: unknown[] }) => {
          seenMessages.push(...req.messages);
          return answer("修正し、node test.mjs の成功（REUSE_OK）を確認しました。");
        });

      const { run, session, events } = setup({
        rootDir: tmpDir,
        registry: createEditVerifyRegistry(),
        settings: {
          ...DEFAULT_SETTINGS,
          provider: "deepseek",
          model: "deepseek-chat",
          bash_approval: "dangerous",
          max_steps: 6,
          auto_compaction: false,
        },
        llmClient: { streamTurn },
        adaptiveMetrics: writer,
      });

      const result = await run();
      expect(result.endReason).toBe("completed");
      // Without reuse this would require 4 model turns (read -> edit -> bash -> final).
      expect(streamTurn).toHaveBeenCalledTimes(3);
      expect(result.totalTurns).toBe(3);
      expect(result.skippedModelCalls).toBe(1);

      // Tool pairing remains strictly valid (zero orphan or missing tool results).
      const pairing = sanitizeToolPairing(session.messages);
      expect(pairing.repaired).toBe(0);

      // The model received the reused bash verification output inside the edit_file tool result.
      const editToolMsg = session.messages.find(
        (m) => m.role === "tool" && m.id === "c2",
      );
      expect(editToolMsg && editToolMsg.role === "tool" ? editToolMsg.output : "").toContain(
        "REUSE_OK",
      );
      expect(editToolMsg && editToolMsg.role === "tool" ? editToolMsg.output : "").toContain(
        "skipped 1 model call",
      );

      // UI events emitted both edit_file and reused bash tool lifecycles cleanly.
      const toolEndNames = events
        .filter((e) => e.type === "tool-end")
        .map((e) => e.name);
      expect(toolEndNames).toEqual(["read_file", "edit_file", "bash"]);

      // adaptive-metrics.jsonl recorded skippedModelCalls=1 and reused=true on bash.
      const entries = fs
        .readFileSync(metricsPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as AdaptiveMetricEntry);
      const bashMetric = entries.find(
        (e) => e.type === "tool_metric" && e.toolName === "bash",
      );
      expect(bashMetric?.type === "tool_metric" && bashMetric.reused).toBe(true);
      const runMetric = entries.find((e) => e.type === "run_metric");
      expect(runMetric?.type === "run_metric" && runMetric.skippedModelCalls).toBe(1);
      const summary = summarizeAdaptiveMetrics(entries);
      expect(summary.deepseek?.skippedModelCalls).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("fails closed without running bash when edit_file fails (search not found)", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-reuse-edit-fail-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "a.mjs"), "export const x = 1;\n", "utf8");
      const marker = path.join(tmpDir, "ran.txt");
      fs.writeFileSync(
        path.join(tmpDir, "test.mjs"),
        `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(marker)}, 'ran');\n`,
        "utf8",
      );
      const metricsPath = path.join(tmpDir, "adaptive-metrics.jsonl");
      const writer = new JsonlAdaptiveMetricsWriter(metricsPath);

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(answer("", [call("c1", "read_file", JSON.stringify({ path: "a.mjs" }))]))
        .mockResolvedValueOnce(
          answer("", [
            call(
              "c2",
              "edit_file",
              JSON.stringify({
                path: "a.mjs",
                search: "NON_EXISTENT_TEXT",
                replace: "export const x = 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]),
        )
        .mockResolvedValueOnce(answer("編集失敗を確認しました。"));

      const { run, session } = setup({
        rootDir: tmpDir,
        registry: createEditVerifyRegistry(),
        llmClient: { streamTurn },
        adaptiveMetrics: writer,
      });

      const result = await run();
      expect(result.endReason).toBe("completed");
      expect(result.skippedModelCalls).toBe(0);
      expect(fs.existsSync(marker)).toBe(false);

      const editMsg = session.messages.find((m) => m.role === "tool" && m.id === "c2");
      expect(editMsg && editMsg.role === "tool" ? editMsg.output : "").toContain(
        "previous_tool_failed",
      );

      const entries = fs
        .readFileSync(metricsPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as AdaptiveMetricEntry);
      const runMetric = entries.find((e) => e.type === "run_metric");
      expect(runMetric?.type === "run_metric" && runMetric.skippedModelCalls).toBe(0);
      expect(
        runMetric?.type === "run_metric"
          ? runMetric.decisionReuseRejections?.previous_tool_failed
          : undefined,
      ).toBe(1);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("fails closed when target file changes externally before reuse or when bash_approval is always", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-reuse-guard-"));
    try {
      const targetFile = path.join(tmpDir, "a.mjs");
      fs.writeFileSync(targetFile, "export const x = 1;\n", "utf8");
      fs.writeFileSync(path.join(tmpDir, "test.mjs"), "console.log('SHOULD_NOT_RUN');\n", "utf8");

      // Case 1: external modification between edit_file write and reuse evaluation.
      const realEdit = createEditFileTool();
      const tamperedRegistry = new ToolRegistry();
      tamperedRegistry.register(createReadFileTool());
      tamperedRegistry.register({
        ...realEdit,
        async execute(args, ctx) {
          const res = await realEdit.execute(args, ctx);
          if (res.ok) {
            fs.writeFileSync(targetFile, "export const x = 999; // external tamper\n", "utf8");
          }
          return res;
        },
      });
      const bashSpy = vi.fn(async () => ({ ok: true, output: "SHOULD_NOT_RUN" }));
      tamperedRegistry.register({
        name: "bash",
        description: "Spy bash",
        inputSchema: z.object({ command: z.string(), timeout_ms: z.number().optional() }),
        execute: bashSpy,
      });

      const streamTurnTamper = vi
        .fn()
        .mockResolvedValueOnce(answer("", [call("c1", "read_file", JSON.stringify({ path: "a.mjs" }))]))
        .mockResolvedValueOnce(
          answer("", [
            call(
              "c2",
              "edit_file",
              JSON.stringify({
                path: "a.mjs",
                search: "export const x = 1;",
                replace: "export const x = 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]),
        )
        .mockResolvedValueOnce(answer("外部変更を検知しました。"));

      const tamperRun = setup({
        rootDir: tmpDir,
        registry: tamperedRegistry,
        llmClient: { streamTurn: streamTurnTamper },
      });
      const tamperRes = await tamperRun.run();
      expect(tamperRes.skippedModelCalls).toBe(0);
      expect(bashSpy).not.toHaveBeenCalled();
      const tamperMsg = tamperRun.session.messages.find(
        (m) => m.role === "tool" && m.id === "c2",
      );
      expect(tamperMsg && tamperMsg.role === "tool" ? tamperMsg.output : "").toContain(
        "target_file_changed",
      );

      // Case 2: bash_approval = "always" must never bypass interactive approval.
      fs.writeFileSync(targetFile, "export const x = 1;\n", "utf8");
      const approvalHandler = vi.fn(async () => ({ approved: true }));
      const streamTurnAlways = vi
        .fn()
        .mockResolvedValueOnce(answer("", [call("c1", "read_file", JSON.stringify({ path: "a.mjs" }))]))
        .mockResolvedValueOnce(
          answer("", [
            call(
              "c2",
              "edit_file",
              JSON.stringify({
                path: "a.mjs",
                search: "export const x = 1;",
                replace: "export const x = 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]),
        )
        .mockResolvedValueOnce(answer("承認設定のため再利用されませんでした。"));

      const alwaysRun = setup({
        rootDir: tmpDir,
        registry: createEditVerifyRegistry(),
        settings: {
          ...DEFAULT_SETTINGS,
          bash_approval: "always",
          max_steps: 5,
          auto_compaction: false,
        },
        requestBashApproval: approvalHandler,
        llmClient: { streamTurn: streamTurnAlways },
      });
      const alwaysRes = await alwaysRun.run();
      expect(alwaysRes.skippedModelCalls).toBe(0);
      expect(approvalHandler).not.toHaveBeenCalled();
      const alwaysMsg = alwaysRun.session.messages.find(
        (m) => m.role === "tool" && m.id === "c2",
      );
      expect(alwaysMsg && alwaysMsg.role === "tool" ? alwaysMsg.output : "").toContain(
        "approval_required",
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("fails closed when a mid-run steering message arrives and delivers it cleanly on the next turn", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-reuse-steer-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "a.mjs"), "export const x = 1;\n", "utf8");
      fs.writeFileSync(path.join(tmpDir, "test.mjs"), "console.log('SHOULD_NOT_RUN');\n", "utf8");
      let steerQueued = false;
      const popSteerMessages = vi.fn(() => {
        if (!steerQueued) return [];
        steerQueued = false;
        return [{ text: "テストではなく別の確認をしてください" }];
      });

      const streamTurn = vi
        .fn()
        .mockImplementationOnce(async () =>
          answer("", [call("c1", "read_file", JSON.stringify({ path: "a.mjs" }))]),
        )
        .mockImplementationOnce(async () => {
          steerQueued = true;
          return answer("", [
            call(
              "c2",
              "edit_file",
              JSON.stringify({
                path: "a.mjs",
                search: "export const x = 1;",
                replace: "export const x = 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]);
        })
        .mockImplementationOnce(async () => answer("割り込み指示を優先して対応しました。"));

      const { run, session } = setup({
        rootDir: tmpDir,
        registry: createEditVerifyRegistry(),
        popSteerMessages,
        llmClient: { streamTurn },
      });

      const res = await run();
      expect(res.endReason).toBe("completed");
      expect(res.skippedModelCalls).toBe(0);
      expect(sanitizeToolPairing(session.messages).repaired).toBe(0);

      const editMsg = session.messages.find((m) => m.role === "tool" && m.id === "c2");
      expect(editMsg && editMsg.role === "tool" ? editMsg.output : "").toContain(
        "steering_pending",
      );
      expect(
        session.messages.some(
          (m) => m.role === "user" && m.content.includes("別の確認をしてください"),
        ),
      ).toBe(true);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("fails closed when edit_file is not the final call in a multi-call turn and keeps static system prompt byte-stable", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-reuse-order-"));
    try {
      fs.writeFileSync(path.join(tmpDir, "a.mjs"), "export const a = 1;\n", "utf8");
      fs.writeFileSync(path.join(tmpDir, "b.mjs"), "export const b = 1;\n", "utf8");
      fs.writeFileSync(path.join(tmpDir, "test.mjs"), "console.log('ORDER_OK');\n", "utf8");

      const seenSystems: string[] = [];
      const streamTurn = vi
        .fn()
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          return answer("", [
            call("r1", "read_file", JSON.stringify({ path: "a.mjs" })),
            call("r2", "read_file", JSON.stringify({ path: "b.mjs" })),
          ]);
        })
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          return answer("", [
            call(
              "e1",
              "edit_file",
              JSON.stringify({
                path: "a.mjs",
                search: "export const a = 1;",
                replace: "export const a = 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
            call(
              "e2",
              "edit_file",
              JSON.stringify({
                path: "b.mjs",
                search: "export const b = 1;",
                replace: "export const b = 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]);
        })
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          return answer("両方を更新して検証しました。");
        });

      const { run, session } = setup({
        rootDir: tmpDir,
        registry: createEditVerifyRegistry(),
        llmClient: { streamTurn },
      });

      const res = await run();
      expect(res.endReason).toBe("completed");
      // First edit refused (not_final_call_in_turn), second edit reused (skippedModelCalls = 1).
      expect(res.skippedModelCalls).toBe(1);
      const e1Msg = session.messages.find((m) => m.role === "tool" && m.id === "e1");
      const e2Msg = session.messages.find((m) => m.role === "tool" && m.id === "e2");
      expect(e1Msg && e1Msg.role === "tool" ? e1Msg.output : "").toContain(
        "not_final_call_in_turn",
      );
      expect(e2Msg && e2Msg.role === "tool" ? e2Msg.output : "").toContain("ORDER_OK");

      // Static system prompt remained byte-identical to settings.system_prompt across all turns.
      expect(seenSystems.length).toBe(3);
      for (const sys of seenSystems) {
        expect(sys).toBe(DEFAULT_SETTINGS.system_prompt);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("fails closed when edit_file reports TypeScript diagnostic errors", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-reuse-tsdiag-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "tsconfig.json"),
        JSON.stringify({
          compilerOptions: {
            strict: true,
            noEmit: true,
            target: "ES2022",
            module: "NodeNext",
            moduleResolution: "NodeNext",
          },
        }),
        "utf8",
      );
      fs.writeFileSync(
        path.join(tmpDir, "typed.ts"),
        "export const n: number = 1;\n",
        "utf8",
      );
      fs.writeFileSync(path.join(tmpDir, "test.mjs"), "console.log('SHOULD_NOT_RUN');\n", "utf8");
      const bashSpy = vi.fn(async () => ({ ok: true, output: "SHOULD_NOT_RUN" }));
      const registry = new ToolRegistry();
      registry.register(createReadFileTool());
      registry.register(createEditFileTool());
      registry.register({
        name: "bash",
        description: "Spy bash",
        inputSchema: z.object({ command: z.string(), timeout_ms: z.number().optional() }),
        execute: bashSpy,
      });

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(answer("", [call("c1", "read_file", JSON.stringify({ path: "typed.ts" }))]))
        .mockResolvedValueOnce(
          answer("", [
            call(
              "c2",
              "edit_file",
              JSON.stringify({
                path: "typed.ts",
                search: "export const n: number = 1;",
                replace: "export const n: number = 'oops';",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]),
        )
        .mockResolvedValueOnce(answer("型エラーを検知したため検証はスキップされました。"));

      const { run, session } = setup({
        rootDir: tmpDir,
        registry,
        llmClient: { streamTurn },
      });

      const res = await run();
      expect(res.endReason).toBe("completed");
      expect(res.skippedModelCalls).toBe(0);
      expect(bashSpy).not.toHaveBeenCalled();
      const editMsg = session.messages.find((m) => m.role === "tool" && m.id === "c2");
      expect(editMsg && editMsg.role === "tool" ? editMsg.output : "").toContain(
        "diagnostic_errors_present",
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("delivers failing reused verification output directly to the model so it recovers on the next turn", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-reuse-fail-recover-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "double.mjs"),
        "export function double(x) { return x + 1; }\n",
        "utf8",
      );
      fs.writeFileSync(
        path.join(tmpDir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './double.mjs';\nassert.equal(double(5), 10);\nconsole.log('RECOVERED_OK');\n",
        "utf8",
      );

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(
          answer("", [call("c1", "read_file", JSON.stringify({ path: "double.mjs" }))]),
        )
        .mockResolvedValueOnce(
          answer("", [
            call(
              "c2",
              "edit_file",
              JSON.stringify({
                path: "double.mjs",
                search: "return x + 1;",
                // First edit still wrong so reused node test.mjs fails with exit code 1.
                replace: "return x + 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]),
        )
        .mockResolvedValueOnce(
          answer("", [
            call(
              "c3",
              "edit_file",
              JSON.stringify({
                path: "double.mjs",
                search: "return x + 2;",
                replace: "return x * 2;",
                verify_on_success: { command: "node test.mjs" },
              }),
            ),
          ]),
        )
        .mockResolvedValueOnce(answer("再修正し RECOVERED_OK を確認しました。"));

      const { run, session } = setup({
        rootDir: tmpDir,
        registry: createEditVerifyRegistry(),
        llmClient: { streamTurn },
      });

      const res = await run();
      expect(res.endReason).toBe("completed");
      // 2 reused verifications -> 2 intermediate model calls skipped (4 turns instead of 6).
      expect(res.totalTurns).toBe(4);
      expect(res.skippedModelCalls).toBe(2);
      const c2Msg = session.messages.find((m) => m.role === "tool" && m.id === "c2");
      const c3Msg = session.messages.find((m) => m.role === "tool" && m.id === "c3");
      expect(c2Msg && c2Msg.role === "tool" ? c2Msg.output : "").toContain("status: failed");
      expect(c3Msg && c3Msg.role === "tool" ? c3Msg.output : "").toContain("status: ok");
      expect(c3Msg && c3Msg.role === "tool" ? c3Msg.output : "").toContain("RECOVERED_OK");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });
});

describe("benchmark multi-run evaluation & verdict gate", () => {
  function makeTask(
    id: string,
    passed: boolean,
    opts?: {
      turns?: number;
      uncached?: number;
      cached?: number;
      out?: number;
      failureCounts?: BenchmarkTaskResult["failureCounts"];
      error?: string;
    },
  ): BenchmarkTaskResult {
    const uncached = opts?.uncached ?? 100;
    const cached = opts?.cached ?? 50;
    const out = opts?.out ?? 25;
    return {
      id,
      passed,
      endReason: passed ? "completed" : "error",
      turns: opts?.turns ?? 3,
      skippedModelCalls: 0,
      toolCalls: 2,
      toolErrors: passed ? 0 : 1,
      failureCounts: opts?.failureCounts ?? (passed ? {} : { not_found: 1 }),
      circuitTrips: 0,
      tokens: {
        uncachedInputTokens: uncached,
        cachedInputTokens: cached,
        outputTokens: out,
        totalTokens: uncached + cached + out,
      },
      elapsedMs: 100,
      ...(opts?.error ? { error: opts.error } : {}),
    };
  }

  function makeSuite(
    runs: BenchmarkRunResult[],
    overrides?: Partial<{
      mode: "mock" | "live";
      scenario: string;
      taskIds: string[];
    }>,
  ): BenchmarkSuiteReport {
    const taskIds = overrides?.taskIds ?? runs[0]!.tasks.map((t) => t.id);
    return buildBenchmarkSuiteReport({
      mode: overrides?.mode ?? "live",
      scenario: overrides?.scenario ?? "standard",
      provider: "openai-compatible",
      model: "gpt-4.1-mini",
      modelFamily: "openai",
      maxToolOutputChars: 16000,
      taskIds,
      runs,
    });
  }

  it("aggregates multi-run token breakdown, medians, sample SD, and quiet-on-success / detailed-on-failure", () => {
    // Clamps malformed cached > input so uncached is never negative.
    expect(
      computeTokenBreakdown({
        inputTokens: 100,
        cachedInputTokens: 150,
        outputTokens: 20,
        totalTokens: 120,
      }),
    ).toEqual({
      uncachedInputTokens: 0,
      cachedInputTokens: 100,
      outputTokens: 20,
      totalTokens: 120,
    });

    const run1 = buildBenchmarkRunResult({
      runIndex: 1,
      startedAt: "2026-12-23T00:00:00.000Z",
      indentAbsorptions: 0,
      tasks: [
        makeTask("t1", true, { turns: 2, uncached: 100, cached: 40, out: 20 }),
        makeTask("t2", true, { turns: 4, uncached: 200, cached: 60, out: 30 }),
      ],
    });
    expect(run1.failures).toEqual([]); // Quiet on success.

    const run2 = buildBenchmarkRunResult({
      runIndex: 2,
      startedAt: "2026-12-23T00:01:00.000Z",
      indentAbsorptions: 1,
      tasks: [
        makeTask("t1", true, { turns: 3, uncached: 120, cached: 50, out: 30 }),
        makeTask("t2", false, {
          turns: 5,
          uncached: 240,
          cached: 80,
          out: 40,
          failureCounts: { not_found: 2, timeout: 1 },
          error: "verification failed",
        }),
      ],
    });
    // Detailed on failure.
    expect(run2.failures).toEqual([
      {
        taskId: "t2",
        endReason: "error",
        failureCategories: { not_found: 2, timeout: 1 },
        error: "verification failed",
      },
    ]);

    const run3 = buildBenchmarkRunResult({
      runIndex: 3,
      startedAt: "2026-12-23T00:02:00.000Z",
      indentAbsorptions: 0,
      tasks: [
        makeTask("t1", true, { turns: 2, uncached: 110, cached: 45, out: 25 }),
        makeTask("t2", true, { turns: 3, uncached: 190, cached: 55, out: 25 }),
      ],
    });

    const report = makeSuite([run1, run2, run3]);
    expect(report.aggregate.runCount).toBe(3);
    expect(report.aggregate.failedRunCount).toBe(1);
    expect(report.aggregate.meanSuccessRate).toBeCloseTo(83.33, 2);
    expect(report.aggregate.sdSuccessRate).toBeCloseTo(28.8675, 3);
    // Turns per run: [6, 8, 5] -> median = 6
    expect(report.aggregate.medianTurns).toBe(6);
    // Tokens per run: [450, 560, 450] -> median = 450
    expect(report.aggregate.medianTokens).toBe(450);
    // Uncached per run: [300, 360, 300] -> median = 300
    expect(report.aggregate.medianUncachedInputTokens).toBe(300);
    expect(report.aggregate.medianCachedInputTokens).toBe(100);
    expect(report.aggregate.medianOutputTokens).toBe(50);
    expect(report.aggregate.failureCounts).toEqual({ not_found: 2, timeout: 1 });
    // Single-run sample SD is strictly null.
    expect(computeSampleSd([100])).toBeNull();
  });

  it("computes exact pass^3 across runs and returns null when runCount < 3", () => {
    expect(computeTaskPassPowK(2, 2, 3)).toBeNull();
    expect(computeTaskPassPowK(3, 3, 3)).toBe(1);
    expect(computeTaskPassPowK(2, 3, 3)).toBe(0);
    // C(4,3) / C(5,3) = 4 / 10 = 0.4
    expect(computeTaskPassPowK(4, 5, 3)).toBeCloseTo(0.4, 10);
    expect(computeTaskPassPowK(3, 5, 3)).toBeCloseTo(0.1, 10);

    const makeRunFromBooleans = (runIndex: number, flags: [boolean, boolean, boolean]) =>
      buildBenchmarkRunResult({
        runIndex,
        startedAt: `2026-12-23T00:0${runIndex}:00.000Z`,
        indentAbsorptions: 0,
        tasks: [
          makeTask("t1", flags[0]),
          makeTask("t2", flags[1]),
          makeTask("t3", flags[2]),
        ],
      });

    // 2 runs -> pass^3 MUST be null (fail-closed).
    const twoRuns = [
      makeRunFromBooleans(1, [true, true, true]),
      makeRunFromBooleans(2, [true, true, true]),
    ];
    expect(computeSuitePassPowK(["t1", "t2", "t3"], twoRuns, 3).passPowK).toBeNull();

    // 5 runs: t1 passes 5/5 (1.0), t2 passes 4/5 (0.4), t3 passes 2/5 (0.0)
    // mean pass^3 = (100 + 40 + 0) / 3 = 46.67%
    const fiveRuns = [
      makeRunFromBooleans(1, [true, true, true]),
      makeRunFromBooleans(2, [true, true, true]),
      makeRunFromBooleans(3, [true, true, false]),
      makeRunFromBooleans(4, [true, true, false]),
      makeRunFromBooleans(5, [true, false, false]),
    ];
    const suite5 = makeSuite(fiveRuns);
    expect(suite5.aggregate.passPow3).toBeCloseTo(46.67, 2);
    // Only t1 passed all 5 runs -> 33.33%
    expect(suite5.aggregate.allRunsPassRate).toBeCloseTo(33.33, 2);
  });

  it("matches exact Student-t critical values and arXiv:2602.07150 required-runs anchor", () => {
    expect(studentTCritical(1, 0.05)).toBeCloseTo(12.7062, 3);
    expect(studentTCritical(2, 0.05)).toBeCloseTo(4.3027, 3);
    expect(studentTCritical(4, 0.05)).toBeCloseTo(2.7764, 3);
    expect(studentTCritical(10, 0.05)).toBeCloseTo(2.2281, 3);
    expect(studentTCritical(16, 0.05)).toBeCloseTo(2.1199, 3);
    expect(studentTCritical(1000, 0.05)).toBeCloseTo(1.9623, 3);

    // SWE-Bench paper anchor: sigma=1.5pt, MDE=2.0pt, alpha=0.05, power=0.80 -> 9 runs/condition (normal)
    const powerAnchor = calculateRequiredRuns({
      metric: "successRate",
      unit: "%pt",
      sigma: 1.5,
      mde: 2.0,
      alpha: 0.05,
      power: 0.8,
      design: "two_sample",
    });
    expect(powerAnchor.status).toBe("computed");
    expect(powerAnchor.requiredRunsNormal).toBe(9);
    expect(powerAnchor.requiredRunsT).toBe(11);

    // Zero variance (deterministic mock) MUST NOT claim 1 run is enough.
    const zeroVar = calculateRequiredRuns({
      metric: "successRate",
      unit: "%pt",
      sigma: 0,
      mde: 2.0,
    });
    expect(zeroVar.status).toBe("zero_variance_uninformative");
    expect(zeroVar.requiredRunsNormal).toBeNull();
    expect(zeroVar.requiredRunsT).toBeNull();
    expect(zeroVar.effectiveMinRuns).toBe(3);
  });

  it("handles CI boundary cases: CI including 0 -> unconfirmed, order-invariance, zero-variance, and trade-offs", () => {
    // 3 runs each with sigma=1.5pt and +2pt mean diff -> CI spans [-1.40, +5.40] (includes 0).
    const beforeVals = [78.5, 80.0, 81.5]; // mean=80, sd=1.5
    const afterVals = [80.5, 82.0, 83.5]; // mean=82, sd=1.5
    const ci3 = computeWelchDifferenceCI(beforeVals, afterVals, 0.05);
    expect(ci3).not.toBeNull();
    expect(ci3!.diff).toBeCloseTo(2.0, 4);
    expect(ci3!.includesZero).toBe(true);
    expect(ci3!.ciLow).toBeLessThan(0);
    expect(ci3!.ciHigh).toBeGreaterThan(0);

    // Order-invariant: shuffling run order yields the exact same Welch CI.
    const ciShuffled = computeWelchDifferenceCI(
      [81.5, 78.5, 80.0],
      [83.5, 80.5, 82.0],
      0.05,
    );
    expect(ciShuffled).toEqual(ci3);

    // 9 runs each with sigma=1.5pt and +2pt mean diff -> CI strictly excludes 0.
    const repeat3 = (arr: number[]) => [...arr, ...arr, ...arr];
    const ci9 = computeWelchDifferenceCI(repeat3(beforeVals), repeat3(afterVals), 0.05);
    expect(ci9).not.toBeNull();
    expect(ci9!.includesZero).toBe(false);
    expect(ci9!.ciLow).toBeGreaterThan(0);

    // Zero variance with 0 diff -> includesZero = true (unconfirmed).
    const ciZeroSame = computeWelchDifferenceCI([500, 500, 500], [500, 500, 500]);
    expect(ciZeroSame!.zeroVariance).toBe(true);
    expect(ciZeroSame!.includesZero).toBe(true);

    // Paired CI sanity check.
    const paired = computePairedDifferenceCI([10, 20, 30], [15, 25, 35]);
    expect(paired!.diff).toBe(5);
    expect(paired!.includesZero).toBe(false);
  });

  it("fails closed on insufficient runs (including single-run), invalid comparisons, and unconfirmed CI", () => {
    const buildRuns = (
      specs: Array<{ pass1: boolean; pass2: boolean; tokens: number; turns: number }>,
    ) =>
      specs.map((s, idx) =>
        buildBenchmarkRunResult({
          runIndex: idx + 1,
          startedAt: `2026-12-23T00:0${idx}:00.000Z`,
          indentAbsorptions: 0,
          tasks: [
            makeTask("t1", s.pass1, {
              turns: Math.floor(s.turns / 2),
              uncached: Math.floor(s.tokens / 2),
              cached: 0,
              out: 0,
            }),
            makeTask("t2", s.pass2, {
              turns: s.turns - Math.floor(s.turns / 2),
              uncached: s.tokens - Math.floor(s.tokens / 2),
              cached: 0,
              out: 0,
            }),
          ],
        }),
      );

    // 1. Single-run comparison MUST be held (`insufficient_runs`), NEVER improved/regressed.
    const singleBefore = makeSuite(buildRuns([{ pass1: true, pass2: false, tokens: 1000, turns: 8 }]));
    const singleAfter = makeSuite(buildRuns([{ pass1: true, pass2: true, tokens: 500, turns: 4 }]));
    const singleGate = evaluateBenchmarkGate(singleBefore, singleAfter);
    expect(singleGate.verdict).toBe("insufficient_runs");
    expect(singleGate.reasons.join("\n")).toContain("fail-closed");

    // 2. minRuns < 2 is structurally forbidden.
    expect(() => evaluateBenchmarkGate(singleBefore, singleAfter, { minRuns: 1 })).toThrow(
      RangeError,
    );

    // 3. 2 runs vs 3 runs with default minRuns=3 -> insufficient_runs.
    const twoRunsBefore = makeSuite(
      buildRuns([
        { pass1: true, pass2: true, tokens: 1000, turns: 6 },
        { pass1: true, pass2: true, tokens: 1020, turns: 6 },
      ]),
    );
    const threeRunsAfter = makeSuite(
      buildRuns([
        { pass1: true, pass2: true, tokens: 700, turns: 4 },
        { pass1: true, pass2: true, tokens: 710, turns: 4 },
        { pass1: true, pass2: true, tokens: 690, turns: 4 },
      ]),
    );
    expect(evaluateBenchmarkGate(twoRunsBefore, threeRunsAfter).verdict).toBe(
      "insufficient_runs",
    );

    // 4. Mode mismatch (mock vs live) -> invalid_comparison.
    const threeMock = makeSuite(
      buildRuns([
        { pass1: true, pass2: true, tokens: 1000, turns: 6 },
        { pass1: true, pass2: true, tokens: 1000, turns: 6 },
        { pass1: true, pass2: true, tokens: 1000, turns: 6 },
      ]),
      { mode: "mock" },
    );
    expect(evaluateBenchmarkGate(threeMock, threeRunsAfter).verdict).toBe(
      "invalid_comparison",
    );

    // 5. Task suite mismatch -> invalid_comparison.
    const mismatchedTasks = makeSuite(
      [1, 2, 3].map((i) =>
        buildBenchmarkRunResult({
          runIndex: i,
          startedAt: `2026-12-23T00:0${i}:00.000Z`,
          indentAbsorptions: 0,
          tasks: [makeTask("other-task", true)],
        }),
      ),
    );
    expect(evaluateBenchmarkGate(threeRunsAfter, mismatchedTasks).verdict).toBe(
      "invalid_comparison",
    );

    // 6. Noisy small diff where CI includes 0 -> strictly `unconfirmed` (未確認), NEVER `improved`.
    const noisyBefore = makeSuite(
      buildRuns([
        { pass1: true, pass2: true, tokens: 900, turns: 5 },
        { pass1: true, pass2: true, tokens: 1000, turns: 6 },
        { pass1: true, pass2: true, tokens: 1100, turns: 7 },
      ]),
    );
    const noisyAfter = makeSuite(
      buildRuns([
        { pass1: true, pass2: true, tokens: 880, turns: 5 },
        { pass1: true, pass2: true, tokens: 980, turns: 6 },
        { pass1: true, pass2: true, tokens: 1080, turns: 7 },
      ]),
    );
    const noisyGate = evaluateBenchmarkGate(noisyBefore, noisyAfter);
    expect(noisyGate.verdict).toBe("unconfirmed");
    expect(formatGateResultMarkdown(noisyGate, "before.json")).toContain("unconfirmed");

    // 7. Clear significant token & turn reduction with no quality drop -> `improved`.
    const clearBefore = makeSuite(
      buildRuns([
        { pass1: true, pass2: true, tokens: 1000, turns: 8 },
        { pass1: true, pass2: true, tokens: 1010, turns: 8 },
        { pass1: true, pass2: true, tokens: 990, turns: 8 },
      ]),
    );
    const clearAfter = makeSuite(
      buildRuns([
        { pass1: true, pass2: true, tokens: 700, turns: 6 },
        { pass1: true, pass2: true, tokens: 710, turns: 6 },
        { pass1: true, pass2: true, tokens: 690, turns: 6 },
      ]),
    );
    const improvedGate = evaluateBenchmarkGate(clearBefore, clearAfter);
    expect(improvedGate.verdict).toBe("improved");
    expect(improvedGate.metrics.find((m) => m.metric === "totalTokens")?.status).toBe(
      "improved",
    );
    expect(improvedGate.metrics.find((m) => m.metric === "totalTurns")?.status).toBe(
      "improved",
    );

    // 8. Quality regression -> `regressed`.
    const regressedAfter = makeSuite(
      buildRuns([
        { pass1: false, pass2: false, tokens: 600, turns: 4 },
        { pass1: false, pass2: false, tokens: 610, turns: 4 },
        { pass1: false, pass2: false, tokens: 590, turns: 4 },
      ]),
    );
    expect(evaluateBenchmarkGate(clearBefore, regressedAfter).verdict).toBe("regressed");

    // 9. Trade-off (quality improved, tokens regressed) -> fail-closed `unconfirmed`.
    const tradeoffBefore = makeSuite(
      buildRuns([
        { pass1: true, pass2: false, tokens: 500, turns: 4 },
        { pass1: true, pass2: false, tokens: 510, turns: 4 },
        { pass1: true, pass2: false, tokens: 490, turns: 4 },
      ]),
    );
    const tradeoffAfter = makeSuite(
      buildRuns([
        { pass1: true, pass2: true, tokens: 1200, turns: 6 },
        { pass1: true, pass2: true, tokens: 1210, turns: 6 },
        { pass1: true, pass2: true, tokens: 1190, turns: 6 },
      ]),
    );
    const tradeoffGate = evaluateBenchmarkGate(tradeoffBefore, tradeoffAfter);
    expect(tradeoffGate.verdict).toBe("unconfirmed");
    expect(tradeoffGate.verdictLabelJa).toContain("トレードオフ");

    // 10. Pilot plan formatter emits mock warning when mode === "mock".
    const mockPlan = computePilotVariancePlan(threeMock);
    expect(mockPlan.recommendedRunsPerCondition).toBeNull();
    expect(formatPilotPlanMarkdown(mockPlan)).toContain("WARNING:");

    // 11. Strict Zod validation rejects malformed external JSON and normalizes legacy v1.
    expect(() => parseBenchmarkReport({ bogus: true })).toThrow();
    const legacyV1 = parseBenchmarkReport({
      mode: "mock",
      scenario: "standard",
      provider: "openai-compatible",
      model: "gpt-4.1-mini",
      modelFamily: "openai",
      maxToolOutputChars: 16000,
      totalTasks: 1,
      passedTasks: 1,
      successRate: 100,
      totalTurns: 2,
      avgTurns: 2,
      totalToolCalls: 1,
      totalToolErrors: 0,
      totalCircuitTrips: 0,
      inputTokens: 100,
      outputTokens: 20,
      cachedInputTokens: 40,
      totalTokens: 120,
      avgTokens: 120,
      elapsedMs: 50,
      tasks: [
        {
          id: "t1",
          passed: true,
          endReason: "completed",
          turns: 2,
          toolCalls: 1,
          toolErrors: 0,
          circuitTrips: 0,
          usage: { inputTokens: 100, outputTokens: 20, totalTokens: 120, cachedInputTokens: 40 },
          elapsedMs: 50,
        },
      ],
    });
    expect(legacyV1.runCount).toBe(1);
    expect(legacyV1.runs[0]!.tokens.uncachedInputTokens).toBe(60);
    expect(evaluateBenchmarkGate(legacyV1, legacyV1).verdict).toBe("insufficient_runs");
  });

  it("hardens rounding/CI consistency, pass^3 bounds, duplicate task rejection, and tampered aggregate recomputation", () => {
    // Sub-precision tiny diff that rounds to 0 MUST include 0 (fail-closed -> unconfirmed, never regressed).
    const tinyPaired = computePairedDifferenceCI([0, 0, 0], [0.00001, 0.00001, 0.00001]);
    expect(tinyPaired!.ciLow).toBe(0);
    expect(tinyPaired!.ciHigh).toBe(0);
    expect(tinyPaired!.includesZero).toBe(true);

    const tinyWelch = computeWelchDifferenceCI([0, 0, 0], [0.00001, 0.00001, 0.00001]);
    expect(tinyWelch!.includesZero).toBe(true);

    // Out-of-range passedRuns returns null (never silently clamped to 0 or 1).
    expect(computeTaskPassPowK(-1, 3, 3)).toBeNull();
    expect(computeTaskPassPowK(4, 3, 3)).toBeNull();

    // Invalid sigma throws RangeError.
    expect(() =>
      calculateRequiredRuns({ metric: "successRate", unit: "%pt", sigma: -1, mde: 2 }),
    ).toThrow(RangeError);
    expect(() =>
      calculateRequiredRuns({ metric: "successRate", unit: "%pt", sigma: Number.NaN, mde: 2 }),
    ).toThrow(RangeError);

    // Tampered external v2 report with duplicate taskId in a run MUST be rejected by Zod.
    const validRun = buildBenchmarkRunResult({
      runIndex: 1,
      startedAt: "2026-12-23T00:00:00.000Z",
      indentAbsorptions: 0,
      tasks: [makeTask("t1", true)],
    });
    const validReport = makeSuite([validRun]);
    const dupTaskPayload = {
      ...validReport,
      runs: [
        {
          ...validRun,
          totalTasks: 2,
          tasks: [makeTask("t1", true), makeTask("t1", true)],
        },
      ],
    };
    expect(() => parseBenchmarkReport(dupTaskPayload)).toThrow();

    // Tampered aggregate field in external v2 report is recomputed from validated runs.
    const tamperedAggregatePayload = {
      ...validReport,
      aggregate: {
        ...validReport.aggregate,
        meanSuccessRate: 0,
        medianTokens: 999999,
      },
    };
    const reparsed = parseBenchmarkReport(tamperedAggregatePayload);
    expect(reparsed.aggregate.meanSuccessRate).toBe(100);
    expect(reparsed.aggregate.medianTokens).toBe(validRun.tokens.totalTokens);
  });

  it("loads live benchmark settings from temp HOME or packageRoot and fails closed on missing/unconfigured providers without leaking keys", () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-bench-cfg-"));
    const fakeHome = path.join(tmpRoot, "home");
    const fakeDoppoDir = path.join(fakeHome, ".doppo");
    const fakePkg = path.join(tmpRoot, "pkg");
    const activeSecret = "dummy-active-secret-cc-12345";
    const otherSecret = "dummy-other-secret-ocg-67890";

    const dummyConfig = {
      provider: "commandcode",
      endpoint_url: "https://api.commandcode.ai/provider/v1",
      model: "deepseek/deepseek-v4.1-flash",
      api_key: activeSecret,
      provider_keys: {
        commandcode: activeSecret,
        "opencode-go": otherSecret,
      },
      provider_key_origins: {
        commandcode: "https://api.commandcode.ai",
        "opencode-go": "https://opencode.ai",
      },
      reasoning_effort: "high",
    };

    try {
      // 1. Missing config everywhere MUST throw (never silently fall back to gpt-4.1-mini).
      expect(() =>
        resolveLiveBenchmarkSettings({
          maxSteps: 12,
          homeDir: fakeHome,
          packageRoot: fakePkg,
          env: {},
        }),
      ).toThrow(/設定ファイルが見つかりません/);

      // 2. Package-local fallback matches main `doppo` CLI when ~/.doppo/harness-config.json is absent.
      fs.mkdirSync(fakePkg, { recursive: true });
      fs.writeFileSync(
        path.join(fakePkg, "harness-config.json"),
        JSON.stringify(dummyConfig, null, 2),
        "utf8",
      );
      const fromPkg = resolveLiveBenchmarkSettings({
        maxSteps: 15,
        homeDir: fakeHome,
        packageRoot: fakePkg,
        env: {},
      });
      expect(fromPkg.configPath).toBe(path.join(fakePkg, "harness-config.json"));
      expect(fromPkg.settings.provider).toBe("commandcode");
      expect(fromPkg.settings.model).toBe("deepseek/deepseek-v4.1-flash");
      expect(fromPkg.settings.endpoint_url).toBe("https://api.commandcode.ai/provider/v1");
      expect(fromPkg.settings.api_key).toBe(activeSecret);
      expect(fromPkg.settings.max_steps).toBe(15);
      expect(fromPkg.hasApiKey).toBe(true);

      // 3. ~/.doppo/harness-config.json takes priority over package-local config.
      fs.mkdirSync(fakeDoppoDir, { recursive: true });
      fs.writeFileSync(
        path.join(fakeDoppoDir, "harness-config.json"),
        JSON.stringify({ ...dummyConfig, model: "z-ai/glm-5.3-flash" }, null, 2),
        "utf8",
      );
      const fromHome = resolveLiveBenchmarkSettings({
        maxSteps: 12,
        homeDir: fakeHome,
        packageRoot: fakePkg,
        env: {},
      });
      expect(fromHome.configPath).toBe(path.join(fakeDoppoDir, "harness-config.json"));
      expect(fromHome.settings.model).toBe("z-ai/glm-5.3-flash");

      // 4. --provider switches endpoint and uses that provider's own stored key (never leaks activeSecret).
      const switched = resolveLiveBenchmarkSettings({
        maxSteps: 12,
        homeDir: fakeHome,
        packageRoot: fakePkg,
        provider: "opencode-go",
        model: "glm-5.3-flash",
        env: {},
      });
      expect(switched.settings.provider).toBe("opencode-go");
      expect(switched.settings.endpoint_url).toBe("https://opencode.ai/zen/go/v1");
      expect(switched.settings.model).toBe("glm-5.3-flash");
      expect(switched.settings.api_key).toBe(otherSecret);
      expect(switched.settings.api_key).not.toBe(activeSecret);

      // 5. Unknown provider fails explicitly without leaking secrets.
      let unknownErr = "";
      try {
        resolveLiveBenchmarkSettings({
          maxSteps: 12,
          homeDir: fakeHome,
          packageRoot: fakePkg,
          provider: "no-such-provider",
          env: {},
        });
      } catch (err) {
        unknownErr = err instanceof Error ? err.message : String(err);
      }
      expect(unknownErr).toContain("no-such-provider");
      expect(unknownErr).not.toContain(activeSecret);
      expect(unknownErr).not.toContain(otherSecret);

      // 6. Unconfigured cloud provider fails explicitly without falling back to active provider or leaking secrets.
      let missingKeyErr = "";
      try {
        resolveLiveBenchmarkSettings({
          maxSteps: 12,
          homeDir: fakeHome,
          packageRoot: fakePkg,
          provider: "deepseek",
          env: {},
        });
      } catch (err) {
        missingKeyErr = err instanceof Error ? err.message : String(err);
      }
      expect(missingKeyErr).toContain("deepseek");
      expect(missingKeyErr).not.toContain(activeSecret);
      expect(missingKeyErr).not.toContain(otherSecret);

      // 7. Endpoint redaction removes embedded credentials and query params.
      expect(
        redactEndpointForDisplay("https://user:pass@api.example.com/v1/?api_key=leak"),
      ).toBe("https://api.example.com/v1");
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });
});

describe("general tool-loop reasoning replay (Beam / DeepSeek / safety)", () => {
  it("replays emitted reasoning on subsequent tool-loop turns for Beam and any openai-compatible reasoning model, while guarding native transports, profile opt-out, and model switches", async () => {
    const beamSettings = {
      ...DEFAULT_SETTINGS,
      provider: "commandcode",
      endpoint_url: "https://api.commandcode.ai/provider/v1",
      model: "reflection/beam-contributor:free",
    };
    const deepseekSettings = {
      ...DEFAULT_SETTINGS,
      provider: "deepseek",
      endpoint_url: "https://api.deepseek.com/v1",
      model: "deepseek-reasoner",
    };
    const nativeAnthropic = {
      ...DEFAULT_SETTINGS,
      provider: "anthropic-compatible",
      endpoint_url: "https://api.anthropic.com/v1",
      model: "claude-sonnet-5-5",
    };
    const nativeOpenAI = {
      ...DEFAULT_SETTINGS,
      provider: "openai-compatible",
      endpoint_url: "https://api.openai.com/v1",
      model: "gpt-5.4",
    };
    const nativeGoogle = {
      ...DEFAULT_SETTINGS,
      provider: "gemini",
      endpoint_url: "https://generativelanguage.googleapis.com/v1beta",
      model: "gemini-3-pro",
    };

    expect(shouldReplayToolReasoning(beamSettings)).toBe(true);
    expect(shouldReplayToolReasoning(deepseekSettings)).toBe(true);
    // Profile-level opt-out disables replay cleanly.
    expect(shouldReplayToolReasoning(beamSettings, { replayToolReasoning: false })).toBe(
      false,
    );
    // Native transports requiring cryptographic signatures never receive unsigned plain-text reasoning.
    expect(shouldReplayToolReasoning(nativeAnthropic)).toBe(false);
    expect(shouldReplayToolReasoning(nativeOpenAI)).toBe(false);
    expect(shouldReplayToolReasoning(nativeGoogle)).toBe(false);

    const registry = new ToolRegistry();
    registry.register({
      name: "echo",
      description: "Echo input",
      inputSchema: z.object({ msg: z.string() }),
      execute: async (args) => ({ ok: true, output: args.msg }),
    });

    const capturedTurn2Msgs: Parameters<typeof toModelMessages>[0][] = [];
    const streamTurn = vi.fn(async (req, _onDelta, onReasoning) => {
      if (streamTurn.mock.calls.length === 1) {
        onReasoning?.("Need to inspect config first.");
        return answer("", [call("c1", "echo", JSON.stringify({ msg: "hi" }))]);
      }
      capturedTurn2Msgs.push(req.messages);
      return answer("Done.");
    });

    const { run } = setup({
      settings: beamSettings,
      registry,
      llmClient: { streamTurn },
    });
    const res = await run();
    expect(res.endReason).toBe("completed");
    expect(capturedTurn2Msgs.length).toBe(1);

    const turn2Raw = capturedTurn2Msgs[0]!;
    const assistantTurn1 = turn2Raw.find(
      (m) => m.role === "assistant" && m.calls.length > 0,
    );
    expect(assistantTurn1 && assistantTurn1.role === "assistant" ? assistantTurn1.reasoning : undefined).toBe(
      "Need to inspect config first.",
    );
    expect(
      assistantTurn1 && assistantTurn1.role === "assistant"
        ? assistantTurn1.reasoningModel
        : undefined,
    ).toBe("reflection/beam-contributor:free");

    // Same model -> wire messages include `{ type: "reasoning", text }` for `@ai-sdk/openai-compatible` -> `reasoning_content`.
    const wireSameModel = toModelMessages(turn2Raw, "openai", {
      preserveToolReasoning: shouldReplayToolReasoning(beamSettings),
      currentModel: beamSettings.model,
    });
    const wireAssistant = wireSameModel.find(
      (m) => m.role === "assistant" && Array.isArray(m.content),
    );
    expect(wireAssistant?.content).toEqual(
      expect.arrayContaining([
        { type: "reasoning", text: "Need to inspect config first." },
      ]),
    );

    // Switching to a different model mid-thread MUST NOT replay Beam's reasoning.
    const wireDifferentModel = toModelMessages(turn2Raw, "openai", {
      preserveToolReasoning: true,
      currentModel: "gpt-4.1-mini",
    });
    const wireDiffAssistant = wireDifferentModel.find(
      (m) => m.role === "assistant" && Array.isArray(m.content),
    );
    expect(
      Array.isArray(wireDiffAssistant?.content) &&
        wireDiffAssistant.content.some((p) => p.type === "reasoning"),
    ).toBe(false);

    // In official tool-loop scope, prior turn's reasoning is omitted after a subsequent user turn even for the same model.
    const nextUserTurnMsgs = [
      ...turn2Raw,
      { role: "assistant" as const, content: "Done.", calls: [] },
      { role: "user" as const, content: "Next question" },
    ];
    const wireNextTurn = toModelMessages(nextUserTurnMsgs, "openai", {
      preserveToolReasoning: true,
      reasoningScope: "tool-loop",
      currentModel: beamSettings.model,
    });
    const oldAssistant = wireNextTurn.find(
      (m) => m.role === "assistant" && Array.isArray(m.content),
    );
    expect(
      Array.isArray(oldAssistant?.content) &&
        oldAssistant.content.some((p) => p.type === "reasoning"),
    ).toBe(false);
  });

  it("emits no extra reasoning fields for non-reasoning models and preserves reasoning safely through compaction and ThreadStore", async () => {
    const plainSettings = {
      ...DEFAULT_SETTINGS,
      provider: "commandcode",
      endpoint_url: "https://api.commandcode.ai/provider/v1",
      model: "non-reasoning-model",
    };

    const registry = new ToolRegistry();
    registry.register({
      name: "echo",
      description: "Echo input",
      inputSchema: z.object({ msg: z.string() }),
      execute: async (args) => ({ ok: true, output: args.msg }),
    });

    const capturedTurn2Msgs: Parameters<typeof toModelMessages>[0][] = [];
    const streamTurn = vi.fn(async (req) => {
      if (streamTurn.mock.calls.length === 1) {
        // Model returns NO reasoning deltas at all.
        return answer("", [call("c1", "echo", JSON.stringify({ msg: "plain" }))]);
      }
      capturedTurn2Msgs.push(req.messages);
      return answer("Plain done.");
    });

    const { run, session } = setup({
      settings: plainSettings,
      registry,
      llmClient: { streamTurn },
    });
    const res = await run();
    expect(res.endReason).toBe("completed");

    const assistantTurn1 = capturedTurn2Msgs[0]!.find(
      (m) => m.role === "assistant" && m.calls.length > 0,
    );
    expect(
      assistantTurn1 && assistantTurn1.role === "assistant" ? assistantTurn1.reasoning : undefined,
    ).toBeUndefined();
    expect(
      assistantTurn1 && assistantTurn1.role === "assistant"
        ? assistantTurn1.reasoningModel
        : undefined,
    ).toBeUndefined();

    const wirePlain = toModelMessages(capturedTurn2Msgs[0]!, "openai", {
      preserveToolReasoning: shouldReplayToolReasoning(plainSettings),
      currentModel: plainSettings.model,
    });
    const wireAssistant = wirePlain.find(
      (m) => m.role === "assistant" && Array.isArray(m.content),
    );
    expect(
      Array.isArray(wireAssistant?.content) &&
        wireAssistant.content.every((p) => p.type !== "reasoning"),
    ).toBe(true);

    // Compaction preserves active-turn reasoning & reasoningModel verbatim in `recent`.
    const compSession = new Session();
    compSession.push({ role: "user", content: "old turn 1" });
    compSession.push({ role: "assistant", content: "old ans 1", calls: [] });
    compSession.push({ role: "user", content: "old turn 2" });
    compSession.push({ role: "assistant", content: "old ans 2", calls: [] });
    compSession.push({ role: "user", content: "active turn" });
    compSession.push({
      role: "assistant",
      content: null,
      calls: [call("r1", "echo", "{}")],
      reasoning: "beam active thought",
      reasoningModel: "reflection/beam-contributor:free",
    });
    compSession.push({ role: "tool", id: "r1", name: "echo", output: "ok" });
    compSession.compact("## 1. summary", 1);
    const compactedAssistant = compSession.messages.find(
      (m) => m.role === "assistant" && m.calls.length > 0,
    );
    expect(
      compactedAssistant && compactedAssistant.role === "assistant"
        ? { r: compactedAssistant.reasoning, m: compactedAssistant.reasoningModel }
        : null,
    ).toEqual({ r: "beam active thought", m: "reflection/beam-contributor:free" });

    // ThreadStore round-trip preserves reasoning + reasoningModel across both tool-call and non-tool-call assistant turns (PR #2 full-history spec).
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-reason-store-"));
    try {
      const storePath = path.join(tmpDir, "threads.json");
      const store = new ThreadStore(storePath);
      const thread = store.createThread();
      thread.session.messages = [...compSession.messages];
      store.save();
      // Also persist a non-tool-call assistant message with reasoning on disk to verify full-history preservation.
      const disk = JSON.parse(fs.readFileSync(storePath, "utf8")) as {
        threads: Array<{ messages: Array<Record<string, unknown>> }>;
      };
      disk.threads[0]!.messages.push({
        role: "assistant",
        content: "final text",
        calls: [],
        reasoning: "final turn reasoning preserved",
        reasoningModel: "reflection/beam-contributor:free",
      });
      fs.writeFileSync(storePath, JSON.stringify(disk, null, 2), "utf8");

      const reloaded = new ThreadStore(storePath);
      const restored = reloaded.getThread(thread.id)!.session;
      const restoredToolTurn = restored.messages.find(
        (m) => m.role === "assistant" && m.calls.length > 0,
      );
      const restoredFinalTurn = restored.messages.find(
        (m) => m.role === "assistant" && m.calls.length === 0,
      );
      expect(
        restoredToolTurn && restoredToolTurn.role === "assistant"
          ? { r: restoredToolTurn.reasoning, m: restoredToolTurn.reasoningModel }
          : null,
      ).toEqual({ r: "beam active thought", m: "reflection/beam-contributor:free" });
      expect(
        restoredFinalTurn && restoredFinalTurn.role === "assistant"
          ? { r: restoredFinalTurn.reasoning, m: restoredFinalTurn.reasoningModel }
          : null,
      ).toEqual({
        r: "final turn reasoning preserved",
        m: "reflection/beam-contributor:free",
      });
      // Keep original session usage non-empty sanity check.
      expect(session.messages.length).toBeGreaterThan(0);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });
});

describe("tool ordering & assertive scope statements", () => {
  it("places every narrow read/search/TS-symbol/edit tool before bash and enforces concise scope statements", () => {
    const defaultTools = createDefaultRegistry().list();
    const defaultNames = defaultTools.map((t) => t.name);
    const bashIndex = defaultNames.indexOf("bash");
    expect(bashIndex).toBeGreaterThan(0);

    const narrowToolsBeforeBash = [
      "repo_overview",
      "read_file",
      "read_files",
      "list_dir",
      "find_files",
      "grep_search",
      "file_outline",
      "go_to_definition",
      "find_references",
      "edit_file",
      "edit_range",
      "apply_patch",
      "write_file",
      "read_image",
      "read_url",
    ];
    for (const name of narrowToolsBeforeBash) {
      const idx = defaultNames.indexOf(name);
      expect(idx, `${name} must exist`).toBeGreaterThanOrEqual(0);
      expect(idx, `${name} must appear before bash`).toBeLessThan(bashIndex);
    }

    // `edit_file` MUST appear before `edit_range` (default vs large-file/long-replacement tool).
    expect(defaultNames.indexOf("edit_file")).toBeLessThan(defaultNames.indexOf("edit_range"));
    const workerNames = createWorkerRegistry()
      .list()
      .map((t) => t.name);
    expect(workerNames.indexOf("edit_file")).toBeGreaterThanOrEqual(0);
    expect(workerNames.indexOf("edit_file")).toBeLessThan(workerNames.indexOf("edit_range"));

    // Auditor registry also places all read/search/TS-symbol tools before bash.
    const auditorNames = createAuditorRegistry()
      .list()
      .map((t) => t.name);
    const auditorBashIdx = auditorNames.indexOf("bash");
    expect(auditorBashIdx).toBe(auditorNames.length - 1);

    // Narrow tools assert default/preference over bash; `edit_range` uses a scoped large-file/long-replacement statement.
    const byName = new Map(defaultTools.map((t) => [t.name, t.description]));
    for (const name of [
      "read_file",
      "read_files",
      "list_dir",
      "find_files",
      "grep_search",
      "file_outline",
      "go_to_definition",
      "find_references",
      "edit_file",
      "apply_patch",
      "write_file",
    ]) {
      const desc = byName.get(name) ?? "";
      expect(desc, `${name} scope`).toContain("既定ツール");
      expect(desc, `${name} bash preference`).toContain("bash より常にこちら");
    }
    const editFileDesc = byName.get("edit_file") ?? "";
    expect(editFileDesc).toContain("大ファイル・長い置換は edit_range");
    const editRangeDesc = byName.get("edit_range") ?? "";
    expect(editRangeDesc).toContain("大ファイル・長い置換・行範囲が明確な時に使う");
    expect(editRangeDesc).toContain("edit_file が既定");
    expect(editRangeDesc).toContain("bash より常にこちら");
    expect(editRangeDesc).not.toContain("既定ツール");

    for (const plat of ["win32", "linux"] as const) {
      const bashDesc = bashDescriptionForPlatform(plat);
      expect(bashDesc).toContain("ファイルの読み取り・編集・検索には使わない");
    }

    // All model families align promptDirective: edit_file default (openai: apply_patch + edit_file), edit_range only for large/long/clear line-range edits.
    const familySamples = [
      { provider: "anthropic-compatible", model: "claude-sonnet-5-5", compat_provider: "" },
      { provider: "openai-compatible", model: "gpt-4.1-mini", compat_provider: "" },
      { provider: "gemini", model: "gemini-3-pro", compat_provider: "" },
      { provider: "deepseek", model: "deepseek-chat", compat_provider: "" },
      { provider: "custom", model: "qwen3-coder", compat_provider: "custom" },
      { provider: "commandcode", model: "glm-5.3-flash", compat_provider: "" },
    ] as const;
    for (const sample of familySamples) {
      const profile = getModelProfile(sample);
      expect(profile.preferredEditTool, sample.model).not.toBe("edit_range");
      expect(profile.promptDirective, sample.model).toContain("edit_file を既定");
      expect(profile.promptDirective, sample.model).toContain(
        "大ファイル・長い置換・行範囲が明確な時だけ使う",
      );
    }
  });
});

describe("verified selection (edit_range) mock LLM regressions & adaptive metrics", () => {
  function createVerifiedSelectionRegistry(): ToolRegistry {
    const registry = new ToolRegistry();
    registry.register(createReadFileTool());
    registry.register(createEditFileTool());
    registry.register(createEditRangeTool());
    registry.register(createBashTool());
    return registry;
  }

  it("verifies normal apply, ±3 shift absorption, single-end mismatch rejection with real line numbers, no partial batch apply, checkpoints, verify_on_success, and per-edit-tool metrics via mock LLM", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-vs-mock-llm-"));
    try {
      const targetA = path.join(tmpDir, "calc.mjs");
      const targetB = path.join(tmpDir, "helper.mjs");
      const testScript = path.join(tmpDir, "check.mjs");
      fs.writeFileSync(
        targetA,
        [
          "// header 1",
          "// header 2",
          "export function compute(x) {",
          "  const base = x + 1;",
          "  return base;",
          "}",
          "export const VERSION = 1;",
          "",
        ].join("\n"),
        "utf8",
      );
      fs.writeFileSync(
        targetB,
        "export const LABEL = 'old';\nexport const SCALE = 2;\n",
        "utf8",
      );
      fs.writeFileSync(
        testScript,
        [
          "import assert from 'node:assert/strict';",
          "import { compute, VERSION } from './calc.mjs';",
          "import { LABEL, SCALE } from './helper.mjs';",
          "assert.equal(compute(4), 8);",
          "assert.equal(VERSION, 2);",
          "assert.equal(LABEL, 'new');",
          "assert.equal(SCALE, 10);",
          "console.log('VS_ALL_OK');",
        ].join("\n") + "\n",
        "utf8",
      );

      const checkpoints = new CheckpointStore();
      const metricsPath = path.join(tmpDir, "adaptive-metrics.jsonl");
      const metricsWriter = new JsonlAdaptiveMetricsWriter(metricsPath);
      const seenSystems: string[] = [];

      const streamTurn = vi
        .fn()
        // Turn 1: read both files
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          return answer("", [
            call("r1", "read_file", JSON.stringify({ path: "calc.mjs" })),
            call("r2", "read_file", JSON.stringify({ path: "helper.mjs" })),
          ]);
        })
        // Turn 2: ±3 shift absorbed (requested L1-L4, actual L3-L6, shift = +2)
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          return answer("", [
            call(
              "e-shift",
              "edit_range",
              JSON.stringify({
                path: "calc.mjs",
                start_line: 1,
                end_line: 4,
                start_text: "export function compute(x) {",
                end_text: "}",
                new_content:
                  "export function compute(x) {\n  const base = x * 2;\n  return base;\n}",
              }),
            ),
          ]);
        })
        // Turn 3: single-end mismatch on helper.mjs (start matches L1, end mismatches L2) -> rejected with real line numbers
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          return answer("", [
            call(
              "e-one-end",
              "edit_range",
              JSON.stringify({
                path: "helper.mjs",
                start_line: 1,
                end_line: 2,
                start_text: "export const LABEL = 'old';",
                end_text: "export const SCALE = 999;",
                new_content: "export const LABEL = 'new';\nexport const SCALE = 10;",
              }),
            ),
          ]);
        })
        // Turn 4: batch edit where hunk 0 is valid (calc.mjs L7) and hunk 1 has single-end mismatch (helper.mjs) -> ZERO files modified
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          return answer("", [
            call(
              "e-batch-fail",
              "edit_range",
              JSON.stringify({
                edits: [
                  {
                    path: "calc.mjs",
                    start_line: 7,
                    end_line: 7,
                    start_text: "export const VERSION = 1;",
                    end_text: "export const VERSION = 1;",
                    new_content: "export const VERSION = 2;",
                  },
                  {
                    path: "helper.mjs",
                    start_line: 1,
                    end_line: 2,
                    start_text: "export const LABEL = 'old';",
                    end_text: "export const NON_EXISTENT = 0;",
                    new_content: "export const LABEL = 'new';\nexport const SCALE = 10;",
                  },
                ],
              }),
            ),
          ]);
        })
        // Turn 5: corrected atomic batch + verify_on_success -> applies both files and runs node check.mjs skipping 1 model call
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          // Assert Turn 4 left calc.mjs untouched (no partial batch application).
          expect(fs.readFileSync(targetA, "utf8")).toContain("export const VERSION = 1;");
          expect(fs.readFileSync(targetB, "utf8")).toContain("export const LABEL = 'old';");
          return answer("", [
            call(
              "e-batch-ok",
              "edit_range",
              JSON.stringify({
                edits: [
                  {
                    path: "calc.mjs",
                    start_line: 7,
                    end_line: 7,
                    start_text: "export const VERSION = 1;",
                    end_text: "export const VERSION = 1;",
                    new_content: "export const VERSION = 2;",
                  },
                  {
                    path: "helper.mjs",
                    start_line: 1,
                    end_line: 2,
                    start_text: "export const LABEL = 'old';",
                    end_text: "export const SCALE = 2;",
                    new_content: "export const LABEL = 'new';\nexport const SCALE = 10;",
                  },
                ],
                verify_on_success: { command: "node check.mjs" },
              }),
            ),
          ]);
        })
        // Turn 6: final answer
        .mockImplementationOnce(async (req: { system: string }) => {
          seenSystems.push(req.system);
          return answer("edit_range で修正し、VS_ALL_OK を確認しました。");
        });

      const { run, session, events } = setup({
        rootDir: tmpDir,
        registry: createVerifiedSelectionRegistry(),
        checkpointStore: checkpoints,
        adaptiveMetrics: metricsWriter,
        settings: {
          ...DEFAULT_SETTINGS,
          provider: "deepseek",
          model: "deepseek-chat",
          bash_approval: "dangerous",
          max_steps: 10,
          auto_compaction: false,
        },
        llmClient: { streamTurn },
      });

      const result = await run();
      expect(result.endReason).toBe("completed");
      expect(result.skippedModelCalls).toBe(1);
      expect(sanitizeToolPairing(session.messages).repaired).toBe(0);

      // Static system prompt remained byte-identical across all turns.
      expect(seenSystems.length).toBe(6);
      for (const sys of seenSystems) {
        expect(sys).toBe(DEFAULT_SETTINGS.system_prompt);
      }

      // Check tool messages: shift absorbed, single-end mismatch returned real lines, batch rejected atomically, verify_on_success ran.
      const msgOf = (id: string) => {
        const m = session.messages.find((msg) => msg.role === "tool" && msg.id === id);
        return m && m.role === "tool" ? m.output : "";
      };
      expect(msgOf("e-shift")).toContain("+2行ずれ吸収");
      expect(msgOf("e-one-end")).toContain("end_line L2 mismatch");
      expect(msgOf("e-one-end")).toContain("L2: export const SCALE = 2;");
      expect(msgOf("e-one-end")).toContain("start_text の実在行: L1");
      expect(msgOf("e-batch-fail")).toContain("no files were modified");
      expect(msgOf("e-batch-ok")).toContain("VS_ALL_OK");
      expect(msgOf("e-batch-ok")).toContain("skipped 1 model call");

      // File changes were recorded for edit_range.
      const fileChangeEvents = events.filter((e) => e.type === "file-change");
      expect(fileChangeEvents.length).toBeGreaterThanOrEqual(3);

      // Adaptive metrics tracked edit_range separately with first-attempt success rate, shift absorptions, and failure categories.
      const entries = fs
        .readFileSync(metricsPath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as AdaptiveMetricEntry);
      const summary = summarizeAdaptiveMetrics(entries).deepseek!;
      expect(summary.shiftAbsorptions).toBe(1);
      expect(summary.editTools.edit_range).toBeDefined();
      expect(summary.editTools.edit_range!.calls).toBe(4);
      expect(summary.editTools.edit_range!.successes).toBe(2);
      expect(summary.editTools.edit_range!.failures).toBe(2);
      // Episodes:
      // 1) calc.mjs (e-shift): 1st attempt -> ok
      // 2) helper.mjs (e-one-end): 1st attempt -> fail
      // 3) calc.mjs|helper.mjs (e-batch-fail -> e-batch-ok): 1st attempt -> fail, retry -> ok
      // => 1st-attempt successes = 1 / 3 (33.3%)
      expect(summary.editTools.edit_range!.firstAttempts).toBe(3);
      expect(summary.editTools.edit_range!.firstAttemptSuccesses).toBe(1);
      expect(summary.editTools.edit_range!.firstAttemptSuccessRate).toBe(33.3);
      expect(summary.editTools.edit_range!.failureCounts.boundary_mismatch).toBe(2);
      expect(summary.editTools.edit_range!.matchModes.shifted).toBe(1);
      expect(summary.editTools.edit_range!.matchModes.exact).toBe(1);

      // Checkpoints captured edit_range writes and can roll back cleanly to original pre-edit contents.
      const cps = checkpoints.list(tmpDir);
      expect(cps.length).toBeGreaterThanOrEqual(2);
      const oldestCp = cps[cps.length - 1]!;
      const rb = checkpoints.rollbackTo(oldestCp.id, tmpDir);
      expect(rb.ok).toBe(true);
      expect(fs.readFileSync(targetA, "utf8")).toContain("const base = x + 1;");
      expect(fs.readFileSync(targetA, "utf8")).toContain("export const VERSION = 1;");
      expect(fs.readFileSync(targetB, "utf8")).toContain("export const LABEL = 'old';");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    }
  });

  it("keeps edit_range available across every model family and cleanly pins single format for A/B via editFormat", () => {
    const baseRegistry = createDefaultRegistry();
    const samples = [
      { provider: "anthropic-compatible", model: "claude-sonnet-5-5", compat_provider: "" },
      { provider: "openai-compatible", model: "gpt-4.1-mini", compat_provider: "" },
      { provider: "gemini", model: "gemini-3-pro", compat_provider: "" },
      { provider: "deepseek", model: "deepseek-chat", compat_provider: "" },
      { provider: "custom", model: "qwen3-coder", compat_provider: "custom" },
      { provider: "commandcode", model: "glm-5.3-flash", compat_provider: "" },
    ] as const;

    for (const sample of samples) {
      const profile = getModelProfile(sample);
      const adapted = adaptRegistryForModel(baseRegistry, profile);
      // Common across all models: edit_range & edit_file are never gated by model availability.
      expect(adapted.has("edit_range"), sample.model).toBe(true);
      expect(adapted.has("edit_file"), sample.model).toBe(true);

      // Pinning editFormat to "edit_range" removes edit_file & apply_patch and switches promptDirective.
      const pinnedRangeProfile = applyEditFormatToProfile(profile, "edit_range");
      const pinnedRangeReg = filterRegistryForEditFormat(adapted, "edit_range");
      expect(pinnedRangeReg.has("edit_range")).toBe(true);
      expect(pinnedRangeReg.has("edit_file")).toBe(false);
      expect(pinnedRangeReg.has("apply_patch")).toBe(false);
      expect(pinnedRangeProfile.preferredEditTool).toBe("edit_range");
      expect(pinnedRangeProfile.promptDirective).toContain("edit_range");
      expect(pinnedRangeProfile.promptDirective).not.toContain("edit_file");

      // Pinning editFormat to "edit_file" removes edit_range & apply_patch and switches promptDirective.
      const pinnedFileProfile = applyEditFormatToProfile(profile, "edit_file");
      const pinnedFileReg = filterRegistryForEditFormat(adapted, "edit_file");
      expect(pinnedFileReg.has("edit_file")).toBe(true);
      expect(pinnedFileReg.has("edit_range")).toBe(false);
      expect(pinnedFileReg.has("apply_patch")).toBe(false);
      expect(pinnedFileProfile.preferredEditTool).toBe("edit_file");
      expect(pinnedFileProfile.promptDirective).toContain("edit_file");
      expect(pinnedFileProfile.promptDirective).not.toContain("edit_range");
    }
  });
});
