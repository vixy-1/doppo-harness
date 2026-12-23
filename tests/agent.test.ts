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
import { consumeStreamParts, type LlmStreamPart } from "../src/core/llm-client.js";
import { resolveEffectiveMaxTokens } from "../src/core/model-adapter.js";
import { Session } from "../src/core/session.js";
import { runSubagent } from "../src/core/subagent.js";
import {
  isConclusiveAnswer,
  isEmptyTurn,
  isUnfinishedTurn,
} from "../src/core/turn-recovery.js";
import type { HarnessEvent, ToolCall } from "../src/core/types.js";
import { createApplyPatchTool } from "../src/tools/apply-patch.js";
import { createReadFileTool } from "../src/tools/read-file.js";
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
