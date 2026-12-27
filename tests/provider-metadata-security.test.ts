import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { z } from "zod";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { runAgentLoop } from "../src/core/agent-loop.js";
import { ContextManager, estimateTokens } from "../src/core/context-manager.js";
import {
  consumeStreamParts,
  toModelMessages,
  type LlmStreamPart,
} from "../src/core/llm-client.js";
import {
  MAX_METADATA_SERIALIZED_BYTES,
  mergeProviderMetadata,
  redactProviderSignaturesFromError,
  sanitizeProviderMetadata,
} from "../src/core/provider-metadata.js";
import { Session } from "../src/core/session.js";
import { ThreadStore } from "../src/core/thread-store.js";
import type { Msg } from "../src/core/types.js";
import { JsonlLogger } from "../src/observability/jsonl-logger.js";
import { ToolRegistry } from "../src/tools/index.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-sig-sec-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("PR #2 provider signature security & leakage hardening", () => {
  it("strips providerMetadata from JsonlLogger turn logs and scrubs signatures from error logs", async () => {
    const dir = makeTempDir();
    const logger = new JsonlLogger(dir, "sig-leak-check");
    const registry = new ToolRegistry();
    registry.register({
      name: "ping",
      description: "Ping",
      inputSchema: z.object({}),
      execute: async () => ({ ok: true, output: "pong" }),
    });

    let step = 0;
    const session = new Session();
    session.push({ role: "user", content: "ping once" });

    await runAgentLoop({
      session,
      settings: { ...DEFAULT_SETTINGS, model: "gemini-3-pro", max_steps: 4 },
      rootDir: dir,
      registry,
      contextManager: new ContextManager(),
      logger,
      abortSignal: new AbortController().signal,
      emit: () => undefined,
      llmClient: {
        async streamTurn(_req, _onDelta, onReasoning) {
          step += 1;
          if (step === 1) {
            onReasoning?.("thinking", {
              anthropic: { signature: "SECRET_ANTHROPIC_SIG_9876543210" },
            });
            return {
              text: "",
              toolCalls: [
                {
                  id: "c1",
                  name: "ping",
                  arguments: "{}",
                  providerMetadata: {
                    google: {
                      thoughtSignature: "SECRET_GEMINI_THOUGHT_SIG_1234567890",
                    },
                  },
                },
              ],
              usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
            };
          }
          return {
            text: "Done.",
            toolCalls: [],
            usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
          };
        },
      },
    });

    await logger.write({
      type: "session_end",
      timestamp: new Date().toISOString(),
      reason: "error",
      totalTurns: 1,
      totalUsage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
      error:
        'provider rejected {"signature":"SECRET_ERR_SIG_ABCDEFGHIJKLMNOP"}',
    });

    const logContent = fs.readFileSync(logger.filePath, "utf8");
    expect(logContent).not.toContain("SECRET_GEMINI_THOUGHT_SIG_1234567890");
    expect(logContent).not.toContain("SECRET_ANTHROPIC_SIG_9876543210");
    expect(logContent).not.toContain("SECRET_ERR_SIG_ABCDEFGHIJKLMNOP");
    expect(logContent).not.toContain("providerMetadata");
    expect(logContent).toContain("[REDACTED_SIGNATURE]");

    // Session itself still preserves the signatures for context resend
    const assistant = session.messages.find(
      (m) => m.role === "assistant" && m.calls.length > 0,
    );
    expect(assistant && assistant.role === "assistant" ? assistant.calls[0]?.providerMetadata : undefined).toEqual({
      google: { thoughtSignature: "SECRET_GEMINI_THOUGHT_SIG_1234567890" },
    });
  });

  it("writes threads.json with owner-only 0o600 permissions and rejects prototype-polluting/oversized metadata", () => {
    const dir = makeTempDir();
    const storePath = path.join(dir, "secure-data", "threads.json");
    const store = new ThreadStore(storePath);
    const thread = store.recordUserMessage("hello");
    thread.session.push({
      role: "assistant",
      content: "hi",
      calls: [],
      reasoning: "thought",
      reasoningModel: "claude-sonnet-5-5",
      reasoningProviderMetadata: { anthropic: { signature: "sig-ok" } },
    });
    store.touchThread(thread.id);

    if (process.platform !== "win32") {
      const stat = fs.statSync(storePath);
      expect(stat.mode & 0o777).toBe(0o600);
    }

    // Prototype pollution & unknown namespaces rejected cleanly
    const evil = JSON.parse(
      '{"__proto__":{"polluted":true},"evilProvider":{"x":1},"anthropic":{"signature":"ok","constructor":"bad"}}',
    ) as Record<string, unknown>;
    const sanitized = sanitizeProviderMetadata(evil);
    expect(sanitized).toEqual({ anthropic: { signature: "ok" } });
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();

    // Oversized blob rejected
    const oversized = {
      anthropic: { redactedData: "A".repeat(MAX_METADATA_SERIALIZED_BYTES + 1024) },
    };
    expect(sanitizeProviderMetadata(oversized)).toBeUndefined();

    // mergeProviderMetadata preserves prototype safety
    const merged = mergeProviderMetadata(
      { anthropic: { redactedData: "r1" } },
      JSON.parse('{"__proto__":{"pwn":1},"anthropic":{"signature":"s1"}}') as Record<string, unknown>,
    );
    expect(merged).toEqual({ anthropic: { redactedData: "r1", signature: "s1" } });
    expect(({} as Record<string, unknown>).pwn).toBeUndefined();
  });

  it("isolates providerOptions by active transport and model id (no cross-provider or cross-model signature leakage)", () => {
    const msgs: Msg[] = [
      {
        role: "assistant",
        content: "step",
        reasoning: "plan",
        reasoningModel: "claude-sonnet-5-5",
        reasoningProviderMetadata: { anthropic: { signature: "anthropic-sig" } },
        calls: [
          {
            id: "c1",
            name: "read_file",
            arguments: "{}",
            providerMetadata: { google: { thoughtSignature: "gemini-sig" } },
          },
        ],
      },
    ];

    // On anthropic transport (same model): keeps anthropic signature, drops google thoughtSignature
    const onAnthropic = toModelMessages(msgs, "openai", {
      transport: "anthropic",
      currentModel: "claude-sonnet-5-5",
    });
    expect(onAnthropic[0]).toMatchObject({
      content: [
        {
          type: "reasoning",
          text: "plan",
          providerOptions: { anthropic: { signature: "anthropic-sig" } },
        },
        { type: "text", text: "step" },
        { type: "tool-call", toolCallId: "c1", toolName: "read_file" },
      ],
    });
    const anthropicCallPart = Array.isArray(onAnthropic[0]?.content)
      ? onAnthropic[0].content.find((p) => p.type === "tool-call")
      : undefined;
    expect(anthropicCallPart && "providerOptions" in anthropicCallPart).toBe(false);

    // On google transport (same model): drops anthropic thinking signature, keeps google thoughtSignature
    const onGoogle = toModelMessages(msgs, "openai", {
      transport: "google",
      currentModel: "claude-sonnet-5-5",
    });
    expect(
      Array.isArray(onGoogle[0]?.content) &&
        onGoogle[0].content.some((p) => p.type === "reasoning"),
    ).toBe(false);
    expect(onGoogle[0]).toMatchObject({
      content: [
        { type: "text", text: "step" },
        {
          type: "tool-call",
          toolCallId: "c1",
          providerOptions: { google: { thoughtSignature: "gemini-sig" } },
        },
      ],
    });

    // On model switch (different currentModel): drops BOTH reasoning and tool-call signatures
    const onDifferentModel = toModelMessages(msgs, "openai", {
      transport: "anthropic",
      currentModel: "claude-opus-5",
    });
    expect(
      Array.isArray(onDifferentModel[0]?.content) &&
        onDifferentModel[0].content.some((p) => p.type === "reasoning"),
    ).toBe(false);

    // On openai-compatible transport: strips foreign native signatures completely
    const onOpenAiCompat = toModelMessages(msgs, "openai", {
      transport: "openai-compatible",
      preserveToolReasoning: false,
      currentModel: "claude-sonnet-5-5",
    });
    expect(
      Array.isArray(onOpenAiCompat[0]?.content) &&
        onOpenAiCompat[0].content.some((p) => p.type === "reasoning"),
    ).toBe(false);
  });

  it("captures reasoning-end metadata, drops corrupted over-cap signed pairs, scrubs stream errors, and counts metadata tokens", async () => {
    // 1. reasoning-end metadata captured
    const seen: Array<{ text: string; metadata?: Record<string, unknown> }> = [];
    const parts: LlmStreamPart[] = [
      { type: "reasoning-delta", text: "step" },
      {
        type: "reasoning-end",
        providerMetadata: { anthropic: { signature: "end-sig-1" } },
      },
    ];
    await consumeStreamParts(
      {
        async *[Symbol.asyncIterator]() {
          for (const p of parts) yield p;
        },
      },
      {
        onDelta: () => undefined,
        onReasoning: (text, metadata) =>
          seen.push({ text, ...(metadata ? { metadata } : {}) }),
      },
    );
    expect(seen).toEqual([
      { text: "step" },
      { text: "", metadata: { anthropic: { signature: "end-sig-1" } } },
    ]);

    // 2. Signature-integrity guard: over-128k signed thinking drops both text + signature
    const dir = makeTempDir();
    const session = new Session();
    session.push({ role: "user", content: "think very long" });
    await runAgentLoop({
      session,
      settings: { ...DEFAULT_SETTINGS, model: "claude-sonnet-5-5", max_steps: 2 },
      rootDir: dir,
      registry: new ToolRegistry(),
      contextManager: new ContextManager(),
      logger: { filePath: "", async write() {} },
      abortSignal: new AbortController().signal,
      emit: () => undefined,
      llmClient: {
        async streamTurn(_req, onDelta, onReasoning) {
          onReasoning?.("x".repeat(130_000));
          onReasoning?.("", { anthropic: { signature: "invalid-if-truncated" } });
          onDelta?.("Final.");
          return {
            text: "Final.",
            toolCalls: [],
            usage: { inputTokens: 10, outputTokens: 5, totalTokens: 15 },
          };
        },
      },
    });
    const assistant = session.messages.find((m) => m.role === "assistant");
    expect(assistant && assistant.role === "assistant" ? assistant.reasoning : undefined).toBeUndefined();
    expect(
      assistant && assistant.role === "assistant"
        ? assistant.reasoningProviderMetadata
        : undefined,
    ).toBeUndefined();

    // 3. Redacts signatures in JSON, escaped JSON, and key=value error text & counts nested metadata in estimateTokens
    expect(
      redactProviderSignaturesFromError(
        'bad request {"thoughtSignature":"ABCDEF1234567890ABCDEF"}',
      ),
    ).toContain("[REDACTED_SIGNATURE]");
    expect(
      redactProviderSignaturesFromError(
        'nested \\"signature\\":\\"ESCAPED_SECRET_SIG_1234567890\\" and redactedContent=RAW_KV_SECRET_BLOB_9876543210',
      ),
    ).not.toMatch(/ESCAPED_SECRET_SIG|RAW_KV_SECRET_BLOB/);

    const baseTok = estimateTokens(
      [{ role: "assistant", content: "ok", calls: [] }],
      "",
    );
    const withMetaTok = estimateTokens(
      [
        {
          role: "assistant",
          content: "ok",
          calls: [
            {
              id: "c1",
              name: "t",
              arguments: "{}",
              providerMetadata: { google: { thoughtSignature: "S".repeat(4000) } },
            },
          ],
          reasoningProviderMetadata: {
            anthropic: { redactedData: [["R".repeat(4000)]] },
          },
        },
      ],
      "",
    );
    expect(withMetaTok).toBeGreaterThan(baseTok + 1500);
  });
});
