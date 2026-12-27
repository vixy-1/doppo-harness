import { describe, expect, it } from "vitest";
import { ContextManager, estimateTokens, pruneOldToolOutputs, truncateHeadTail } from "../src/core/context-manager.js";
import { applyAssistantReasoningField, toModelMessages } from "../src/core/llm-client.js";
import { Session } from "../src/core/session.js";
import type { Msg } from "../src/core/types.js";

const call = (id: string) => ({ id, name: "read_file", arguments: '{"path":"notes.txt"}' });

describe("model context", () => {
  it("enforces the output cap on Unicode, including the omission marker", () => {
    const input = "始😀" + "𠮷".repeat(250) + "😺終";
    const result = truncateHeadTail(input, 60);
    expect(result.truncated).toBe(true);
    expect(Array.from(result.text).length).toBeLessThanOrEqual(60);
    expect(result.text).toMatch(/^始😀/u);
    expect(result.text).toMatch(/😺終$/u);
    expect(result.text).toContain("省略");
  });

  it("clips numbered output on complete lines and reports the omitted lines", () => {
    const lines = Array.from({ length: 200 }, (_, i) => (i + 1) + " | const example = 42;");
    const result = truncateHeadTail(lines.join("\n"), 220);
    const [head, tail] = result.text.split(/\n…\(\d+ 文字 \/ \d+ 行省略\)…\n/u);
    expect(tail).toBeDefined();
    expect(Array.from(result.text).length).toBeLessThanOrEqual(220);
    const kept = [...head!.split("\n"), ...tail!.split("\n")];
    expect(kept.every((line) => lines.includes(line))).toBe(true);
    expect(result.text).toContain((lines.length - kept.length) + " 行省略");
    expect(truncateHeadTail("😀".repeat(30), 1)).toEqual({ text: "😀", truncated: true });
  });

  it("keeps native tool call/result pairs coherent across compaction and prompt building", () => {
    const session = new Session();
    for (const id of ["first", "second", "third"]) {
      session.push({ role: "user", content: "inspect " + id });
      session.push({ role: "assistant", content: null, calls: [call(id)] });
      session.push({ role: "tool", name: "read_file", id, output: "file contents" });
    }
    session.compact("Previous work was summarized.", 2);
    const { messages } = new ContextManager().buildPrompt("system", session);
    const pairs = messages.flatMap((message, index) =>
      message.role === "assistant"
        ? message.calls.map(({ id }) => [id, messages[index + 1]])
        : [],
    );
    expect(pairs).toEqual([
      ["second", expect.objectContaining({ role: "tool", id: "second" })],
      ["third", expect.objectContaining({ role: "tool", id: "third" })],
    ]);
  });

  it("prunes old tool output while retaining fresh output and tool IDs", () => {
    const assistant = (id: string): Msg => ({ role: "assistant", content: null, calls: [call(id)] });
    const tool = (id: string): Msg => ({ role: "tool", id, name: "read_file", output: "内容\n".repeat(2000) });
    const messages = [assistant("old"), tool("old"), assistant("recent"), tool("recent")];
    const pruned = pruneOldToolOutputs(messages, { keepRecentTurns: 1 });
    expect(pruned.messages[1]).toMatchObject({ id: "old", output: expect.stringContaining("[pruned tool output:") });
    expect(pruned.messages[3]).toBe(messages[3]);
    expect(estimateTokens(pruned.messages)).toBeLessThan(estimateTokens(messages));
  });

  it("keeps image attachments inside the paired result sent to native tool providers", () => {
    const messages: Msg[] = [
      { role: "assistant", content: null, calls: [{ ...call("picture"), name: "read_image" }] },
      {
        role: "tool", id: "picture", name: "read_image", output: "screenshot",
        images: [{ base64: "aW1hZ2U=", mediaType: "image/png" }],
      },
    ];
    const model = toModelMessages(messages);
    expect(model[1]).toMatchObject({
      role: "tool",
      content: [{
        type: "tool-result", toolCallId: "picture",
        output: { type: "content", value: [{ type: "text", text: "screenshot" }, { type: "file-data", mediaType: "image/png" }] },
      }],
    });
  });

  it("carries reasoning on every earlier assistant turn for DeepSeek-family providers", () => {
    const messages: Msg[] = [
      { role: "user", content: "first" },
      { role: "assistant", content: "answer one", calls: [], reasoning: "thought one" },
      { role: "user", content: "second" },
      { role: "assistant", content: "answer two", calls: [] },
      { role: "user", content: "third" },
      {
        role: "assistant", content: null, reasoning: "thought three",
        calls: [{ id: "c1", name: "read_file", arguments: '{"path":"a.txt"}' }],
      },
    ];
    const model = toModelMessages(messages, "openai", { preserveToolReasoning: true });
    const assistants = model.filter((m) => m.role === "assistant");
    expect(assistants).toHaveLength(3);
    expect(assistants[0]).toMatchObject({
      content: [{ type: "reasoning", text: "thought one" }, { type: "text", text: "answer one" }],
    });
    expect(assistants[1]).toMatchObject({
      content: [{ type: "reasoning", text: "" }, { type: "text", text: "answer two" }],
    });
    expect(assistants[2]).toMatchObject({
      content: [
        { type: "reasoning", text: "thought three" },
        { type: "tool-call", toolCallId: "c1", toolName: "read_file" },
      ],
    });
  });

  it("does not inject reasoning parts for providers that do not replay it", () => {
    const model = toModelMessages([
      { role: "assistant", content: "plain", calls: [], reasoning: "private thought" },
    ]);
    expect(model).toEqual([{ role: "assistant", content: "plain" }]);
  });

  it("keeps prior-turn reasoning out of DeepSeek's active tool loop scope", () => {
    const model = toModelMessages(
      [
        { role: "user", content: "old" },
        { role: "assistant", content: "old answer", calls: [], reasoning: "old thought" },
        { role: "user", content: "now" },
        {
          role: "assistant", content: null, reasoning: "active thought",
          calls: [{ id: "c1", name: "read_file", arguments: "{}" }],
        },
      ],
      "openai",
      { preserveToolReasoning: true, reasoningScope: "tool-loop" },
    );
    const assistants = model.filter((m) => m.role === "assistant");
    expect(assistants[0]).toEqual({ role: "assistant", content: "old answer" });
    expect(assistants[1]).toMatchObject({
      content: [
        { type: "reasoning", text: "active thought" },
        { type: "tool-call", toolCallId: "c1" },
      ],
    });
  });

  it("replays provider-signed thinking blocks and signed tool calls", () => {
    const model = toModelMessages([
      {
        role: "assistant", content: "answer", calls: [], reasoning: "think",
        reasoningProviderMetadata: { anthropic: { signature: "sig-1" } },
      },
      {
        role: "assistant", content: null, reasoning: "plan",
        reasoningProviderMetadata: { anthropic: { signature: "sig-2" } },
        calls: [{
          id: "c1", name: "read_file", arguments: "{}",
          providerMetadata: { google: { thoughtSignature: "thought-1" } },
        }],
      },
    ]);
    expect(model[0]).toMatchObject({
      role: "assistant",
      content: [
        { type: "reasoning", text: "think", providerOptions: { anthropic: { signature: "sig-1" } } },
        { type: "text", text: "answer" },
      ],
    });
    expect(model[1]).toMatchObject({
      role: "assistant",
      content: [
        { type: "reasoning", text: "plan", providerOptions: { anthropic: { signature: "sig-2" } } },
        {
          type: "tool-call", toolCallId: "c1", toolName: "read_file",
          providerOptions: { google: { thoughtSignature: "thought-1" } },
        },
      ],
    });
  });

  it("normalizes the assistant reasoning field to each provider's spelling", () => {
    const body = {
      messages: [
        { role: "user", content: "hi" },
        { role: "assistant", content: "a", reasoning_content: "thought" },
        { role: "assistant", content: "b" },
      ],
    };
    const deepseek = applyAssistantReasoningField(body, "reasoning_content");
    expect(deepseek.messages).toEqual([
      { role: "user", content: "hi" },
      { role: "assistant", content: "a", reasoning_content: "thought" },
      { role: "assistant", content: "b", reasoning_content: "" },
    ]);
    const openrouter = applyAssistantReasoningField(
      { messages: [{ role: "assistant", content: "a", reasoning_content: "thought" }] },
      "reasoning",
    );
    expect(openrouter.messages).toEqual([
      { role: "assistant", content: "a", reasoning: "thought" },
    ]);
  });
});
