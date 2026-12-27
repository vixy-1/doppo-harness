import crypto from "node:crypto";
import { createAnthropic } from "@ai-sdk/anthropic";
import { createGoogleGenerativeAI } from "@ai-sdk/google";
import { createOpenAI } from "@ai-sdk/openai";
import { createOpenAICompatible } from "@ai-sdk/openai-compatible";
import {
  streamText,
  type LanguageModel,
  type ModelMessage,
  type SystemModelMessage,
  type ToolSet,
} from "ai";
import type { ProviderOptions } from "@ai-sdk/provider-utils";
import {
  normalizeEndpointBaseUrl,
  type Settings,
} from "../config/settings.js";
import { resolveReasoningEffort } from "../config/model-catalog.js";
import {
  detectModelFamily,
  getModelProfile,
  isReasoningCapableModel,
  type ModelProfile,
} from "./model-adapter.js";
import {
  filterProviderMetadataForTransport,
  redactProviderSignaturesFromError,
  sanitizeProviderMetadata,
} from "./provider-metadata.js";
import {
  isEphemeralContextMessage,
  sanitizeTurnUsage,
  type Msg,
  type ToolCall,
  type TurnUsage,
} from "./types.js";

export type NativeTransportKind =
  | "anthropic"
  | "openai"
  | "google"
  | "openai-compatible";

type TransportSettings = Pick<
  Settings,
  "provider" | "endpoint_url" | "model" | "compat_provider"
>;

function endpointHostname(raw: string | undefined): string | null {
  const value = (raw ?? "").trim();
  if (!value) return null;
  try {
    return new URL(normalizeEndpointBaseUrl(value)).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function isOpenCodeProvider(provider: string, host: string | null): boolean {
  return (
    provider === "opencode-go" ||
    provider === "opencode-zen" ||
    host === "opencode.ai"
  );
}

function resolveOpenCodeTransport(model: string): NativeTransportKind {
  const normalized = (model ?? "")
    .trim()
    .toLowerCase()
    .replace(/^opencode(?:-go|-zen)?\//, "");
  if (
    normalized.startsWith("claude-") ||
    normalized.startsWith("qwen") ||
    normalized === "minimax-m3"
  ) {
    return "anthropic";
  }
  if (
    normalized.startsWith("gpt-") ||
    normalized.startsWith("o1") ||
    normalized.startsWith("o3") ||
    normalized.startsWith("o4") ||
    normalized.startsWith("grok-4") ||
    normalized.startsWith("subq-") ||
    normalized.startsWith("muse-")
  ) {
    return "openai";
  }
  if (normalized.startsWith("gemini-")) {
    return "google";
  }
  return "openai-compatible";
}

function resolveOpenCodeBaseUrl(
  rawEndpoint: string,
  transport: NativeTransportKind,
): string {
  const trimmed = rawEndpoint.trim().replace(/\/+$/, "");
  if (/^https:\/\/opencode\.ai\/zen\/go\/v1$/i.test(trimmed)) {
    if (transport === "anthropic") {
      return "https://opencode.ai/inference/go/anthropic/v1";
    }
    if (transport === "google") {
      return "https://opencode.ai/inference/go/google/v1beta";
    }
    return "https://opencode.ai/inference/go/openai/v1";
  }
  return trimmed;
}

export function resolveNativeTransport(
  settings: TransportSettings,
): NativeTransportKind {
  const provider = (settings.provider ?? "").trim().toLowerCase();
  const rawEndpoint = (settings.endpoint_url ?? "").trim();
  const host = endpointHostname(rawEndpoint);

  if (isOpenCodeProvider(provider, host)) {
    return resolveOpenCodeTransport(settings.model);
  }
  if (provider === "anthropic-compatible") {
    if (!rawEndpoint || host === "api.anthropic.com") return "anthropic";
    return "openai-compatible";
  }
  if (provider === "openai-compatible") {
    if (host === "api.openai.com") return "openai";
    return "openai-compatible";
  }
  if (provider === "gemini") {
    if (host === "generativelanguage.googleapis.com") return "google";
    return "openai-compatible";
  }
  return "openai-compatible";
}

export function normalizeAnthropicBaseUrl(url: string): string {
  const trimmed = url.trim().replace(/\/+$/, "");
  if (!trimmed) return "https://api.anthropic.com/v1";
  return trimmed
    .replace(/\/(messages|chat\/completions)$/i, "")
    .replace(/\/+$/, "");
}

export function normalizeGoogleBaseUrl(url: string): string {
  const trimmed = url.trim().replace(/\/+$/, "");
  if (!trimmed) return "https://generativelanguage.googleapis.com/v1beta";
  return trimmed.replace(/\/openai$/i, "").replace(/\/+$/, "");
}

export function anthropicThinkingBudgetForEffort(
  effort: string,
): number | null {
  switch (effort.trim().toLowerCase()) {
    case "low":
      return 4096;
    case "medium":
      return 10240;
    case "high":
      return 16384;
    case "xhigh":
    case "max":
      return 32000;
    default:
      return null;
  }
}

function googleThinkingBudgetForEffort(effort: string): number | null {
  switch (effort.trim().toLowerCase()) {
    case "minimal":
      return 1024;
    case "low":
      return 4096;
    case "medium":
      return 8192;
    case "high":
      return 16384;
    case "xhigh":
    case "max":
      return 24576;
    default:
      return null;
  }
}

export function applyAnthropicMessageCacheBreakpoint(
  messages: ModelMessage[],
): ModelMessage[] {
  let targetIndex = -1;
  for (let i = messages.length - 1; i >= 0; i--) {
    const role = messages[i]!.role;
    if (role === "user" || role === "tool") {
      targetIndex = i;
      break;
    }
  }
  return messages.map((message, index) => {
    if (index !== targetIndex) return message;
    return {
      ...message,
      providerOptions: {
        ...(message.providerOptions ?? {}),
        anthropic: {
          ...((message.providerOptions?.anthropic ?? {}) as Record<
            string,
            unknown
          >),
          cacheControl: { type: "ephemeral" },
        },
      },
    } as ModelMessage;
  });
}

/**
 * The installed native provider packages expose the v4 language-model
 * specification while the installed `ai` core consumes v3. Their wire shapes
 * are compatible, so present a v4 model to the SDK as v3. Non-v4 objects
 * (including test doubles) pass through untouched.
 */
function asAiSdkV3Model(model: unknown): LanguageModel {
  if (
    !model ||
    typeof model !== "object" ||
    (model as { specificationVersion?: string }).specificationVersion !== "v4"
  ) {
    return model as LanguageModel;
  }
  return new Proxy(model as Record<PropertyKey, unknown>, {
    get(target, prop) {
      if (prop === "specificationVersion") return "v3";
      const value = Reflect.get(target, prop, target);
      return typeof value === "function" ? value.bind(target) : value;
    },
  }) as unknown as LanguageModel;
}

function isOpenAIResponsesModel(model: string): boolean {
  const lower = model.toLowerCase();
  return [
    "gpt-5",
    "gpt-6",
    "o1",
    "o3",
    "o4",
    "codex",
    "grok-4",
    "subq-",
    "muse-",
  ].some((marker) => lower.includes(marker));
}

function buildNativeProviderOptions(
  settings: Settings,
  transport: Exclude<NativeTransportKind, "openai-compatible">,
): ProviderOptions | undefined {
  if (transport === "anthropic") {
    const budgetTokens = anthropicThinkingBudgetForEffort(
      settings.reasoning_effort,
    );
    if (budgetTokens === null) return undefined;
    return {
      anthropic: {
        thinking: { type: "enabled", budgetTokens },
      },
    };
  }
  if (transport === "openai") {
    const resolved = resolveReasoningEffort(
      settings.provider,
      settings.model,
      settings.reasoning_effort,
      settings.compat_provider,
    );
    if (!resolved) return undefined;
    return {
      openai: { reasoningEffort: resolved.wireEffort },
    };
  }
  const thinkingBudget = googleThinkingBudgetForEffort(
    settings.reasoning_effort,
  );
  if (thinkingBudget === null) return undefined;
  return {
    google: {
      thinkingConfig: { thinkingBudget, includeThoughts: true },
    },
  };
}

/**
 * Maps a configured reasoning effort to the provider request options, or
 * `undefined` when the effort is "none"/unsupported and no extra parameter must
 * be sent. Kept separate so the mapping is unit-testable without the SDK.
 */
export function buildReasoningProviderOptions(
  settings: Pick<Settings, "provider" | "model" | "reasoning_effort"> & {
    compat_provider?: string;
  },
): Record<string, Record<string, string>> | undefined {
  const resolved = resolveReasoningEffort(
    settings.provider,
    settings.model,
    settings.reasoning_effort,
    settings.compat_provider,
  );
  if (!resolved) return undefined;
  // OpenAI-compatible transports forward this as `reasoning_effort` in the body.
  return { openaiCompatible: { reasoningEffort: resolved.wireEffort } };
}

/**
 * Whether the configured transport can honor Anthropic-style prompt caching.
 * The openai-compatible transport only forwards a top-level `cache_control`
 * (the OpenRouter auto-breakpoint convention) and Anthropic's own OpenAI
 * compatibility endpoint rejects unknown fields, so this is deliberately
 * limited to a Claude model reached through OpenRouter.
 */
export function supportsAnthropicPromptCaching(settings: Settings): boolean {
  if (detectModelFamily(settings) !== "claude") return false;
  const provider = (settings.provider ?? "").toLowerCase();
  const endpoint = (settings.endpoint_url ?? "").toLowerCase();
  return provider === "openrouter" || endpoint.includes("openrouter.ai");
}

/**
 * Request-level provider options that ask OpenRouter to cache the whole
 * conversation prefix (system prompt plus in-progress history). The
 * `@ai-sdk/openai-compatible` transport spreads this namespace onto the
 * top-level request body, matching OpenRouter's automatic-breakpoint schema.
 * Returns `undefined` for every transport that must not receive the field.
 */
export function buildPromptCacheProviderOptions(
  settings: Settings,
): { harnessOpenaiCompatible: { cache_control: { type: "ephemeral" } } } | undefined {
  if (!supportsAnthropicPromptCaching(settings)) return undefined;
  return {
    harnessOpenaiCompatible: { cache_control: { type: "ephemeral" } },
  };
}

/**
 * Returns the system prompt unchanged for openai-compatible transports. The
 * native Anthropic transport returns a SystemModelMessage carrying a prompt
 * cache breakpoint so the system prompt is cached across turns.
 */
export function buildSystemMessage(
  system: string,
  settings: Settings,
): string | SystemModelMessage {
  if (resolveNativeTransport(settings) === "anthropic") {
    return {
      role: "system",
      content: system,
      providerOptions: { anthropic: { cacheControl: { type: "ephemeral" } } },
    };
  }
  return system;
}

export interface LlmTurnRequest {
  system: string;
  messages: Msg[];
  tools: ToolSet;
  maxTokens: number;
  abortSignal: AbortSignal;
}

export interface LlmTurnResult {
  text: string;
  toolCalls: ToolCall[];
  usage: TurnUsage;
}

/**
 * Called for each reasoning/thinking token so the UI can render it live, and
 * for metadata-only reasoning parts (e.g. Anthropic's signature delta, which
 * carries an empty text delta but the signature needed to replay the block).
 */
export type ReasoningDeltaHandler = (
  text: string,
  providerMetadata?: Record<string, unknown>,
) => void;

export interface LlmClient {
  streamTurn(
    req: LlmTurnRequest,
    onDelta: (text: string) => void,
    onReasoning?: ReasoningDeltaHandler,
  ): Promise<LlmTurnResult>;
}

/**
 * The subset of the AI SDK `fullStream` parts this client reacts to. Kept as a
 * narrow structural type so the consumer is testable without the SDK runtime.
 */
export type LlmStreamPart =
  | {
      type: "text-delta";
      text: string;
      providerMetadata?: Record<string, unknown> | undefined;
    }
  | {
      type: "reasoning-start" | "reasoning-delta" | "reasoning-end";
      text?: string;
      providerMetadata?: Record<string, unknown> | undefined;
    }
  | { type: "error"; error: unknown }
  | {
      type: string;
      text?: string;
      error?: unknown;
      providerMetadata?: Record<string, unknown> | undefined;
    };

/**
 * Drains a stream of AI SDK parts, forwarding text and reasoning deltas to their
 * handlers, and returns the concatenated assistant text. Distinct from the SDK's
 * `textStream` because it also surfaces `reasoning-delta` (thinking) events and
 * turns stream `error` parts into thrown errors instead of silent truncation.
 */
export async function consumeStreamParts(
  stream: AsyncIterable<LlmStreamPart>,
  handlers: {
    onDelta: (text: string) => void;
    onReasoning?: ReasoningDeltaHandler;
    abortSignal?: AbortSignal;
  },
): Promise<string> {
  const { abortSignal } = handlers;
  if (abortSignal?.aborted) return "";

  let text = "";
  let finished = false;
  const iterator = stream[Symbol.asyncIterator]();
  const consume = async (): Promise<void> => {
    while (!abortSignal?.aborted) {
      const next = await iterator.next();
      if (next.done) {
        finished = true;
        return;
      }
      if (abortSignal?.aborted) return;
      const part = next.value;
      if (part.type === "text-delta" && part.text) {
        text += part.text;
        handlers.onDelta(part.text);
      } else if (
        (part.type === "reasoning-start" ||
          part.type === "reasoning-delta" ||
          part.type === "reasoning-end") &&
        (part.text || part.providerMetadata)
      ) {
        // Metadata can arrive on reasoning-start (redacted thinking), with an
        // empty reasoning-delta (Anthropic `signature_delta`), or on reasoning-end.
        handlers.onReasoning?.(part.text ?? "", part.providerMetadata);
      } else if (part.type === "error") {
        throw toStreamError(part.error);
      }
    }
  };

  let onAbort: (() => void) | undefined;
  try {
    if (!abortSignal) {
      await consume();
    } else {
      const cancelled = new Promise<void>((resolve) => {
        onAbort = () => resolve();
        abortSignal.addEventListener("abort", onAbort, { once: true });
      });
      await Promise.race([consume(), cancelled]);
    }
  } finally {
    if (onAbort) abortSignal?.removeEventListener("abort", onAbort);
    if (!finished) {
      // A stuck async iterator may queue return() behind its pending next().
      void Promise.resolve().then(() => iterator.return?.()).catch(() => undefined);
    }
  }
  return text;
}

/** Normalizes an `error` stream part into a real Error with a useful message. */
function toStreamError(value: unknown): Error {
  if (value instanceof Error) {
    const scrubbed = redactProviderSignaturesFromError(value.message);
    return scrubbed === value.message ? value : new Error(scrubbed);
  }
  if (
    value !== null &&
    typeof value === "object" &&
    "message" in value &&
    typeof (value as { message?: unknown }).message === "string"
  ) {
    return new Error(
      redactProviderSignaturesFromError((value as { message: string }).message),
    );
  }
  return new Error(redactProviderSignaturesFromError(String(value)));
}

function safeParseJson(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return {};
  }
}

/**
 * Whether the current transport + model profile should replay plain-text
 * `reasoning` parts (`reasoning_content`) on active tool-loop assistant turns.
 *
 * Enabled for every model on the `"openai-compatible"` transport unless its
 * `ModelProfile` explicitly opts out (`replayToolReasoning: false`). Native
 * Anthropic / OpenAI / Google transports require cryptographic signatures or
 * opaque item IDs rather than plain-text `reasoning_content`, so unsigned
 * reasoning is never forwarded there (safe across mid-thread model switches).
 */
export function shouldReplayToolReasoning(
  settings: TransportSettings,
  profile: Pick<ModelProfile, "replayToolReasoning"> = getModelProfile(settings),
): boolean {
  if (!profile.replayToolReasoning) return false;
  return resolveNativeTransport(settings) === "openai-compatible";
}

export function toModelMessages(
  messages: Msg[],
  toolProtocol: "openai" | "text" = "openai",
  opts: {
    preserveToolReasoning?: boolean;
    /**
     * "all" keeps `reasoning_content` on every assistant turn when the thread
     * has reasoning (Command Code / Beam / OpenRouter gateways require presence
     * across the whole history). "tool-loop" keeps it only inside the active
     * user turn (official DeepSeek guidance: prior turns must omit it).
     */
    reasoningScope?: "all" | "tool-loop";
    currentModel?: string;
    /** Active native transport; scopes providerOptions to matching provider namespaces. */
    transport?: NativeTransportKind;
  } = {},
): ModelMessage[] {
  const isTextMode = toolProtocol === "text";
  const preserveToolReasoning = opts.preserveToolReasoning === true;
  const reasoningScope = opts.reasoningScope ?? "all";
  const currentModel = opts.currentModel?.trim() || undefined;
  let lastUserIndex = -1;
  if (preserveToolReasoning && reasoningScope === "tool-loop") {
    for (let idx = messages.length - 1; idx >= 0; idx--) {
      const candidate = messages[idx]!;
      if (candidate.role === "user" && !isEphemeralContextMessage(candidate)) {
        lastUserIndex = idx;
        break;
      }
    }
  }
  // Only pad empty `reasoning` on turns lacking reasoning when this thread
  // actually has at least one matching reasoning-bearing assistant turn so
  // non-reasoning OpenAI-compatible models never receive synthetic empty parts.
  const hasAnyMatchingReasoning =
    preserveToolReasoning &&
    reasoningScope === "all" &&
    messages.some(
      (msg) =>
        msg.role === "assistant" &&
        typeof msg.reasoning === "string" &&
        msg.reasoning.trim().length > 0 &&
        (currentModel === undefined ||
          msg.reasoningModel === undefined ||
          msg.reasoningModel === currentModel),
    );
  type AssistantPart =
    | { type: "text"; text: string }
    | { type: "reasoning"; text: string; providerOptions?: ProviderOptions }
    | {
        type: "tool-call";
        toolCallId: string;
        toolName: string;
        input: unknown;
        providerOptions?: ProviderOptions;
      };
  const out: ModelMessage[] = [];
  for (let i = 0; i < messages.length; i++) {
    const m = messages[i]!;
    const reasoningInScope =
      preserveToolReasoning && (reasoningScope === "all" || i > lastUserIndex);
    switch (m.role) {
      case "system":
        out.push({ role: "system", content: m.content });
        break;
      case "user":
        if (m.images && m.images.length > 0) {
          out.push({
            role: "user",
            content: [
              { type: "text", text: m.content },
              ...m.images.map((img) => ({
                type: "image" as const,
                image: img.base64,
                mediaType: img.mediaType,
              })),
            ],
          });
        } else {
          out.push({ role: "user", content: m.content });
        }
        break;
      case "assistant": {
        const content = m.content ?? "";
        const reasoningMatchesModel =
          currentModel === undefined ||
          m.reasoningModel === undefined ||
          m.reasoningModel === currentModel;
        const filteredReasoningMeta = reasoningMatchesModel
          ? filterProviderMetadataForTransport(
              m.reasoningProviderMetadata,
              opts.transport,
            )
          : undefined;
        const hasOwnReasoning =
          typeof m.reasoning === "string" && m.reasoning.trim().length > 0;
        const emitPlainReasoning =
          reasoningInScope &&
          reasoningMatchesModel &&
          (hasOwnReasoning ||
            (reasoningScope === "all" && hasAnyMatchingReasoning));

        if (isTextMode || m.calls.length === 0) {
          if (emitPlainReasoning) {
            // Keep HEAD's empty-content guard for OpenAI-compatible gateways:
            // never emit an assistant turn with empty text and no tool calls
            // unless provider-signed metadata (e.g. redacted_thinking) is present.
            if (!content.trim() && filteredReasoningMeta === undefined) break;
            const parts: AssistantPart[] = [
              {
                type: "reasoning",
                text: m.reasoning ?? "",
                ...(filteredReasoningMeta !== undefined
                  ? { providerOptions: filteredReasoningMeta as ProviderOptions }
                  : {}),
              },
            ];
            if (content) parts.push({ type: "text", text: content });
            out.push({ role: "assistant", content: parts });
            break;
          }
          if (filteredReasoningMeta !== undefined) {
            // Replay the provider-signed thinking block (Anthropic signature /
            // redacted thinking). Text alone cannot be sent back: the provider
            // validates the signature on every follow-up.
            const parts: AssistantPart[] = [
              {
                type: "reasoning",
                text: m.reasoning ?? "",
                providerOptions: filteredReasoningMeta as ProviderOptions,
              },
            ];
            if (content) parts.push({ type: "text", text: content });
            out.push({ role: "assistant", content: parts });
            break;
          }
          // OpenAI-compatible providers reject an assistant message with empty
          // content and no tool calls. Such a message (including whitespace-only
          // text) carries no information, so drop it (the empty-turn nudge path
          // would otherwise persist one).
          if (!content.trim()) break;
          out.push({ role: "assistant", content });
          break;
        }
        const parts: AssistantPart[] = [];
        // `@ai-sdk/openai-compatible` converts a `reasoning` part into wire-level
        // `reasoning_content`. Replay it when in scope and matching the active
        // model, or replay provider-signed thinking blocks on native transports.
        if (emitPlainReasoning) {
          parts.push({
            type: "reasoning",
            text: m.reasoning ?? "",
            ...(filteredReasoningMeta !== undefined
              ? { providerOptions: filteredReasoningMeta as ProviderOptions }
              : {}),
          });
        } else if (filteredReasoningMeta !== undefined) {
          parts.push({
            type: "reasoning",
            text: m.reasoning ?? "",
            providerOptions: filteredReasoningMeta as ProviderOptions,
          });
        }
        if (m.content) {
          parts.push({ type: "text", text: m.content });
        }
        for (const c of m.calls) {
          const filteredCallMeta = reasoningMatchesModel
            ? filterProviderMetadataForTransport(
                c.providerMetadata,
                opts.transport,
              )
            : undefined;
          parts.push({
            type: "tool-call",
            toolCallId: c.id,
            toolName: c.name,
            input: safeParseJson(c.arguments),
            ...(filteredCallMeta !== undefined
              ? { providerOptions: filteredCallMeta as ProviderOptions }
              : {}),
          });
        }
        out.push({ role: "assistant", content: parts });
        break;
      }
      case "tool":
        if (isTextMode) {
          const text = `TOOL RESULT (${m.name})\n${m.output}`;
          if (m.images && m.images.length > 0) {
            out.push({
              role: "user",
              content: [
                { type: "text", text },
                ...m.images.map((img) => ({
                  type: "image" as const,
                  image: img.base64,
                  mediaType: img.mediaType,
                })),
              ],
            });
          } else {
            out.push({ role: "user", content: text });
          }
          break;
        }
        out.push({
          role: "tool",
          content: [
            {
              type: "tool-result",
              toolCallId: m.id,
              toolName: m.name,
              output:
                m.images && m.images.length > 0
                  ? {
                      type: "content",
                      value: [
                        { type: "text", text: m.output },
                        ...m.images.map((img) => ({
                          type: "file-data" as const,
                          data: img.base64,
                          mediaType: img.mediaType,
                        })),
                      ],
                    }
                  : { type: "text", value: m.output },
            },
          ],
        });
        break;
    }
  }
  return out;
}

/**
 * Ensures every assistant message in a wire request carries the provider's
 * thinking field (`reasoning` for OpenRouter, `reasoning_content` for
 * Command Code / DeepSeek-family gateways), renaming the other spelling when
 * AI SDK emitted it. Presence matters across the whole history: providers
 * reject a follow-up whose earlier assistant turn omits the field.
 */
export function applyAssistantReasoningField(
  args: Record<string, unknown>,
  field: "reasoning" | "reasoning_content",
): Record<string, unknown> {
  const rawMessages = args.messages;
  if (!Array.isArray(rawMessages)) return args;
  const other = field === "reasoning" ? "reasoning_content" : "reasoning";
  args.messages = rawMessages.map((message) => {
    if (
      message === null ||
      typeof message !== "object" ||
      (message as { role?: unknown }).role !== "assistant"
    ) {
      return message;
    }
    const copy: Record<string, unknown> = { ...(message as Record<string, unknown>) };
    if (other in copy) {
      const value = copy[other];
      if ((copy[field] === undefined || copy[field] === "") && typeof value === "string") {
        copy[field] = value;
      }
      delete copy[other];
    }
    if (!(field in copy)) copy[field] = "";
    return copy;
  });
  return args;
}

/**
 * Creates a Vercel AI SDK Core v6 LLM client. Uses native provider transports
 * for direct Anthropic, OpenAI, and Google Gemini endpoints and falls back to
 * the OpenAI-compatible transport for every other provider/proxy.
 */
export function createAiSdkLlmClient(settings: Settings): LlmClient {
  const transport = resolveNativeTransport(settings);
  const openCode = isOpenCodeProvider(
    (settings.provider ?? "").trim().toLowerCase(),
    endpointHostname(settings.endpoint_url),
  );
  const extraHeaders = openCode
    ? { "x-opencode-session": `doppo-${crypto.randomUUID()}` }
    : undefined;
  const effectiveEndpoint = openCode
    ? resolveOpenCodeBaseUrl(settings.endpoint_url, transport)
    : settings.endpoint_url;
  const providerName = (settings.provider ?? "").trim().toLowerCase();
  const host = endpointHostname(settings.endpoint_url);
  const officialDeepSeek =
    (providerName === "deepseek" ||
      (providerName === "custom" &&
        (settings.compat_provider ?? "").trim().toLowerCase() === "deepseek")) &&
    (host === null || host === "api.deepseek.com");
  const preserveToolReasoning = shouldReplayToolReasoning(settings);
  const reasoningScope: "all" | "tool-loop" = officialDeepSeek
    ? "tool-loop"
    : "all";
  // Only force-patch missing `reasoning`/`reasoning_content` fields on
  // OpenAI-compatible gateways when the configured model actually reasons
  // (DeepSeek family or reasoning-capable model); non-reasoning models stay
  // untouched.
  const needsGatewayReasoningPresence =
    preserveToolReasoning &&
    reasoningScope === "all" &&
    transport === "openai-compatible" &&
    (detectModelFamily(settings) === "deepseek" ||
      isReasoningCapableModel(settings));
  const assistantReasoningField: "reasoning" | "reasoning_content" | null =
    needsGatewayReasoningPresence
      ? providerName === "openrouter" ||
        (host ?? "").includes("openrouter.ai")
        ? "reasoning"
        : "reasoning_content"
      : null;

  let model: LanguageModel;
  if (transport === "anthropic") {
    const anthropic = createAnthropic({
      apiKey: settings.api_key || "no-key",
      baseURL: normalizeAnthropicBaseUrl(effectiveEndpoint),
      ...(extraHeaders ? { headers: extraHeaders } : {}),
    });
    model = asAiSdkV3Model(anthropic(settings.model));
  } else if (transport === "openai") {
    const openai = createOpenAI({
      apiKey: settings.api_key || "no-key",
      baseURL: effectiveEndpoint,
      ...(extraHeaders ? { headers: extraHeaders } : {}),
    });
    model = asAiSdkV3Model(
      isOpenAIResponsesModel(settings.model)
        ? openai.responses(settings.model)
        : openai.chat(settings.model),
    );
  } else if (transport === "google") {
    const google = createGoogleGenerativeAI({
      apiKey: settings.api_key || "no-key",
      baseURL: normalizeGoogleBaseUrl(effectiveEndpoint),
      ...(extraHeaders ? { headers: extraHeaders } : {}),
    });
    model = asAiSdkV3Model(google(settings.model));
  } else {
    const apiKey = settings.api_key.trim();
    const provider = createOpenAICompatible({
      name: "harness-openai-compatible",
      baseURL: normalizeEndpointBaseUrl(effectiveEndpoint),
      ...(apiKey ? { apiKey } : {}),
      ...(extraHeaders ? { headers: extraHeaders } : {}),
      // Cloud providers need `stream_options.include_usage` to emit token usage
      // (including cache reads) on streaming responses; local endpoints may reject
      // it, so it is enabled only for non-custom providers.
      ...(settings.provider !== "custom" ? { includeUsage: true } : {}),
      // Providers such as Beam reject a follow-up with
      // `Missing required parameter: 'messages[N].reasoning_content'` when ANY
      // assistant turn omits it. AI SDK drops an empty reasoning part, so patch
      // every assistant message missing the field to `""` before the request is
      // sent.
      ...(assistantReasoningField !== null
        ? {
            transformRequestBody: (args: Record<string, unknown>) => {
              return applyAssistantReasoningField(args, assistantReasoningField);
            },
          }
        : {}),
    });
    model = provider.chatModel(settings.model);
  }

  const providerOptions: ProviderOptions | undefined =
    transport === "openai-compatible"
      ? {
          ...buildReasoningProviderOptions(settings),
          ...buildPromptCacheProviderOptions(settings),
        }
      : buildNativeProviderOptions(settings, transport);
  const hasProviderOptions =
    providerOptions !== undefined && Object.keys(providerOptions).length > 0;

  return {
    async streamTurn(req, onDelta, onReasoning) {
      const hasTools = Object.keys(req.tools).length > 0;
      const baseMessages = toModelMessages(req.messages, settings.tool_protocol, {
        preserveToolReasoning,
        reasoningScope,
        currentModel: settings.model,
        transport,
      });
      const messages =
        transport === "anthropic"
          ? applyAnthropicMessageCacheBreakpoint(baseMessages)
          : baseMessages;
      const result = streamText({
        model,
        ...(req.system.trim()
          ? { system: buildSystemMessage(req.system, settings) }
          : {}),
        messages,
        ...(hasTools ? { tools: req.tools, toolChoice: "auto" as const } : {}),
        maxOutputTokens: req.maxTokens,
        abortSignal: req.abortSignal,
        ...(hasProviderOptions ? { providerOptions } : {}),
      });

      // Capture the derived SDK promises exactly once and attach noop
      // rejection handlers RIGHT AWAY — before awaiting the stream body — so
      // an aborted/errored stream can never surface as Node's
      // `unhandledRejection` while (or after) the stream is consumed.
      const toolCallsPromise = Promise.resolve(result.toolCalls);
      const totalUsagePromise = Promise.resolve(result.totalUsage);
      void toolCallsPromise.catch(() => undefined);
      void totalUsagePromise.catch(() => undefined);

      const text = await consumeStreamParts(result.fullStream, {
        onDelta,
        ...(onReasoning !== undefined ? { onReasoning } : {}),
        abortSignal: req.abortSignal,
      });

      // On abort, the SDK's toolCalls/totalUsage promises may never settle. Do
      // not touch them when already aborted: return whatever text streamed so
      // far and stop.
      if (req.abortSignal.aborted) {
        return {
          text,
          toolCalls: [],
          usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
        };
      }

      const settled = await new Promise<
        | { aborted: true }
        | {
            aborted: false;
            rawToolCalls: Awaited<typeof toolCallsPromise>;
            rawUsage: Awaited<typeof totalUsagePromise>;
          }
      >((resolve, reject) => {
        const onAbort = (): void => {
          // Suppress any late rejection once we stop waiting on these promises.
          void toolCallsPromise.catch(() => undefined);
          void totalUsagePromise.catch(() => undefined);
          resolve({ aborted: true });
        };
        if (req.abortSignal.aborted) {
          onAbort();
          return;
        }
        req.abortSignal.addEventListener("abort", onAbort, { once: true });
        Promise.all([toolCallsPromise, totalUsagePromise]).then(
          ([rawToolCalls, rawUsage]) => {
            req.abortSignal.removeEventListener("abort", onAbort);
            resolve({ aborted: false, rawToolCalls, rawUsage });
          },
          (err) => {
            req.abortSignal.removeEventListener("abort", onAbort);
            if (req.abortSignal.aborted) {
              resolve({ aborted: true });
            } else {
              reject(err);
            }
          },
        );
      });

      if (settled.aborted) {
        return {
          text,
          toolCalls: [],
          usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
        };
      }

      const { rawToolCalls, rawUsage } = settled;
      const fallbackPrefix = crypto.randomBytes(4).toString("hex");
      const toolCalls: ToolCall[] = (rawToolCalls ?? []).map((tc, i) => {
        const safeMeta = sanitizeProviderMetadata(tc.providerMetadata);
        return {
          id: tc.toolCallId || `call_${fallbackPrefix}_${i}`,
          name: tc.toolName,
          arguments:
            typeof tc.input === "string"
              ? tc.input
              : JSON.stringify(tc.input ?? {}),
          ...(safeMeta !== undefined ? { providerMetadata: safeMeta } : {}),
        };
      });

      const cachedInputTokens =
        rawUsage?.inputTokenDetails?.cacheReadTokens ??
        rawUsage?.cachedInputTokens;
      const usage = sanitizeTurnUsage({
        ...(rawUsage?.inputTokens !== undefined
          ? { inputTokens: rawUsage.inputTokens }
          : {}),
        ...(rawUsage?.outputTokens !== undefined
          ? { outputTokens: rawUsage.outputTokens }
          : {}),
        ...(rawUsage?.totalTokens !== undefined
          ? { totalTokens: rawUsage.totalTokens }
          : {}),
        ...(cachedInputTokens !== undefined ? { cachedInputTokens } : {}),
      });

      return {
        text,
        toolCalls,
        usage,
      };
    },
  };
}
