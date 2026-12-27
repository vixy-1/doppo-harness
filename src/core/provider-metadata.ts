import type { ToolCall } from "./types.js";

/**
 * Validated, prototype-safe handling of provider-specific thinking & tool-call
 * metadata (e.g. Anthropic `signature` / `redactedData`, Gemini
 * `thoughtSignature`, OpenAI encrypted reasoning items).
 *
 * Security invariants:
 * - Rejects `__proto__`, `constructor`, `prototype` at every depth.
 * - Restricts top-level keys to allowlisted provider namespaces.
 * - Bounds nesting depth, key count, and serialized byte size to prevent
 *   memory/disk DoS via tampered `threads.json` or oversized blobs.
 * - Strips provider metadata before writing `ToolCall` records to JSONL logs.
 * - Filters `providerOptions` strictly to the active transport namespace on
 *   resend so switching providers mid-thread never leaks foreign signatures.
 */

export type ProviderMetadataTransport =
  | "anthropic"
  | "openai"
  | "google"
  | "openai-compatible";

const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype"]);

const ALLOWED_PROVIDER_NAMESPACES = new Set([
  "anthropic",
  "google",
  "openai",
  "bedrock",
  "vertex",
]);

const MAX_METADATA_DEPTH = 4;
const MAX_KEYS_PER_OBJECT = 16;
const MAX_ARRAY_LENGTH = 32;
/** 256 KiB cap per metadata blob (large enough for redacted_thinking / signatures, bounded against DoS). */
export const MAX_METADATA_SERIALIZED_BYTES = 256 * 1024;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value) as unknown;
  return proto === Object.prototype || proto === null;
}

function cloneSafeValue(value: unknown, depth: number): unknown {
  if (depth > MAX_METADATA_DEPTH) return undefined;
  if (
    value === null ||
    typeof value === "string" ||
    typeof value === "boolean"
  ) {
    return value;
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? value : undefined;
  }
  if (Array.isArray(value)) {
    const out: unknown[] = [];
    const limit = Math.min(value.length, MAX_ARRAY_LENGTH);
    for (let i = 0; i < limit; i += 1) {
      const cloned = cloneSafeValue(value[i], depth + 1);
      if (cloned !== undefined) out.push(cloned);
    }
    return out;
  }
  if (isPlainRecord(value)) {
    const out: Record<string, unknown> = {};
    let count = 0;
    for (const [key, entry] of Object.entries(value)) {
      if (FORBIDDEN_KEYS.has(key)) continue;
      if (count >= MAX_KEYS_PER_OBJECT) break;
      const cloned = cloneSafeValue(entry, depth + 1);
      if (cloned !== undefined) {
        Object.defineProperty(out, key, {
          value: cloned,
          enumerable: true,
          writable: true,
          configurable: true,
        });
        count += 1;
      }
    }
    return count > 0 ? out : undefined;
  }
  return undefined;
}

/**
 * Validates and deep-clones provider metadata without throwing or using a
 * swallowing JSON catch. Only allowlisted provider namespaces with bounded
 * JSON-safe values within `MAX_METADATA_SERIALIZED_BYTES` survive.
 */
export function sanitizeProviderMetadata(
  raw: unknown,
): Record<string, unknown> | undefined {
  if (!isPlainRecord(raw)) return undefined;
  const out: Record<string, unknown> = {};
  let namespaceCount = 0;
  for (const [provider, value] of Object.entries(raw)) {
    if (FORBIDDEN_KEYS.has(provider)) continue;
    if (!ALLOWED_PROVIDER_NAMESPACES.has(provider)) continue;
    if (namespaceCount >= MAX_KEYS_PER_OBJECT) break;
    const cloned = cloneSafeValue(value, 1);
    if (cloned !== undefined) {
      Object.defineProperty(out, provider, {
        value: cloned,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      namespaceCount += 1;
    }
  }
  if (namespaceCount === 0) return undefined;
  const serialized = JSON.stringify(out);
  if (Buffer.byteLength(serialized, "utf8") > MAX_METADATA_SERIALIZED_BYTES) {
    return undefined;
  }
  return out;
}

/**
 * Merges provider metadata emitted across reasoning stream events
 * (`reasoning-start`, `reasoning-delta`, `reasoning-end`). Prototype-safe and
 * bounded by `MAX_METADATA_SERIALIZED_BYTES`.
 */
export function mergeProviderMetadata(
  current: Record<string, unknown> | undefined,
  incoming: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  const safeIncoming = sanitizeProviderMetadata(incoming);
  if (!safeIncoming) return current;
  const safeCurrent = current ? sanitizeProviderMetadata(current) : undefined;
  if (!safeCurrent) return safeIncoming;

  const merged: Record<string, unknown> = { ...safeCurrent };
  for (const [provider, value] of Object.entries(safeIncoming)) {
    if (FORBIDDEN_KEYS.has(provider)) continue;
    const prev = merged[provider];
    if (isPlainRecord(prev) && isPlainRecord(value)) {
      const combined: Record<string, unknown> = { ...prev };
      for (const [k, v] of Object.entries(value)) {
        if (FORBIDDEN_KEYS.has(k)) continue;
        Object.defineProperty(combined, k, {
          value: v,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
      Object.defineProperty(merged, provider, {
        value: combined,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    } else {
      Object.defineProperty(merged, provider, {
        value,
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
  }
  return sanitizeProviderMetadata(merged) ?? safeCurrent;
}

/**
 * True when `metadata` contains any cryptographic thinking signature
 * (`anthropic.signature`, `google.thoughtSignature`, or
 * `openai.reasoningEncryptedContent`), which covers the verbatim thinking text
 * and would be invalidated by text truncation.
 */
export function hasSignedThinkingMetadata(
  metadata: Record<string, unknown> | undefined,
): boolean {
  if (!metadata) return false;
  if (
    isPlainRecord(metadata.anthropic) &&
    typeof metadata.anthropic.signature === "string" &&
    metadata.anthropic.signature.length > 0
  ) {
    return true;
  }
  if (
    isPlainRecord(metadata.google) &&
    typeof metadata.google.thoughtSignature === "string" &&
    metadata.google.thoughtSignature.length > 0
  ) {
    return true;
  }
  if (
    isPlainRecord(metadata.openai) &&
    typeof metadata.openai.reasoningEncryptedContent === "string" &&
    metadata.openai.reasoningEncryptedContent.length > 0
  ) {
    return true;
  }
  return false;
}

/** Alias kept for Anthropic-specific callers. */
export function hasAnthropicThinkingSignature(
  metadata: Record<string, unknown> | undefined,
): boolean {
  if (!metadata || !isPlainRecord(metadata.anthropic)) return false;
  return (
    typeof metadata.anthropic.signature === "string" &&
    metadata.anthropic.signature.length > 0
  );
}

/**
 * Filters sanitized provider metadata so only namespaces compatible with the
 * active native transport are replayed as `providerOptions`.
 *
 * When `transport` is `undefined` (transport-agnostic unit tests), returns the
 * sanitized metadata intact. When `transport` is `"openai-compatible"`, strips
 * native cryptographic namespaces (`anthropic`, `google`, `openai`, `bedrock`,
 * `vertex`) so switching from a native provider to an OpenAI-compatible proxy
 * never forwards foreign opaque signatures.
 */
export function filterProviderMetadataForTransport(
  metadata: Record<string, unknown> | undefined,
  transport: ProviderMetadataTransport | undefined,
): Record<string, unknown> | undefined {
  const safe = sanitizeProviderMetadata(metadata);
  if (!safe) return undefined;
  if (transport === undefined) return safe;

  const allowedForTransport: ReadonlySet<string> =
    transport === "anthropic"
      ? new Set(["anthropic", "bedrock"])
      : transport === "google"
        ? new Set(["google", "vertex"])
        : transport === "openai"
          ? new Set(["openai"])
          : new Set<string>();

  const out: Record<string, unknown> = {};
  let kept = 0;
  for (const [provider, value] of Object.entries(safe)) {
    if (!allowedForTransport.has(provider)) continue;
    Object.defineProperty(out, provider, {
      value,
      enumerable: true,
      writable: true,
      configurable: true,
    });
    kept += 1;
  }
  return kept > 0 ? out : undefined;
}

/**
 * Strips `providerMetadata` (e.g. Gemini `thoughtSignature`) from `ToolCall`
 * objects before persisting to `logs/*.jsonl` so opaque provider signatures
 * never leak into observability logs.
 */
export function stripToolCallsForLog(calls: readonly ToolCall[]): ToolCall[] {
  return calls.map((c) => ({
    id: c.id,
    name: c.name,
    arguments: c.arguments,
  }));
}

function estimateValueChars(value: unknown, depth: number): number {
  if (depth > MAX_METADATA_DEPTH) return 0;
  if (typeof value === "string") return value.length;
  if (Array.isArray(value)) {
    let chars = 0;
    for (const item of value) {
      chars += estimateValueChars(item, depth + 1);
    }
    return chars;
  }
  if (isPlainRecord(value)) {
    let chars = 0;
    for (const [k, v] of Object.entries(value)) {
      chars += k.length + estimateValueChars(v, depth + 1);
    }
    return chars;
  }
  return 0;
}

/**
 * Estimates total character length of string fields inside a provider metadata
 * object (including nested arrays) so `estimateMessageTokens` reflects large
 * `redactedData` / signature payloads against `effectiveCompactionThreshold`.
 */
export function estimateProviderMetadataChars(
  metadata: Record<string, unknown> | undefined,
  depth = 0,
): number {
  if (!metadata || depth > MAX_METADATA_DEPTH) return 0;
  return estimateValueChars(metadata, depth);
}

const PROVIDER_SIGNATURE_JSON_RE =
  /(\\"|")((?:signature|redactedData|redacted_data|redactedContent|redacted_content|thoughtSignature|thought_signature|reasoningEncryptedContent))\1(\s*:\s*)(\\"|")([^"\\]{16,})\4/gi;
const PROVIDER_SIGNATURE_KV_RE =
  /(\b(?:signature|redactedData|redacted_data|redactedContent|redacted_content|thoughtSignature|thought_signature|reasoningEncryptedContent)\s*=\s*)([^\s,;'"`&]{16,})/gi;

/**
 * Scrubs echoed cryptographic signatures / redacted thinking blobs from raw
 * provider error strings (both JSON, escaped JSON, and key=value forms) before
 * surfacing them to SSE, journals, or logs.
 */
export function redactProviderSignaturesFromError(message: string): string {
  return message
    .replace(PROVIDER_SIGNATURE_JSON_RE, "$1$2$1$3$4[REDACTED_SIGNATURE]$4")
    .replace(PROVIDER_SIGNATURE_KV_RE, "$1[REDACTED_SIGNATURE]");
}
