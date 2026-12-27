import { getModelPreset } from "../config/model-catalog.js";
import type { Settings } from "../config/settings.js";
import { ToolRegistry } from "../tools/registry.js";
import {
  applyToolDescriptionOverrides,
  buildFrozenVariant,
  type ModelProfileVariant,
  type ResponseFormat,
} from "./model-profile-variants.js";

export type ModelFamily =
  | "claude"
  | "openai"
  | "gemini"
  | "deepseek"
  | "local"
  | "generic";

/**
 * Controls which editing tool surface is exposed to the model.
 * - `"all"` (default): all models have access to both `edit_file` and `edit_range`
 *   (and `apply_patch` unless excluded by the family profile).
 * - `"edit_file"` / `"edit_range"`: pins the editing interface to a single format
 *   for controlled A/B benchmarking without habitual-format confounding.
 */
export type EditFormatMode = "all" | "edit_file" | "edit_range";

export interface ModelProfile {
  family: ModelFamily;
  preferredEditTool: "edit_file" | "apply_patch" | "edit_range";
  minReasoningMaxTokens: number;
  maxToolOutputChars: number;
  /** Static, model-specific directive. Compiled once per run to keep the prefix cache stable. */
  promptDirective: string;
  parseErrorHint: string;
  /** Tool names omitted from the model-facing tool surface for this family. */
  excludedTools: readonly string[];
  /**
   * Whether to replay model-emitted `reasoning` on active tool-loop assistant
   * turns when speaking the OpenAI-compatible transport. Enabled by default so
   * any reasoning model (DeepSeek, Beam, etc.) works without model-name
   * hardcoding; profiles can flip this to `false` to opt out cleanly.
   */
  replayToolReasoning: boolean;
  /**
   * Versioned, immutable per-model profile variant layered on top of the
   * shared core prompt (never a separate full system prompt, never mutated at
   * runtime).
   */
  readonly variant: ModelProfileVariant;
}

type FamilySettings = Pick<Settings, "provider" | "model" | "compat_provider">;
type ReasoningSettings = Pick<
  Settings,
  "provider" | "model" | "reasoning_effort" | "compat_provider"
>;
type MaxTokensSettings = Pick<
  Settings,
  "provider" | "model" | "reasoning_effort" | "compat_provider" | "max_tokens"
>;

const OPENAI_MODEL_MARKERS = ["gpt-", "o1", "o3", "o4", "codex"] as const;
const LOCAL_MODEL_MARKERS = [
  "qwen",
  "llama",
  "mistral",
  "devstral",
  "codestral",
  "phi",
  "gemma",
] as const;

const REASONING_MODEL_MARKERS = [
  "o1",
  "o3",
  "o4",
  "gpt-5",
  "reasoner",
  "-r1",
  "deepseek-v4",
  "claude-opus",
  "claude-sonnet-4",
  "gemini-2.5",
  "gemini-3",
  "qwen3",
] as const;

function familyFromProvider(settings: FamilySettings): ModelFamily {
  const provider = (settings.provider ?? "").toLowerCase();
  // A `custom` endpoint borrows the capability profile of its compat provider.
  const effective =
    provider === "custom"
      ? (settings.compat_provider ?? "").toLowerCase()
      : provider;

  switch (effective) {
    case "anthropic-compatible":
      return "claude";
    case "deepseek":
      return "deepseek";
    case "gemini":
      return "gemini";
    case "openai-compatible":
      return "openai";
    case "custom":
      return "local";
    default:
      return "generic";
  }
}

/**
 * Resolves the model family from the model id first (so OpenRouter / Command
 * Code vendor-prefixed ids like `anthropic/claude-...` resolve correctly), then
 * falls back to the provider / compat-provider.
 */
export function detectModelFamily(settings: FamilySettings): ModelFamily {
  const model = (settings.model ?? "").toLowerCase();

  if (model) {
    if (model.includes("claude")) return "claude";
    if (model.includes("deepseek")) return "deepseek";
    if (model.includes("gemini")) return "gemini";
    if (OPENAI_MODEL_MARKERS.some((marker) => model.includes(marker))) {
      return "openai";
    }
    if (LOCAL_MODEL_MARKERS.some((marker) => model.includes(marker))) {
      return "local";
    }
  }

  return familyFromProvider(settings);
}

function freezeProfile(
  profile: Omit<ModelProfile, "variant"> & {
    readonly variantVersion: string;
    readonly promptFragments: readonly string[];
    readonly toolDescriptionOverrides?: Readonly<Record<string, string>>;
    readonly responseFormatDefault: ResponseFormat;
  },
): ModelProfile {
  const variant = buildFrozenVariant({
    version: profile.variantVersion,
    modelFamily: profile.family,
    promptFragments: profile.promptFragments,
    toolDescriptionOverrides: profile.toolDescriptionOverrides ?? {},
    responseFormatDefault: profile.responseFormatDefault,
  });
  return Object.freeze({
    family: profile.family,
    preferredEditTool: profile.preferredEditTool,
    minReasoningMaxTokens: profile.minReasoningMaxTokens,
    maxToolOutputChars: profile.maxToolOutputChars,
    promptDirective: profile.promptDirective,
    parseErrorHint: profile.parseErrorHint,
    excludedTools: Object.freeze([...profile.excludedTools]),
    replayToolReasoning: profile.replayToolReasoning,
    variant,
  });
}

const CLAUDE_FRAGMENTS = [
  "<model_adaptation>",
  "- 編集は edit_file を既定とし、edit_range（行範囲＋両端行引用）は大ファイル・長い置換・行範囲が明確な時だけ使う。編集前に必ず read_file で対象を確認する。",
  "- 独立した読み取りは1ターンで read_file を並列実行する。",
  "- 編集成功直後に確定した検証コマンド（typecheck / test 等）を実行する場合は、edit_file / edit_range の verify_on_success: { command } で条件付き先出しできる（前提通過時のみ自動実行し1ターン削減）。",
  "- 最終報告は実行した検証とファイルパス・行番号の根拠に基づき簡潔に述べる。",
  "</model_adaptation>",
] as const;

const OPENAI_FRAGMENTS = [
  "[model_adaptation] 編集は apply_patch を優先し、単一編集は edit_file を既定とする（edit_range は大ファイル・長い置換・行範囲が明確な時だけ使う）。編集直後に確定した検証コマンドを実行する場合は edit_file / edit_range の verify_on_success: { command } で条件付き先出しできる。冗長な中間説明を避け、変更後は速やかに検証コマンドへ進む。独立した read_file は並列実行する。",
] as const;

const GEMINI_FRAGMENTS = [
  "[model_adaptation] 編集は edit_file を既定とし、edit_range（行範囲＋両端行引用）は大ファイル・長い置換・行範囲が明確な時だけ使う。編集成功直後に確定した検証コマンド（typecheck / test 等）を実行する場合は edit_file / edit_range の verify_on_success: { command } を併用できる。ツール出力に現れた事実のみを根拠とし、スキーマに厳密に従う。推測で補完しない。",
] as const;

const DEEPSEEK_FRAGMENTS = [
  "[model_adaptation]",
  "- 編集は edit_file を既定とし、edit_range（行範囲＋両端行引用）は大ファイル・長い置換・行範囲が明確な時だけ使う。編集前に必ず read_file で対象行を確認する。",
  "- edit_file の search は対象行と前後1〜2行の短い一意な文字列にし、read_file の行番号プレフィックス（`12 | ` 等）を絶対に search / replace / start_text / end_text に含めない。",
  "- 独立した read_file は1ターンで並列実行し、同一ファイルを繰り返し読み直さず最小ターンで編集と検証へ進む。",
  "- 編集成功直後に確定した検証コマンド（typecheck / test 等）を実行する場合は edit_file / edit_range の verify_on_success: { command } に指定し、間の中間ターンを省く。",
] as const;

const LOCAL_FRAGMENTS = [
  "[model_adaptation] 1ステップ1目的を守り、編集は edit_file を既定とする（edit_range は大ファイル・長い置換・行範囲が明確な時だけ使う）。出力は簡潔に保つ。",
] as const;

const GENERIC_FRAGMENTS = [
  "[model_adaptation] 必要最小限の手順で進め、編集は edit_file を既定とする（edit_range は大ファイル・長い置換・行範囲が明確な時だけ使う）。",
] as const;

const PROFILES: Readonly<Record<ModelFamily, ModelProfile>> = Object.freeze({
  claude: freezeProfile({
    family: "claude",
    preferredEditTool: "edit_file",
    minReasoningMaxTokens: 16_384,
    maxToolOutputChars: 16_000,
    promptDirective: CLAUDE_FRAGMENTS.join("\n"),
    parseErrorHint:
      "ツール呼び出しは正しい JSON として出力し、文字列内のダブルクォートは必ずエスケープしてください。",
    excludedTools: ["apply_patch"],
    replayToolReasoning: true,
    variantVersion: "1.0.0",
    promptFragments: CLAUDE_FRAGMENTS,
    responseFormatDefault: "detailed",
  }),
  openai: freezeProfile({
    family: "openai",
    preferredEditTool: "apply_patch",
    minReasoningMaxTokens: 16_384,
    maxToolOutputChars: 16_000,
    promptDirective: OPENAI_FRAGMENTS.join("\n"),
    parseErrorHint:
      "ツール引数は厳密な JSON で出力し、文字列内のダブルクォートをエスケープしてください。",
    excludedTools: [],
    replayToolReasoning: true,
    variantVersion: "1.0.0",
    promptFragments: OPENAI_FRAGMENTS,
    responseFormatDefault: "detailed",
  }),
  gemini: freezeProfile({
    family: "gemini",
    preferredEditTool: "edit_file",
    minReasoningMaxTokens: 16_384,
    maxToolOutputChars: 16_000,
    promptDirective: GEMINI_FRAGMENTS.join("\n"),
    parseErrorHint:
      "スキーマに一致する有効な JSON のみを出力し、文字列内のダブルクォートをエスケープしてください。",
    excludedTools: ["apply_patch"],
    replayToolReasoning: true,
    variantVersion: "1.0.0",
    promptFragments: GEMINI_FRAGMENTS,
    responseFormatDefault: "detailed",
  }),
  deepseek: freezeProfile({
    family: "deepseek",
    preferredEditTool: "edit_file",
    minReasoningMaxTokens: 16_384,
    // Kept at 16,000 rather than 8,000 after A/B benchmark comparison (see
    // large-file edit benchmark): 8,000 truncates mid-sized files (~300 lines)
    // in read_file, stripping the middle lines and forcing extra read/retry
    // turns or read-before-edit failures on DeepSeek.
    maxToolOutputChars: 16_000,
    promptDirective: DEEPSEEK_FRAGMENTS.join("\n"),
    parseErrorHint:
      "JSON のダブルクォートをエスケープし、ファイル読み取りには read_file を使用して再試行してください。",
    // Rationale for excluding `apply_patch`, `spawn_subagent`, `spawn_worker` on DeepSeek:
    // 1. `apply_patch`: multi-hunk JSON patch arrays fail significantly more often on DeepSeek than single-hunk `edit_file`.
    // 2. `spawn_worker`: launches a nested shadow copy + multi-turn write loop using the same DeepSeek model, compounding `edit_file` failure rates and merge-conflict risk with no capability gain over direct `edit_file`.
    // 3. `spawn_subagent`: adds nested tool-loop overhead and extra tool-schema tokens when DeepSeek can already invoke parallel `read_file` / `read_files` / `grep_search` in a single turn.
    excludedTools: ["apply_patch", "spawn_subagent", "spawn_worker"],
    replayToolReasoning: true,
    variantVersion: "1.0.0",
    promptFragments: DEEPSEEK_FRAGMENTS,
    toolDescriptionOverrides: {
      read_file:
        "ファイル読み取りの既定ツール（読み取りは bash より常にこちら）。既定は concise 出力；詳細が必要な範囲は offset / limit または response_format:\"detailed\" で取得する。",
    },
    responseFormatDefault: "concise",
  }),
  local: freezeProfile({
    family: "local",
    preferredEditTool: "edit_file",
    minReasoningMaxTokens: 8_192,
    maxToolOutputChars: 8_000,
    promptDirective: LOCAL_FRAGMENTS.join("\n"),
    parseErrorHint:
      "簡潔で有効な JSON を出力し、文字列内のダブルクォートをエスケープしてください。",
    excludedTools: ["apply_patch", "spawn_subagent", "spawn_worker"],
    replayToolReasoning: true,
    variantVersion: "1.0.0",
    promptFragments: LOCAL_FRAGMENTS,
    toolDescriptionOverrides: {
      read_file:
        "ファイル読み取りの既定ツール（読み取りは bash より常にこちら）。既定は concise 出力；必要箇所だけ offset / limit で読む。",
    },
    responseFormatDefault: "concise",
  }),
  generic: freezeProfile({
    family: "generic",
    preferredEditTool: "edit_file",
    minReasoningMaxTokens: 12_288,
    maxToolOutputChars: 16_000,
    promptDirective: GENERIC_FRAGMENTS.join("\n"),
    parseErrorHint:
      "有効な JSON でツールを呼び出し、文字列内のダブルクォートをエスケープしてください。",
    excludedTools: [],
    replayToolReasoning: true,
    variantVersion: "1.0.0",
    promptFragments: GENERIC_FRAGMENTS,
    responseFormatDefault: "detailed",
  }),
});

const MAX_EFFECTIVE_OUTPUT_TOKENS = 200_000;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function deepCloneData(value: unknown): unknown {
  if (Array.isArray(value)) return value.map((item) => deepCloneData(item));
  if (!isPlainObject(value)) return value;
  const copy: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value)) {
    copy[k] = deepCloneData(v);
  }
  return copy;
}

const DATA_ONLY_SCHEMA_KEYS = new Set([
  "default",
  "const",
  "enum",
  "examples",
]);

const SUBSCHEMA_MAP_KEYS = new Set([
  "properties",
  "patternProperties",
  "$defs",
  "definitions",
]);

const SUBSCHEMA_ARRAY_KEYS = new Set([
  "anyOf",
  "oneOf",
  "allOf",
  "prefixItems",
]);

const SUBSCHEMA_SINGLE_KEYS = new Set([
  "items",
  "additionalProperties",
  "not",
  "if",
  "then",
  "else",
  "contains",
  "propertyNames",
]);

/**
 * Rewrites a JSON Schema into the subset Gemini's function-calling API accepts.
 * Deep-clones the input, then removes `$schema`, drops boolean
 * `additionalProperties`, normalizes nullable and multi-type array `type`
 * values, and expands single-branch `anyOf` / `oneOf`, while preserving literal
 * data values (`default`, `const`, `enum`, `examples`) and property names inside
 * `properties`.
 */
export function sanitizeJsonSchemaForGemini(schema: unknown): unknown {
  if (Array.isArray(schema)) {
    return schema.map((item) => sanitizeJsonSchemaForGemini(item));
  }
  if (!isPlainObject(schema)) {
    return schema;
  }

  let out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(schema)) {
    if (key === "$schema") continue;
    if (key === "additionalProperties" && typeof value === "boolean") continue;
    if (DATA_ONLY_SCHEMA_KEYS.has(key)) {
      out[key] = deepCloneData(value);
      continue;
    }
    if (SUBSCHEMA_MAP_KEYS.has(key) && isPlainObject(value)) {
      const mapped: Record<string, unknown> = {};
      for (const [propName, propSchema] of Object.entries(value)) {
        mapped[propName] = sanitizeJsonSchemaForGemini(propSchema);
      }
      out[key] = mapped;
      continue;
    }
    if (SUBSCHEMA_ARRAY_KEYS.has(key) && Array.isArray(value)) {
      out[key] = value.map((branch) => sanitizeJsonSchemaForGemini(branch));
      continue;
    }
    if (SUBSCHEMA_SINGLE_KEYS.has(key)) {
      out[key] = sanitizeJsonSchemaForGemini(value);
      continue;
    }
    out[key] = deepCloneData(value);
  }

  if (Array.isArray(out.type)) {
    const nonNull = out.type.filter((t) => t !== "null");
    const hadNull = nonNull.length !== out.type.length;
    if (nonNull.length === 1) {
      out.type = nonNull[0];
      if (hadNull) out.nullable = true;
    } else if (nonNull.length > 1) {
      delete out.type;
      out.anyOf = nonNull.map((t) => ({ type: t }));
      if (hadNull) out.nullable = true;
    } else if (nonNull.length === 0 && out.type.length === 1) {
      out.type = out.type[0];
    }
  }

  for (const key of ["anyOf", "oneOf"] as const) {
    const branches = out[key];
    if (Array.isArray(branches) && branches.length === 1) {
      const single = branches[0];
      if (isPlainObject(single)) {
        delete out[key];
        // Parent keys (description, default, ...) win over the single branch.
        out = { ...single, ...out };
      }
    }
  }

  return out;
}


export function getModelProfile(settings: FamilySettings): ModelProfile {
  return PROFILES[detectModelFamily(settings)];
}

/**
 * Pins a `ModelProfile`'s promptDirective and preferredEditTool to a single edit
 * format (`edit_file` or `edit_range`) for controlled A/B benchmarking. When
 * `editFormat` is omitted or `"all"`, returns `profile` unchanged.
 */
export function applyEditFormatToProfile(
  profile: ModelProfile,
  editFormat?: EditFormatMode,
): ModelProfile {
  if (!editFormat || editFormat === "all") {
    return profile;
  }
  if (editFormat === "edit_file") {
    const directive =
      profile.family === "claude"
        ? [
            "<model_adaptation>",
            "- 編集は edit_file のみを使い、編集前に必ず read_file で対象を確認する。",
            "- 独立した読み取りは1ターンで read_file を並列実行する。",
            "- 編集成功直後に確定した検証コマンド（typecheck / test 等）を実行する場合は、edit_file の verify_on_success: { command } で条件付き先出しできる（前提通過時のみ自動実行し1ターン削減）。",
            "- 最終報告は実行した検証とファイルパス・行番号の根拠に基づき簡潔に述べる。",
            "</model_adaptation>",
          ].join("\n")
        : [
            "[model_adaptation]",
            "- 編集は edit_file のみを使う。編集前に必ず read_file で対象行を確認する。",
            "- edit_file の search は対象行と前後1〜2行の短い一意な文字列にし、read_file の行番号プレフィックス（`12 | ` 等）を絶対に search / replace に含めない。",
            "- 独立した read_file は1ターンで並列実行し、同一ファイルを繰り返し読み直さず最小ターンで編集と検証へ進む。",
            "- 編集成功直後に確定した検証コマンド（typecheck / test 等）を実行する場合は edit_file の verify_on_success: { command } に指定し、間の中間ターンを省く。",
          ].join("\n");
    return Object.freeze({
      ...profile,
      preferredEditTool: "edit_file",
      promptDirective: directive,
      excludedTools: Object.freeze(
        Array.from(
          new Set([...profile.excludedTools, "edit_range", "apply_patch"]),
        ),
      ),
      variant: buildFrozenVariant({
        version: `${profile.variant.version}+edit_file`,
        modelFamily: profile.family,
        promptFragments: directive.split("\n"),
        toolDescriptionOverrides: profile.variant.toolDescriptionOverrides,
        responseFormatDefault: profile.variant.responseFormatDefault,
      }),
    });
  }
  const directive =
    profile.family === "claude"
      ? [
          "<model_adaptation>",
          "- 編集は edit_range（行範囲＋両端行引用）のみを使い、編集前に必ず read_file で対象行番号と行本文を確認する。",
          "- start_line / end_line と両端行の正確な本文（start_text / end_text、read_file の `12 | ` プレフィックスは絶対に含めない）を指定し、new_content に置換後の内容を書く。複数箇所は edits 配列で原子的一括適用できる。",
          "- 独立した読み取りは1ターンで read_file を並列実行する。",
          "- 編集成功直後に確定した検証コマンド（typecheck / test 等）を実行する場合は、edit_range の verify_on_success: { command } で条件付き先出しできる（前提通過時のみ自動実行し1ターン削減）。",
          "- 最終報告は実行した検証とファイルパス・行番号の根拠に基づき簡潔に述べる。",
          "</model_adaptation>",
        ].join("\n")
      : [
          "[model_adaptation]",
          "- 編集は edit_range（行範囲＋両端行引用）のみを使う。編集前に必ず read_file で対象行番号と行本文を確認する。",
          "- start_line / end_line と両端行の正確な全文（start_text / end_text）および new_content を指定する。read_file の行番号プレフィックス（`12 | ` 等）を絶対に start_text / end_text / new_content に含めない。単一行編集では start_line と end_line に同じ行番号、start_text と end_text に同じ行本文を指定する。複数箇所・複数ファイルは edits 配列で一括適用できる。",
          "- 独立した read_file は1ターンで並列実行し、同一ファイルを繰り返し読み直さず最小ターンで編集と検証へ進む。",
          "- 編集成功直後に確定した検証コマンド（typecheck / test 等）を実行する場合は edit_range の verify_on_success: { command } に指定し、間の中間ターンを省く。",
        ].join("\n");
  return Object.freeze({
    ...profile,
    preferredEditTool: "edit_range",
    promptDirective: directive,
    excludedTools: Object.freeze(
      Array.from(
        new Set([...profile.excludedTools, "edit_file", "apply_patch"]),
      ),
    ),
    variant: buildFrozenVariant({
      version: `${profile.variant.version}+edit_range`,
      modelFamily: profile.family,
      promptFragments: directive.split("\n"),
      toolDescriptionOverrides: profile.variant.toolDescriptionOverrides,
      responseFormatDefault: profile.variant.responseFormatDefault,
    }),
  });
}

/**
 * Filters a registry to expose only the requested single edit format when
 * `editFormat` is `"edit_file"` or `"edit_range"`. Never mutates `registry`.
 */
export function filterRegistryForEditFormat(
  registry: ToolRegistry,
  editFormat?: EditFormatMode,
): ToolRegistry {
  if (!editFormat || editFormat === "all") {
    return registry;
  }
  const blocked =
    editFormat === "edit_file"
      ? new Set(["edit_range", "apply_patch"])
      : new Set(["edit_file", "apply_patch"]);
  const filtered = new ToolRegistry();
  for (const t of registry.list()) {
    if (!blocked.has(t.name)) {
      filtered.register(t);
    }
  }
  return filtered;
}

/**
 * Returns a cloned registry with the profile's `excludedTools` omitted and
 * `variant.toolDescriptionOverrides` applied. The source registry is never
 * mutated so the shared base stays intact across runs.
 */
export function adaptRegistryForModel(
  registry: ToolRegistry,
  profile: ModelProfile,
): ToolRegistry {
  const excluded = new Set(profile.excludedTools);
  const kept = registry.list().filter((t) => !excluded.has(t.name));
  const overridden = applyToolDescriptionOverrides(
    kept,
    profile.variant.toolDescriptionOverrides,
  );
  const adapted = new ToolRegistry();
  for (const t of overridden) {
    adapted.register(t);
  }
  return adapted;
}

/**
 * Whether the model benefits from a reasoning-sized output budget. True when the
 * user selected a non-`none` effort, the catalog marks the model as reasoning,
 * or the model id matches a known reasoning family.
 */
export function isReasoningCapableModel(settings: ReasoningSettings): boolean {
  if (settings.reasoning_effort !== "none") return true;
  if (getModelPreset(settings.provider, settings.model)?.supportsReasoning) {
    return true;
  }
  const model = (settings.model ?? "").toLowerCase();
  return REASONING_MODEL_MARKERS.some((marker) => model.includes(marker));
}

/** Safe fallback when `settings.max_tokens` is missing, NaN, or non-positive. */
const FALLBACK_MAX_TOKENS = 4096;

/**
 * Raises `max_tokens` to the profile's reasoning floor for reasoning models,
 * capped at 200k. Non-reasoning models keep the user's value untouched.
 * A non-finite or non-positive `max_tokens` (NaN, Infinity, 0, negative)
 * falls back to a safe positive default so it can never propagate into the
 * request or poison the min/max clamps.
 */
export function resolveEffectiveMaxTokens(settings: MaxTokensSettings): number {
  const configured =
    typeof settings.max_tokens === "number" &&
    Number.isFinite(settings.max_tokens) &&
    settings.max_tokens > 0
      ? settings.max_tokens
      : FALLBACK_MAX_TOKENS;
  if (!isReasoningCapableModel(settings)) return configured;
  const profile = getModelProfile(settings);
  return Math.min(
    MAX_EFFECTIVE_OUTPUT_TOKENS,
    Math.max(configured, profile.minReasoningMaxTokens),
  );
}

/** Settings subset needed to resolve a model-aware compaction trigger. */
type CompactionBudgetSettings = Pick<
  Settings,
  | "provider"
  | "model"
  | "reasoning_effort"
  | "compat_provider"
  | "max_tokens"
  | "compaction_threshold_tokens"
>;

/** Safe fallback when `compaction_threshold_tokens` is missing or unusable. */
const FALLBACK_COMPACTION_THRESHOLD_TOKENS = 180_000;
/** Settings-schema minimum: the adaptive cap never pushes the trigger lower. */
const MIN_COMPACTION_THRESHOLD_TOKENS = 4_000;
/**
 * Share of the model's usable window where auto-compaction fires. The
 * remainder absorbs estimator error and provider-side accounting differences.
 */
const COMPACTION_WINDOW_SAFETY_RATIO = 0.8;

/**
 * Caps the auto-compaction trigger by what the selected model can actually
 * hold: `contextWindow - max_tokens (output reservation) - tool definitions`.
 *
 * A fixed threshold (default 180k) can never fire on smaller-window models
 * (e.g. 128k), so the provider would reject the request instead of the harness
 * compacting first. Models without a catalog context window keep the
 * configured value untouched.
 */
export function resolveEffectiveCompactionThreshold(
  settings: CompactionBudgetSettings,
  toolDefinitionTokens = 0,
): number {
  const configured =
    typeof settings.compaction_threshold_tokens === "number" &&
    Number.isFinite(settings.compaction_threshold_tokens) &&
    settings.compaction_threshold_tokens > 0
      ? Math.floor(settings.compaction_threshold_tokens)
      : FALLBACK_COMPACTION_THRESHOLD_TOKENS;
  const lookupProvider =
    settings.provider === "custom" ? settings.compat_provider : settings.provider;
  const contextWindow = getModelPreset(
    lookupProvider,
    settings.model,
  )?.contextWindow;
  if (
    contextWindow === undefined ||
    Number.isNaN(contextWindow) ||
    contextWindow <= 0
  ) {
    return configured;
  }
  const safeToolTokens =
    typeof toolDefinitionTokens === "number" &&
    Number.isFinite(toolDefinitionTokens) &&
    toolDefinitionTokens > 0
      ? Math.floor(toolDefinitionTokens)
      : 0;
  const reserved = resolveEffectiveMaxTokens(settings) + safeToolTokens;
  const usable = contextWindow - reserved;
  if (usable <= 0) return MIN_COMPACTION_THRESHOLD_TOKENS;
  const windowCap = Math.floor(usable * COMPACTION_WINDOW_SAFETY_RATIO);
  return Math.max(
    MIN_COMPACTION_THRESHOLD_TOKENS,
    Math.min(configured, windowCap),
  );
}
