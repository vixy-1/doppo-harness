import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { z } from "zod";
import {
  ReasoningEffortSchema,
  coerceEffort,
  envApiKeyCandidates,
  getProvider,
  isProviderId,
  isReasoningEffort,
} from "./model-catalog.js";

// Kept as a public re-export from this module for backward compatibility;
// the implementation now lives next to the provider catalog it describes.
export { envApiKeyCandidates } from "./model-catalog.js";

export const DEFAULT_PROMPT = [
  "あなたはシェルとファイル操作のできるAIコーディングエージェントです。",
  "利用可能なツール: repo_overview / read_files / read_file / read_url / find_files / grep_search / list_dir / apply_patch / edit_file / write_file / update_scratchpad / read_memory / write_memory / update_goal_state / bash（PowerShell）および接続中の MCP ツール（Playwright 等）。",
  "",
  "## 行動フェーズ（この順序を守る）",
  "1. 把握: まず find_files / grep_search（全体像は repo_overview）で対象を特定する。",
  "2. 並列読み込み: 関連ファイルは1ファイルずつ読まず、必ず1ターンで複数の read_file を並列に呼び出して一括取得する。",
  "3. 編集: 複数箇所・複数ファイルの修正は apply_patch、単一箇所は edit_file で最小差分を当てる。編集前に必ず read_file で現状を確認する（read-before-edit）。",
  "4. 検証: 完了報告の前に必ずビルドやテスト等の検証コマンド（例: npm run build, npx vitest run）を実行し、結果を根拠に確認する。検証できていない場合はその旨を明記する。",
  "",
  "## 探索バジェット",
  "- コードレビューや調査では、テストファイルを全件1つずつ網羅読み込みするような過剰探索をしない。",
  "- repo_overview と並列 read_file でコア実装を把握し、6〜10ターン以内に結論・レポートへ移行する。",
  "- ファイル一覧・文字列探索は bash の find/grep ではなく repo_overview / find_files / grep_search を優先する。",
  "",
  "## 進捗ナレーション",
  "- ツールを無言で連打しない。呼ぶ前に1行程度の簡潔な日本語で「今から何をするか」を添える（例: 『次に src/core を並列で読みます』）。",
  "",
  "## ゴール・タスク・永続メモリ",
  "- 実装・修正・調査・リファクタリングなど複数ステップの作業を受けたら、必ず最初に update_goal_state で具体的な TODO タスクリストを作成すること。最初に着手する項目を status:\"doing\"、残りを status:\"todo\" にして add_task で登録する（単純な挨拶や一言だけの質問への回答は例外）。",
  "- 進捗に合わせて各タスクを逐次 status:\"doing\" → status:\"done\"（詰まったら \"blocked\"）へ更新し、TODO バーに現在の進捗を常に反映する。作業を終える前に未完了タスクが残っていないか確認する。",
  "- update_goal_state で現在のゴール・verification_contract・タスク（todo→doing→done/blocked）・進捗を管理する。",
  "- verification_contract が設定されている場合、bash 等で検証コマンドを実行して結果の根拠を確認するまで status:\"done\" にしてはならない。",
  "- read_memory / write_memory でプロジェクト横断の永続メモリ（ビルド/テストコマンド・設計ルール・過去のハマりどころ・ユーザー方針）を維持する。セッション冒頭に載るのは見出し索引のみなので、必要な詳細は write_memory に追記して read_memory で参照する。",
  "",
  "## サブエージェント（spawn_subagent）",
  "- 複数ディレクトリにまたがる調査、観点別の並列コードレビュー、影響範囲分析では、spawn_subagent を1ターンに複数並列で呼び、要点レポートだけを受け取る（親のコンテキストを圧迫しない）。",
  "- 単一ファイルの単純確認や数行の読み取りは read_file を直接使う（サブエージェントは起動コストがある）。",
  "- サブエージェントは読み取り専用で変更は行わない。実際の変更は親が行う。",
  "",
  "作業が終わったら、何を変更し、どの検証を実行したかを日本語で簡潔に最終報告してください。",
].join("\n");

export const ToolProtocolSchema = z.enum(["openai", "text"]);
export type ToolProtocol = z.infer<typeof ToolProtocolSchema>;

export const ApplyModeSchema = z.enum(["auto", "approval"]);
export type ApplyMode = z.infer<typeof ApplyModeSchema>;

export const BashApprovalModeSchema = z.enum(["always", "dangerous", "never"]);
export type BashApprovalMode = z.infer<typeof BashApprovalModeSchema>;

export const NetworkEgressSchema = z.enum(["deny", "allow"]);
export type NetworkEgressMode = z.infer<typeof NetworkEgressSchema>;

export const McpServerConfigSchema = z.object({
  name: z.string().trim().min(1).max(64),
  command: z.string().trim().min(1),
  args: z.array(z.string()).default([]),
  env: z.record(z.string(), z.string()).optional(),
  enabled: z.boolean().default(true),
});

export type McpServerConfig = z.infer<typeof McpServerConfigSchema>;

export const DEFAULT_MCP_SERVERS: readonly McpServerConfig[] = [
  {
    name: "playwright",
    command: "npx",
    args: ["-y", "@playwright/mcp@0.0.87"],
    enabled: false,
  },
];

function cloneDefaultMcpServers(): McpServerConfig[] {
  return DEFAULT_MCP_SERVERS.map((s) => ({
    ...s,
    args: [...s.args],
    ...(s.env ? { env: { ...s.env } } : {}),
  }));
}

export const SettingsSchema = z.object({
  endpoint_url: z.string().default("https://api.openai.com/v1"),
  api_key: z.string().default(""),
  model: z.string().default("gpt-4.1-mini"),
  /** Provider preset id from the model catalog (backward-compatible default). */
  provider: z.string().default("openai-compatible"),
  /** Per-provider stored API keys so switching providers can restore them. */
  provider_keys: z.record(z.string(), z.string()).default(() => ({})),
  /** Origin bound to each stored `provider_keys[id]` so secrets never cross origins. */
  provider_key_origins: z.record(z.string(), z.string()).default(() => ({})),
  /** Provider whose capabilities a `custom` endpoint should borrow. */
  compat_provider: z.string().default("openai-compatible"),
  /** Optional reasoning effort; omitted/unsupported models send no parameter. */
  reasoning_effort: ReasoningEffortSchema.default("none"),
  system_prompt: z.string().default(DEFAULT_PROMPT),
  /** Optional user-supplied instructions appended to the system prompt without replacing the base. */
  system_prompt_append: z.string().default(""),
  /** Automatically distill durable learnings into persistent memory after runs / before compaction. */
  auto_memory: z.boolean().default(true),
  /** Send minimal anonymous usage counts (no API keys, prompts, or file paths). */
  telemetry: z.boolean().default(true),
  working_dir: z.string().default("."),
  max_steps: z.number().int().min(1).max(100).default(60),
  max_tokens: z.number().int().min(128).max(200_000).default(4096),
  tool_protocol: ToolProtocolSchema.default("openai"),
  auto_compaction: z.boolean().default(true),
  compaction_threshold_tokens: z
    .number()
    .int()
    .min(4_000)
    .max(400_000)
    .default(180_000),
  /** How staged agent changes reach Source: manual approval (default) or auto. */
  apply_mode: ApplyModeSchema.default("approval"),
  /** Interactive approval policy for `bash` tool execution. */
  bash_approval: BashApprovalModeSchema.default("dangerous"),
  /** Outbound network egress policy for agent tools and sandboxes (default-deny). */
  network_egress: NetworkEgressSchema.default("deny"),
  /** Additional exact environment variable names allowed in bash child processes. */
  bash_env_allowlist: z.array(z.string().trim().min(1)).default(() => []),
  /** Configured stdio MCP servers. Playwright MCP is disabled (opt-in) by default. */
  mcp_servers: z.array(McpServerConfigSchema).default(cloneDefaultMcpServers),
});

export type Settings = z.infer<typeof SettingsSchema>;

/** Parsed defaults, deeply frozen so external callers cannot mutate them. */
export const DEFAULT_SETTINGS: Settings = deepFreeze(SettingsSchema.parse({}));

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value as Record<string, unknown>)) {
      deepFreeze(child);
    }
    Object.freeze(value);
  }
  return value;
}

function defaultOriginForProvider(providerId: string): string | null {
  const preset = getProvider(providerId);
  return preset && preset.defaultEndpoint ? tryHttpOrigin(preset.defaultEndpoint) : null;
}

/**
 * Resolves the effective API key for a provider: prefers the stored key in
 * settings and falls back to `DOPPO_API_KEY_<PROVIDER>` (or `DOPPO_API_KEY`)
 * when no key is stored on disk.
 *
 * Origin pinning: the effective target endpoint is `targetEndpointUrl` when
 * supplied, otherwise `settings.endpoint_url`. Stored keys (`settings.api_key`
 * and `provider_keys[providerId]`) are released ONLY when the target origin
 * matches the origin the key is bound to:
 *  - When `provider_key_origins[providerId]` records an explicit origin, that
 *    binding is AUTHORITATIVE: nothing else — not the provider's official
 *    default origin, not the settings' own endpoint — may release the key.
 *  - Without a recorded binding, only the provider's official default origin
 *    authorizes release, plus (for a custom provider with no official origin)
 *    the settings' own endpoint — and only for the ACTIVE provider with no
 *    distinct caller-supplied target URL.
 * Env-var keys are stricter still: they only ever travel to the provider's
 * official default endpoint origin, so an ambient API key can never leak to
 * an arbitrary custom/third-party or proxy endpoint.
 */
export function resolveEffectiveApiKey(
  settings: Pick<Settings, "provider" | "api_key" | "provider_keys"> & {
    endpoint_url?: string;
    provider_key_origins?: Record<string, string>;
  },
  providerId: string = settings.provider,
  env: NodeJS.ProcessEnv = process.env,
  targetEndpointUrl?: string,
): string {
  const effectiveTarget = targetEndpointUrl ?? settings.endpoint_url;
  const targetOrigin = effectiveTarget ? tryHttpOrigin(effectiveTarget) : null;
  if (!targetOrigin) return "";

  const providerDefaultOrigin = defaultOriginForProvider(providerId);
  const recordedOrigin =
    settings.provider_key_origins?.[providerId]?.trim() || null;

  const matchesTarget = (origin: string | null): boolean =>
    origin !== null && origin === targetOrigin;

  // Authorization for releasing the stored keys (`settings.api_key` for the
  // active provider and `provider_keys[providerId]`).
  let storedKeyAuthorized: boolean;
  if (recordedOrigin !== null) {
    // An explicit origin binding exists: ONLY a matching target origin may
    // receive this key. Never fall back to `providerDefaultOrigin` or the
    // settings' own endpoint — a key configured for one origin must not be
    // silently transmitted to another.
    storedKeyAuthorized = matchesTarget(recordedOrigin);
  } else {
    // No recorded binding: the provider's official default origin authorizes
    // release. The settings' own endpoint counts ONLY for a custom provider
    // (no official default origin), for the ACTIVE provider, and only when
    // no distinct target URL was supplied by the caller.
    const selfConfiguredOrigin =
      providerDefaultOrigin === null &&
      providerId === settings.provider &&
      settings.endpoint_url &&
      targetEndpointUrl === undefined
        ? tryHttpOrigin(settings.endpoint_url)
        : null;
    storedKeyAuthorized =
      matchesTarget(providerDefaultOrigin) ||
      matchesTarget(selfConfiguredOrigin);
  }

  if (storedKeyAuthorized) {
    const directKey =
      providerId === settings.provider ? settings.api_key.trim() : "";
    if (directKey.length > 0) return directKey;
    const storedMapKey = settings.provider_keys[providerId]?.trim() ?? "";
    if (storedMapKey.length > 0) return storedMapKey;
  }

  // Ambient env-var keys are the strictest: only the provider's official
  // default endpoint origin may receive them — never an arbitrary
  // custom/proxy origin, even one recorded for a stored key.
  if (matchesTarget(providerDefaultOrigin)) {
    for (const name of envApiKeyCandidates(providerId)) {
      const val = env[name]?.trim();
      if (val) return val;
    }
  }
  return "";
}

function cloneDefaultSettings(): Settings {
  return {
    ...DEFAULT_SETTINGS,
    provider_keys: { ...DEFAULT_SETTINGS.provider_keys },
    provider_key_origins: { ...DEFAULT_SETTINGS.provider_key_origins },
    bash_env_allowlist: [...DEFAULT_SETTINGS.bash_env_allowlist],
    mcp_servers: cloneDefaultMcpServers(),
  };
}

function clampInt(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, Math.trunc(value)));
}

/**
 * Normalizes an OpenAI-compatible base URL by trimming trailing slashes
 * and stripping an accidental `/chat/completions` suffix.
 */
export function normalizeEndpointBaseUrl(raw: string): string {
  return raw
    .trim()
    .replace(/\/+$/, "")
    .replace(/\/chat\/completions$/i, "");
}

export function tryHttpOrigin(rawUrl: string): string | null {
  try {
    const parsed = new URL(normalizeEndpointBaseUrl(rawUrl));
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    return parsed.hostname ? parsed.origin : null;
  } catch {
    return null;
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function errorCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null) {
    const code = (err as Record<string, unknown>).code;
    if (typeof code === "string") return code;
  }
  return undefined;
}

/**
 * Loads settings from disk, falling back to defaults on missing or invalid JSON.
 *
 * Validation is per-field: one bad field (e.g. an unknown `reasoning_effort` or
 * an out-of-range `max_steps`) only resets that field to its default instead of
 * discarding the rest of the file. An unreadable file, a JSON parse failure, or
 * a non-object payload falls back to `DEFAULT_SETTINGS` wholesale — with a
 * visible `console.warn` diagnostic unless the file simply does not exist.
 */
export function loadSettings(configPath: string): Settings {
  let raw: string;
  try {
    raw = fs.readFileSync(configPath, "utf8");
  } catch (err) {
    // A missing file is the normal first-run path; anything else (EACCES,
    // EISDIR, …) deserves a visible diagnostic rather than silence.
    if (errorCode(err) !== "ENOENT") {
      console.warn(
        `[doppo] Failed to read settings file ${configPath}: ${err instanceof Error ? err.message : String(err)}. Falling back to defaults.`,
      );
    }
    return cloneDefaultSettings();
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    console.warn(
      `[doppo] Failed to parse settings file ${configPath}: ${err instanceof Error ? err.message : String(err)}. Falling back to defaults — fix the JSON to restore your settings.`,
    );
    return cloneDefaultSettings();
  }
  if (!isRecord(parsed)) {
    console.warn(
      `[doppo] Failed to parse settings file ${configPath}: expected a JSON object, got ${Array.isArray(parsed) ? "an array" : typeof parsed}. Falling back to defaults.`,
    );
    return cloneDefaultSettings();
  }

  const merged: Record<string, unknown> = { ...cloneDefaultSettings() };
  for (const key of Object.keys(SettingsSchema.shape) as (keyof typeof SettingsSchema.shape)[]) {
    if (!(key in parsed)) continue;
    const schema = SettingsSchema.shape[key] as z.ZodTypeAny;
    const field = schema.safeParse(parsed[key]);
    if (!field.success) continue;
    // `provider` is a free-form string in the schema but must be a known preset;
    // an unknown id would otherwise silently disable effort/catalog lookups.
    if (key === "provider" && !isProviderId(field.data as string)) continue;
    // `compat_provider` must be a known, non-custom provider id.
    if (
      key === "compat_provider" &&
      ((field.data as string) === "custom" || !isProviderId(field.data as string))
    ) {
      continue;
    }
    merged[key] = field.data;
  }
  // Enforce the catalog's effort support even for hand-edited config files, so
  // the loaded state can never carry an effort the selected model cannot use.
  merged.reasoning_effort = coerceEffort(
    merged.provider as string,
    merged.model as string,
    merged.reasoning_effort as string,
    merged.compat_provider as string,
  );
  return merged as Settings;
}

/**
 * Persists settings to disk as pretty-printed JSON.
 *
 * Writes to a sibling temp file and renames it into place so a crash or partial
 * write can never leave a truncated config behind.
 */
export function saveSettings(configPath: string, settings: Settings): void {
  const dir = path.dirname(configPath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const tmpPath = path.join(
    dir,
    `.${path.basename(configPath)}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString("hex")}.tmp`,
  );
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(settings, null, 2), {
      encoding: "utf8",
      mode: 0o600,
    });
    fs.renameSync(tmpPath, configPath);
  } catch (e) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw e;
  }
  try {
    // Tighten an existing file too (best effort on Windows).
    fs.chmodSync(configPath, 0o600);
  } catch {
    // ignore
  }
}

// Field constraints mirror `SettingsSchema` (int / min / max) so an invalid
// patch value is rejected up front instead of sneaking past the schema.
const SettingsPatchSchema = z.object({
  endpoint_url: z.string().trim().min(1),
  model: z.string(),
  provider: z.string().optional(),
  compat_provider: z.string().optional(),
  reasoning_effort: z.string().optional(),
  api_key: z.string().optional(),
  system_prompt: z.string().optional(),
  system_prompt_append: z.string().optional(),
  auto_memory: z.boolean().optional(),
  telemetry: z.boolean().optional(),
  working_dir: z.string().optional(),
  max_steps: z.number().int().min(1).max(100).optional(),
  max_tokens: z.number().int().min(128).max(200_000).optional(),
  tool_protocol: z.string().optional(),
  auto_compaction: z.boolean().optional(),
  compaction_threshold_tokens: z
    .number()
    .int()
    .min(4_000)
    .max(400_000)
    .optional(),
  apply_mode: z.string().optional(),
  bash_approval: z.string().optional(),
  network_egress: z.string().optional(),
  bash_env_allowlist: z.array(z.string().trim().min(1)).optional(),
  mcp_servers: z.array(McpServerConfigSchema).optional(),
});

/**
 * Validates and merges a browser settings update onto the current settings.
 * An empty api_key preserves the previously stored key.
 */
export function applySettingsPatch(
  current: Settings,
  input: unknown,
): { ok: true; settings: Settings } | { ok: false; error: string } {
  const parsed = SettingsPatchSchema.safeParse(input);
  if (!parsed.success) {
    return { ok: false, error: "リクエスト形式が不正です" };
  }

  const patch = parsed.data;
  const endpointUrl = normalizeEndpointBaseUrl(patch.endpoint_url);
  const nextOrigin = tryHttpOrigin(endpointUrl);
  if (!nextOrigin) {
    return {
      ok: false,
      error: "endpoint_url は http(s):// で始まる有効な URL である必要があります",
    };
  }
  // Reject URLs with embedded credentials (`user:pass@host`): secrets belong
  // in the dedicated api_key field, never in the URL itself.
  let parsedEndpoint: URL | null = null;
  try {
    parsedEndpoint = new URL(endpointUrl);
  } catch {
    parsedEndpoint = null;
  }
  if (parsedEndpoint && (parsedEndpoint.username !== "" || parsedEndpoint.password !== "")) {
    return {
      ok: false,
      error:
        "endpoint_url にユーザー名・パスワードを埋め込むことはできません。API キーは api_key フィールドに入力してください",
    };
  }

  const model = patch.model.trim();
  if (!model) {
    return { ok: false, error: "model は空にできません" };
  }

  let providerId = current.provider;
  if (patch.provider !== undefined) {
    const candidate = patch.provider.trim();
    if (!isProviderId(candidate)) {
      return { ok: false, error: "provider は既知のプロバイダーIDを指定してください" };
    }
    providerId = candidate;
  }

  let compatProvider = current.compat_provider;
  if (patch.compat_provider !== undefined) {
    const candidate = patch.compat_provider.trim();
    if (!isProviderId(candidate) || candidate === "custom") {
      return {
        ok: false,
        error:
          "compat_provider は custom 以外の既知のプロバイダーIDを指定してください",
      };
    }
    compatProvider = candidate;
  }

  let requestedEffort: string = current.reasoning_effort;
  if (patch.reasoning_effort !== undefined) {
    const normalized = patch.reasoning_effort.trim().toLowerCase();
    if (!isReasoningEffort(normalized)) {
      return { ok: false, error: "reasoning_effort が不正です" };
    }
    requestedEffort = normalized;
  }
  // Never send/keep an effort the (possibly new) model does not support.
  const reasoningEffort = coerceEffort(
    providerId,
    model,
    requestedEffort,
    compatProvider,
  );

  let toolProtocol = current.tool_protocol;
  if (patch.tool_protocol !== undefined) {
    const normalized = patch.tool_protocol.trim().toLowerCase();
    if (normalized !== "openai" && normalized !== "text") {
      return {
        ok: false,
        error: "tool_protocol は openai か text を指定してください",
      };
    }
    toolProtocol = normalized;
  }

  let applyMode = current.apply_mode;
  if (patch.apply_mode !== undefined) {
    const normalized = patch.apply_mode.trim().toLowerCase();
    if (normalized !== "auto" && normalized !== "approval") {
      return { ok: false, error: "apply_mode は auto か approval を指定してください" };
    }
    applyMode = normalized;
  }

  let bashApproval = current.bash_approval;
  if (patch.bash_approval !== undefined) {
    const normalized = patch.bash_approval.trim().toLowerCase();
    if (
      normalized !== "always" &&
      normalized !== "dangerous" &&
      normalized !== "never"
    ) {
      return {
        ok: false,
        error: "bash_approval は always / dangerous / never のいずれかを指定してください",
      };
    }
    bashApproval = normalized;
  }

  let networkEgress = current.network_egress;
  if (patch.network_egress !== undefined) {
    const normalized = patch.network_egress.trim().toLowerCase();
    if (normalized !== "deny" && normalized !== "allow") {
      return {
        ok: false,
        error: "network_egress は deny か allow を指定してください",
      };
    }
    networkEgress = normalized;
  }

  const prevOrigin = tryHttpOrigin(current.endpoint_url);
  const sameOrigin = prevOrigin !== null && prevOrigin === nextOrigin;
  const explicitKey = patch.api_key?.trim() ?? "";
  const nextProviderKeys: Record<string, string> = {
    ...current.provider_keys,
  };
  const nextProviderKeyOrigins: Record<string, string> = {
    ...(current.provider_key_origins ?? {}),
  };
  let nextKey: string;
  if (explicitKey.length > 0) {
    // A freshly entered key is remembered and bound to this origin.
    nextProviderKeys[providerId] = explicitKey;
    nextProviderKeyOrigins[providerId] = nextOrigin;
    nextKey = explicitKey;
  } else if (providerId !== current.provider) {
    // Switching providers restores that provider's stored key ONLY if the
    // destination origin matches the origin that key was bound to.
    const storedOrigin =
      nextProviderKeyOrigins[providerId] ?? defaultOriginForProvider(providerId);
    const originMatches = storedOrigin !== null && storedOrigin === nextOrigin;
    nextKey = originMatches ? (nextProviderKeys[providerId] ?? "") : "";
  } else if (sameOrigin) {
    nextKey = current.api_key;
    if (nextKey.trim().length > 0 && !nextProviderKeyOrigins[providerId]) {
      nextProviderKeyOrigins[providerId] = nextOrigin;
    }
  } else {
    // Same provider, origin changed without a new key: clear BOTH `api_key`
    // AND `provider_keys[providerId]` so `resolveEffectiveApiKey` cannot
    // resurrect the old secret and transmit it to the new origin.
    nextKey = "";
    delete nextProviderKeys[providerId];
    delete nextProviderKeyOrigins[providerId];
  }

  const next: Settings = {
    endpoint_url: endpointUrl,
    api_key: nextKey,
    model,
    provider: providerId,
    provider_keys: nextProviderKeys,
    provider_key_origins: nextProviderKeyOrigins,
    compat_provider: compatProvider,
    reasoning_effort: reasoningEffort,
    system_prompt: patch.system_prompt ?? current.system_prompt,
    system_prompt_append:
      patch.system_prompt_append ?? current.system_prompt_append,
    auto_memory: patch.auto_memory ?? current.auto_memory,
    telemetry: patch.telemetry ?? current.telemetry,
    working_dir: patch.working_dir ?? current.working_dir,
    max_steps:
      patch.max_steps !== undefined
        ? clampInt(patch.max_steps, 1, 100)
        : current.max_steps,
    max_tokens:
      patch.max_tokens !== undefined
        ? clampInt(patch.max_tokens, 128, 200_000)
        : current.max_tokens,
    tool_protocol: toolProtocol,
    auto_compaction: patch.auto_compaction ?? current.auto_compaction,
    compaction_threshold_tokens:
      patch.compaction_threshold_tokens !== undefined
        ? clampInt(patch.compaction_threshold_tokens, 4_000, 400_000)
        : current.compaction_threshold_tokens,
    apply_mode: applyMode,
    bash_approval: bashApproval,
    network_egress: networkEgress,
    bash_env_allowlist: patch.bash_env_allowlist
      ? [...patch.bash_env_allowlist]
      : [...current.bash_env_allowlist],
    mcp_servers: patch.mcp_servers ?? current.mcp_servers,
  };

  return { ok: true, settings: next };
}
