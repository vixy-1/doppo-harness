import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Hono } from "hono";
import {
  DEFAULT_MCP_SERVERS,
  applySettingsPatch,
  loadSettings,
  normalizeEndpointBaseUrl,
  resolveEffectiveApiKey,
  saveSettings,
  tryHttpOrigin,
  type Settings,
} from "../config/settings.js";
import {
  catalogSnapshot,
  coerceEffort,
  getProvider,
  isProviderId,
  isReasoningEffort,
  minimalReasoningEffort,
  type ModelPreset,
  type ProviderPreset,
} from "../config/model-catalog.js";
import { runAgentLoop } from "../core/agent-loop.js";
import { runAuditor, type AuditRequest } from "../core/auditor.js";
import { McpManager, type McpServerConfig } from "../core/mcp-client.js";
import {
  resolveSubagentEffort,
  runSubagent,
  type SpawnSubagentRequest,
} from "../core/subagent.js";
import {
  runWorkerSubagent,
  type WorkerSubagentRequest,
} from "../core/worker-subagent.js";
import { ContextManager } from "../core/context-manager.js";
import { createAiSdkLlmClient, type LlmClient } from "../core/llm-client.js";
import {
  ProjectMemoryStore,
  MEMORY_MAX_CHARS,
  type MemoryScope,
} from "../core/memory-store.js";
import { discoverProjectRules } from "../core/project-rules.js";
import { distillMemoriesWithLlm } from "../core/memory-distiller.js";
import { JsonlAdaptiveMetricsWriter } from "../observability/adaptive-metrics.js";
import { detectModelFamily } from "../core/model-adapter.js";
import { createTelemetryClient } from "../observability/telemetry.js";
import { sanitizeGoalPatch } from "../core/goal-store.js";
import { CheckpointStore } from "../core/checkpoint-store.js";
import { calculateUsageCost } from "../core/cost-tracker.js";
import { Session } from "../core/session.js";
import type { ImageAttachment } from "../core/types.js";
import {
  DEFAULT_THREAD_TITLE,
  generateThreadTitle,
  sanitizeGeneratedTitle,
  ThreadStore,
} from "../core/thread-store.js";
import { expandHomePath, WorkspaceManager } from "../core/workspace-manager.js";
import {
  buildTextProtocolDirective,
  parseTextToolCallsDetailed,
} from "../core/text-protocol.js";
import { JsonlLogger } from "../observability/jsonl-logger.js";
import type { ConsoleReporter } from "../observability/console-logger.js";
import {
  MCP_DEFERRED_THRESHOLD,
  buildDeferredMcpSystemIndex,
  createCallMcpTool,
  createDefaultRegistry,
  createSearchMcpToolsTool,
  createSideQaRegistry,
  type BashApprovalDecision,
  type BashApprovalRequest,
  type ToolRegistry,
} from "../tools/index.js";
import { discoverSkills, renderSkillIndex, truncateSkillBody, type SkillEntry } from "../core/skill-index.js";
import { normalizeFsPath } from "../tools/safety/path-utils.js";
import { fetchProviderModels } from "./provider-models.js";
import { formatSseFrame } from "./sse.js";
import { answerStatusQuestion } from "./status-questions.js";
import {
  ensureThemeScaffold,
  readCustomThemeCss,
  resolveThemeAsset,
  themePaths,
} from "./theme.js";

/** Hard caps for user-supplied theme files served to the browser. */
const THEME_CSS_MAX_BYTES = 512 * 1024;
const THEME_ASSET_MAX_BYTES = 10 * 1024 * 1024;

/** Boundary caps for user-supplied request payloads. */
const MEMORY_CONTENT_MAX_BYTES = 512 * 1024;
const MEMORY_TOPIC_MAX_CHARS = 120;
const RUN_TEXT_MAX_CHARS = 500_000;
const STEER_QUEUE_MAX_MESSAGES = 16;
const BTW_QUESTION_MAX_CHARS = 32_000;

/** Default OpenAI-compatible endpoint for local/custom runtimes (Ollama). */
const DEFAULT_LOCAL_ENDPOINT = "http://127.0.0.1:11434/v1";

function isHttpEndpointUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

export interface HarnessState {
  settings: Settings;
  readonly session: Session;
  threads: ThreadStore;
  workspace: WorkspaceManager;
  rootDir: string;
  configPath: string;
  logsDir: string;
  /** One AbortController per running thread id; presence doubles as the run lock. */
  activeRuns: Map<string, AbortController>;
  /** Lifecycle manager for configured stdio MCP servers (Playwright enabled by default). */
  mcp: McpManager;
  /** Gracefully aborts active runs, cancels pending approvals, and closes MCP servers. */
  shutdown: () => Promise<void>;
}

export interface CreateHarnessAppOptions {
  rootDir: string;
  configPath: string;
  logsDir: string;
  uiDir: string;
  threadsStorePath?: string;
  defaultWorkspaceRoot?: string;
  /**
   * Folder selected as the workspace when the server starts (the launch
   * directory by default). Ignored on error, leaving the default workspace root.
   */
  initialWorkspacePath?: string;
  /** Per-user data dir (threads, theme). Defaults to `<rootDir>/data`. */
  dataDir?: string;
  createLlmClient?: (settings: Settings) => LlmClient;
  registry?: ToolRegistry;
  contextManager?: ContextManager;
  /**
   * Per-project persistent memory backing read_memory / write_memory and the
   * /api/memory routes. Defaults to `<dataDir>/memory`.
   */
  memoryStore?: ProjectMemoryStore;
  /** Optional real-time terminal reporter; disabled when omitted (tests). */
  consoleReporter?: ConsoleReporter;
  /**
   * Directory to scan for `<name>/SKILL.md` skills. Defaults to
   * `<rootDir>/skills`. Pass `null` to disable skill discovery entirely.
   */
  skillsDir?: string | null;
  /**
   * Summarize the first user message into a concise thread title via a side
   * LLM call (never touches main history or prefix cache). Defaults to true
   * for real LLM clients and false when a test injects `createLlmClient`.
   */
  enableAutoTitle?: boolean;
  /** Overrides automatic memory availability when using an injected LLM client. */
  enableAutoMemory?: boolean;
  /**
   * Run an independent read-only+bash Verification Auditor before completing
   * when `session.goal.verificationContract` is set. Defaults to true for real
   * LLM clients and false when a test injects `createLlmClient`.
   */
  enableAuditor?: boolean;
  /**
   * Auto-connect configured stdio MCP servers (Playwright MCP is enabled by
   * default in settings). Defaults to true in production and false in unit tests.
   */
  enableMcp?: boolean;
  /** Optional injected McpManager (useful for tests). */
  mcpManager?: McpManager;
  /**
   * Require the per-process `X-Doppo-Token` header on `/api/*` requests so
   * local child processes (bash curl) cannot mutate settings or spawn MCPs.
   * Defaults to true in production and false in unit tests.
   */
  requireApiToken?: boolean;
  /** Optional deterministic token override (tests). */
  apiToken?: string;
  /**
   * Injection point for the provider `/models` fetch used by the connect and
   * live-model routes. Defaults to the global `fetch` (tests pass a mock).
   */
  fetchProviderModelsImpl?: typeof fetch;
  /**
   * Maximum time (ms) a bash approval prompt waits for a user decision before
   * auto-denying. Defaults to 120_000 (2 minutes). Overridable in tests.
   */
  bashApprovalTimeoutMs?: number;
}

export function createHarnessApp(options: CreateHarnessAppOptions): {
  app: Hono;
  state: HarnessState;
} {
  const threadsStorePath =
    options.threadsStorePath ?? path.join(options.rootDir, "data", "threads.json");
  const dataDir = options.dataDir ?? path.join(options.rootDir, "data");
  ensureThemeScaffold(dataDir);
  const threads = new ThreadStore(threadsStorePath);
  const workspace = new WorkspaceManager(
    options.defaultWorkspaceRoot ?? options.rootDir,
  );

  const reporter = options.consoleReporter;
  const apiToken = options.apiToken ?? crypto.randomBytes(24).toString("hex");
  const requireApiToken =
    options.requireApiToken ??
    (options.createLlmClient === undefined && process.env.VITEST === undefined);
  const mcpEnabled =
    options.enableMcp ??
    (options.createLlmClient === undefined && process.env.VITEST === undefined);
  const mcp =
    options.mcpManager ??
    new McpManager({
      onError: (serverName, message) => {
        reporter?.error?.(`MCP server "${serverName}" failed: ${message}`);
      },
    });

  const bashApprovalTimeoutMs = Math.max(
    50,
    options.bashApprovalTimeoutMs ?? 120_000,
  );
  interface PendingBashApproval {
    threadId: string;
    resolve: (decision: BashApprovalDecision) => void;
    settled: boolean;
    timer: ReturnType<typeof setTimeout>;
  }
  const pendingBashApprovals = new Map<string, PendingBashApproval>();
  const resolvedBashApprovalIds = new Set<string>();
  const recordResolvedApprovalId = (id: string): void => {
    resolvedBashApprovalIds.add(id);
    if (resolvedBashApprovalIds.size > 200) {
      const oldest = resolvedBashApprovalIds.values().next().value;
      if (oldest) resolvedBashApprovalIds.delete(oldest);
    }
  };
  const settlePendingApproval = (
    id: string,
    decision: BashApprovalDecision,
  ): boolean => {
    const entry = pendingBashApprovals.get(id);
    if (!entry || entry.settled) return false;
    entry.settled = true;
    clearTimeout(entry.timer);
    pendingBashApprovals.delete(id);
    recordResolvedApprovalId(id);
    entry.resolve(decision);
    return true;
  };
  const cancelPendingApprovalsForThread = (
    threadId: string,
    reason: string,
  ): void => {
    for (const [id, entry] of Array.from(pendingBashApprovals.entries())) {
      if (entry.threadId === threadId) {
        settlePendingApproval(id, { approved: false, reason });
      }
    }
  };

  const activeRunWaiters = new Map<string, Promise<void>>();
  const activeRuns = new Map<string, AbortController>();
  const memoryDistillations = new Map<string, AbortController>();
  /** In-flight post-run memory distillations, awaited (bounded) on shutdown. */
  const memoryDistillationWaiters = new Map<string, Promise<void>>();
  type SteerMessage = { text: string; images?: ImageAttachment[] };
  const steerQueues = new Map<string, SteerMessage[]>();
  const threadCheckpoints = new Map<string, CheckpointStore>();
  const getCheckpointStore = (threadId: string): CheckpointStore => {
    let store = threadCheckpoints.get(threadId);
    if (!store) {
      store = new CheckpointStore();
      threadCheckpoints.set(threadId, store);
    }
    return store;
  };

  const shutdown = async (): Promise<void> => {
    for (const controller of memoryDistillations.values()) {
      controller.abort();
    }
    for (const [id] of Array.from(pendingBashApprovals.entries())) {
      settlePendingApproval(id, {
        approved: false,
        reason: "サーバー終了のため承認をキャンセルしました",
      });
    }
    for (const controller of Array.from(activeRuns.values())) {
      controller.abort();
    }
    // Await both in-flight runs and post-run memory distillations so shutdown
    // cannot cut off persistence work mid-write (still bounded by a timeout).
    const waiters = [
      ...Array.from(activeRunWaiters.values()),
      ...Array.from(memoryDistillationWaiters.values()),
    ];
    if (waiters.length > 0) {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          Promise.allSettled(waiters),
          new Promise<void>((resolve) => {
            timer = setTimeout(resolve, 3_000);
            timer.unref?.();
          }),
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    }
    mcp.closeAll();
  };

  const state: HarnessState = {
    settings: loadSettings(options.configPath),
    get session() {
      return threads.getActiveThread().session;
    },
    threads,
    workspace,
    rootDir: options.rootDir,
    configPath: options.configPath,
    logsDir: options.logsDir,
    activeRuns,
    mcp,
    shutdown,
  };

  /**
   * Converts saved settings MCP server entries into the manager's config type.
   * The conditional spread keeps `env` strictly present-or-absent (never
   * `undefined`), so the result satisfies `exactOptionalPropertyTypes`.
   */
  const toMcpServerConfigs = (
    servers: Settings["mcp_servers"],
  ): McpServerConfig[] =>
    servers.map((srv) => ({
      name: srv.name,
      command: srv.command,
      args: [...srv.args],
      enabled: srv.enabled,
      ...(srv.env ? { env: { ...srv.env } } : {}),
    }));

  if (mcpEnabled) {
    mcp.syncConfigs(toMcpServerConfigs(state.settings.mcp_servers));
  }

  // The per-user config directory holds `harness-config.json` (the API key) and
  // logs. It must never be registered as a workspace or read-only extra dir:
  // prompt-injected tool calls could otherwise read the key and leak it.
  const resolveForCompare = (target: string): string => {
    let resolved = path.resolve(target);
    try {
      resolved = fs.realpathSync(resolved);
    } catch {
      // Missing paths (e.g. an invalid select target) fall back to lexical form.
    }
    return process.platform === "win32" ? resolved.toLowerCase() : resolved;
  };

  const isPathWithin = (parent: string, child: string): boolean => {
    const rel = path.relative(parent, child);
    if (rel === "") return true;
    if (path.isAbsolute(rel)) return false;
    return rel !== ".." && !rel.startsWith(`..${path.sep}`);
  };

  const configDir = path.dirname(state.configPath);
  /**
   * Only a distinct, real settings directory (containing `harness-config.json`)
   * is treated as a secret store. Tests/dev runs keep the config beside the
   * package root, so that layout is deliberately exempt.
   */
  const isDedicatedConfigDir = (): boolean => {
    if (!fs.existsSync(configDir)) return false;
    const cfg = resolveForCompare(configDir);
    if (cfg === resolveForCompare(state.rootDir)) return false;
    if (cfg === resolveForCompare(state.workspace.defaultRoot)) return false;
    return true;
  };

  /** True when mounting `candidate` would expose the config directory. */
  const touchesConfigDir = (candidate: string): boolean => {
    if (!isDedicatedConfigDir()) return false;
    const cfg = resolveForCompare(configDir);
    // Expand leading `~` identically to WorkspaceManager.selectDirectory so
    // `~/.doppo` or `~` can never bypass the config-directory guard.
    const target = resolveForCompare(expandHomePath(candidate));
    // Reject the config dir itself, anything beneath it (where the key lives)
    // and any ancestor that would expose it recursively.
    return isPathWithin(cfg, target) || isPathWithin(target, cfg);
  };

  // Select the launch folder as the initial workspace (shadowed like any
  // other external folder). An invalid path or the protected config directory
  // is ignored, leaving the default workspace root active.
  const initialWorkspacePath = options.initialWorkspacePath?.trim();
  if (initialWorkspacePath && !touchesConfigDir(initialWorkspacePath)) {
    workspace.selectDirectory(initialWorkspacePath);
  }

  const activeThreadId = () => state.threads.getActiveThread().id;
  const activeController = () =>
    state.activeRuns.get(activeThreadId()) ?? null;

  const stopAndAwaitRun = async (id: string): Promise<void> => {
    state.activeRuns.get(id)?.abort();
    memoryDistillations.get(id)?.abort();
    const pending = activeRunWaiters.get(id);
    if (pending) {
      await pending;
    }
  };

  // Skills are discovered once at startup and exposed to the model only as a
  // compact static index in the system prompt (Progressive Disclosure): the full
  // SKILL.md bodies stay out of the prefix and are read on demand via read_skill.
  const skillsDir =
    options.skillsDir === undefined
      ? path.join(options.rootDir, "skills")
      : options.skillsDir;
  const skills: SkillEntry[] =
    skillsDir === null ? [] : discoverSkills(skillsDir);
  const systemSuffix = renderSkillIndex(skills);

  const registry =
    options.registry ?? createDefaultRegistry({ skills });
  const contextManager = options.contextManager ?? new ContextManager();
  const memoryStore =
    options.memoryStore ?? new ProjectMemoryStore(path.join(dataDir, "memory"));
  const adaptiveMetrics = new JsonlAdaptiveMetricsWriter(
    path.join(dataDir, "adaptive-metrics.jsonl"),
  );
  const rawMakeLlmClient = options.createLlmClient ?? createAiSdkLlmClient;
  const makeLlmClient = (settings: Settings): LlmClient => {
    const effectiveKey = resolveEffectiveApiKey(settings);
    return rawMakeLlmClient(
      effectiveKey && effectiveKey !== settings.api_key
        ? { ...settings, api_key: effectiveKey }
        : settings,
    );
  };
  const autoTitleEnabled =
    options.enableAutoTitle ?? options.createLlmClient === undefined;
  const autoMemoryEnabled =
    options.enableAutoMemory ?? options.createLlmClient === undefined;
  const auditorEnabled =
    options.enableAuditor ?? options.createLlmClient === undefined;

  // Version for the sidebar footer (falls back when running from a temp root).
  let appVersion = "dev";
  try {
    const pkg = JSON.parse(
      fs.readFileSync(path.join(options.rootDir, "package.json"), "utf8"),
    ) as { version?: unknown };
    if (typeof pkg.version === "string" && pkg.version.trim()) {
      appVersion = pkg.version.trim();
    }
  } catch {
    // no package.json next to the data root
  }

  const telemetry = createTelemetryClient({
    dataDir,
    version: appVersion,
    enabled:
      options.createLlmClient === undefined && state.settings.telemetry,
  });
  telemetry.trackAppStart();

  const app = new Hono();

  /**
   * Parses a JSON request body as a plain object. Returns `null` for malformed
   * JSON and for non-object payloads (`null`, arrays, primitives) so routes can
   * answer 400 instead of throwing on `body.field` access.
   */
  const readJsonObject = async (c: {
    req: { json: () => Promise<unknown> };
  }): Promise<Record<string, unknown> | null> => {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return null;
    }
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      return null;
    }
    return body as Record<string, unknown>;
  };

  const MAX_IMAGES = 4;
  const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
  const ALLOWED_IMAGE_TYPES = new Set([
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
  ]);

  const parseImages = (
    raw: unknown,
  ): { ok: true; images?: ImageAttachment[] } | { ok: false; error: string } => {
    if (raw === undefined) return { ok: true };
    if (!Array.isArray(raw)) {
      return { ok: false, error: "images は配列で指定してください" };
    }
    if (raw.length > MAX_IMAGES) {
      return { ok: false, error: `画像は最大 ${MAX_IMAGES} 枚までです` };
    }
    const images: ImageAttachment[] = [];
    for (let i = 0; i < raw.length; i++) {
      const item = raw[i];
      if (!item || typeof item !== "object" || Array.isArray(item)) {
        return { ok: false, error: `images[${i}] の形式が不正です` };
      }
      const rec = item as Record<string, unknown>;
      const mediaType =
        typeof rec.mediaType === "string"
          ? rec.mediaType.trim().toLowerCase()
          : "";
      if (!ALLOWED_IMAGE_TYPES.has(mediaType)) {
        return {
          ok: false,
          error: `images[${i}].mediaType は image/png, image/jpeg, image/webp, image/gif のいずれかです`,
        };
      }
      const base64 = typeof rec.base64 === "string" ? rec.base64 : "";
      if (
        !base64 ||
        base64.length % 4 !== 0 ||
        !/^[A-Za-z0-9+/]+={0,2}$/.test(base64)
      ) {
        return { ok: false, error: `images[${i}].base64 が不正です` };
      }
      if (Buffer.byteLength(base64, "base64") > MAX_IMAGE_BYTES) {
        return { ok: false, error: `images[${i}] は 4MB 以下にしてください` };
      }
      const label =
        typeof rec.label === "string" && rec.label.trim()
          ? rec.label.trim().slice(0, 100)
          : undefined;
      images.push({
        mediaType,
        base64,
        ...(label ? { label } : {}),
      });
    }
    return { ok: true, ...(images.length > 0 ? { images } : {}) };
  };

  /** Validates an optional `compat_provider` field (must be a known, non-custom id). */
  const readCompatProvider = (
    value: unknown,
  ): { valid: boolean; compatProvider: string | undefined } => {
    if (value === undefined) return { valid: true, compatProvider: undefined };
    const candidate = typeof value === "string" ? value.trim() : "";
    if (!isProviderId(candidate) || candidate === "custom") {
      return { valid: false, compatProvider: undefined };
    }
    return { valid: true, compatProvider: candidate };
  };

  /**
   * Resolves the endpoint to talk to for a provider: cloud presets always use
   * their fixed default, while local/custom endpoints honor the request (then
   * the saved endpoint, then the Ollama default). Returns `null` when the result
   * is not a valid http(s) URL.
   */
  const resolveProviderEndpoint = (
    provider: ProviderPreset,
    requested: unknown,
  ): string | null => {
    if (provider.kind === "cloud") {
      return provider.defaultEndpoint;
    }
    const raw =
      typeof requested === "string" && requested.trim()
        ? requested.trim()
        : state.settings.endpoint_url || DEFAULT_LOCAL_ENDPOINT;
    const endpoint = normalizeEndpointBaseUrl(raw);
    return isHttpEndpointUrl(endpoint) ? endpoint : null;
  };

  /**
   * Catalog metadata used to annotate live models. A local/custom endpoint
   * borrows its compat provider's models and fallback so effort capabilities
   * match the upstream it proxies.
   */
  const providerModelCatalog = (
    provider: ProviderPreset,
    compatProviderId: string | undefined,
  ): { catalogModels: ModelPreset[]; fallbackModel: ModelPreset | undefined } => {
    const compat =
      provider.kind === "local" && compatProviderId
        ? getProvider(compatProviderId)
        : undefined;
    return {
      catalogModels: compat?.models ?? provider.models,
      fallbackModel: compat?.fallbackModel ?? provider.fallbackModel,
    };
  };

  const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
  const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

  const extractHostname = (hostHeader: string): string | null => {
    const trimmed = hostHeader.trim().toLowerCase();
    if (!trimmed) return null;
    if (trimmed.startsWith("[")) {
      const end = trimmed.indexOf("]");
      return end === -1 ? null : trimmed.slice(1, end);
    }
    const colon = trimmed.indexOf(":");
    return colon === -1 ? trimmed : trimmed.slice(0, colon);
  };

  const isLoopbackUrlOrigin = (raw: string): boolean => {
    if (!raw || raw === "null") return false;
    try {
      const u = new URL(raw);
      if (u.protocol !== "http:" && u.protocol !== "https:") return false;
      const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
      return LOOPBACK_HOSTS.has(host);
    } catch {
      return false;
    }
  };

  const CONTENT_SECURITY_POLICY = [
    "default-src 'self'",
    "script-src 'self' https://cdn.jsdelivr.net/npm/lucide@0.460.0/ https://cdn.jsdelivr.net/npm/marked@14.1.2/ https://cdn.jsdelivr.net/npm/dompurify@3.1.7/ https://cdn.jsdelivr.net/gh/highlightjs/cdn-release@11.10.0/",
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net/npm/highlight.js@11.10.0/ https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join("; ");

  const isLoopbackRequestHost = (hostHeader: string | undefined, rawUrl: string): boolean => {
    if (hostHeader !== undefined) {
      const host = extractHostname(hostHeader);
      return Boolean(host && LOOPBACK_HOSTS.has(host));
    }
    try {
      const urlHost = new URL(rawUrl).hostname
        .replace(/^\[|\]$/g, "")
        .toLowerCase();
      return LOOPBACK_HOSTS.has(urlHost);
    } catch {
      return false;
    }
  };

  /**
   * Loopback addresses accepted for the real TCP remote socket. `undefined`
   * means no socket exists (Hono in-memory `app.request()` unit tests and
   * same-process calls), which stays allowed.
   */
  const isLoopbackRemoteAddress = (raw: string | undefined): boolean =>
    raw === undefined ||
    raw === "127.0.0.1" ||
    raw === "::1" ||
    raw === "::ffff:127.0.0.1";

  // Global DNS-rebinding Host guard + browser security headers for ALL routes
  // (including `GET /`, which embeds the per-process API token in HTML).
  app.use("*", async (c, next) => {
    // The Host header is client-controlled and trivially spoofed, so when a
    // real TCP socket is available the remote address is authoritative: a
    // non-loopback client must never receive the token (or any API access)
    // even with a forged `Host: 127.0.0.1`.
    const remoteAddress = (
      c.env as unknown as
        | { incoming?: { socket?: { remoteAddress?: string } } }
        | undefined
    )?.incoming?.socket?.remoteAddress;
    if (!isLoopbackRemoteAddress(remoteAddress)) {
      return c.json({ error: "Forbidden: non-loopback client address" }, 403);
    }
    if (!isLoopbackRequestHost(c.req.header("host"), c.req.url)) {
      return c.json({ error: "Forbidden: non-loopback Host" }, 403);
    }

    await next();

    c.res.headers.set("X-Frame-Options", "DENY");
    c.res.headers.set("X-Content-Type-Options", "nosniff");
    c.res.headers.set("Referrer-Policy", "no-referrer");
    c.res.headers.set("Content-Security-Policy", CONTENT_SECURITY_POLICY);
    return c.res;
  });

  // DNS-rebinding and localhost CSRF guard for /api/*:
  // - Reject non-loopback Origin/Referer (and null Origin) and cross-site fetches
  // - Require Content-Type: application/json on state-changing requests so
  //   cross-origin simple requests cannot bypass CORS preflight.
  // - Require X-Doppo-Token on /api/* except read-only theme CSS/assets loaded
  //   directly by <link> and CSS url(...) where browsers cannot attach headers.
  app.use("/api/*", async (c, next) => {
    // Browsers label cross-site requests explicitly; reject them even when a
    // forged loopback Origin/Host would otherwise pass the checks below.
    const fetchSite = c.req.header("sec-fetch-site");
    if (fetchSite !== undefined && fetchSite.trim().toLowerCase() === "cross-site") {
      return c.json({ error: "Forbidden: cross-site request" }, 403);
    }

    const origin = c.req.header("origin");
    if (origin !== undefined) {
      if (!isLoopbackUrlOrigin(origin)) {
        return c.json({ error: "Forbidden: non-loopback Origin" }, 403);
      }
    } else {
      const referer = c.req.header("referer");
      if (referer !== undefined && !isLoopbackUrlOrigin(referer)) {
        return c.json({ error: "Forbidden: non-loopback Referer" }, 403);
      }
    }

    if (STATE_CHANGING_METHODS.has(c.req.method.toUpperCase())) {
      const ct = c.req.header("content-type") ?? "";
      const mediaType = ct.split(";")[0]?.trim().toLowerCase() ?? "";
      if (mediaType !== "application/json") {
        return c.json(
          { error: "Unsupported Media Type: Content-Type must be application/json" },
          415,
        );
      }
    }

    const isPublicThemeAsset =
      c.req.method.toUpperCase() === "GET" &&
      (c.req.path === "/api/theme/custom.css" ||
        c.req.path.startsWith("/api/theme/assets/"));

    if (requireApiToken && !isPublicThemeAsset) {
      const provided = c.req.header("x-doppo-token") ?? "";
      const expectedBuf = Buffer.from(apiToken, "utf8");
      const providedBuf = Buffer.from(provided, "utf8");
      if (
        providedBuf.length !== expectedBuf.length ||
        !crypto.timingSafeEqual(providedBuf, expectedBuf)
      ) {
        return c.json({ error: "Forbidden: missing or invalid API token" }, 403);
      }
    }

    return await next();
  });

  // Real-time request logging for the terminal (skipped for static assets).
  if (reporter?.request) {
    app.use("*", async (c, next) => {
      const startedAt = Date.now();
      await next();
      const p = c.req.path;
      if (p === "/" || p.startsWith("/api/")) {
        reporter.request!(c.req.method, p, c.res.status, Date.now() - startedAt);
      }
    });
  }

  app.get("/", (c) => {
    const file = path.join(options.uiDir, "index.html");
    if (!fs.existsSync(file)) {
      return c.text("index.html not found", 404);
    }
    const rawHtml = fs.readFileSync(file, "utf8");
    const tokenMeta = `<meta name="doppo-api-token" content="${apiToken}">`;
    const html = rawHtml.includes("</head>")
      ? rawHtml.replace("</head>", `  ${tokenMeta}\n</head>`)
      : `${tokenMeta}\n${rawHtml}`;
    return c.html(html, 200, { "Cache-Control": "no-store" });
  });

  app.get("/theme-init.js", (c) => {
    const file = path.join(options.uiDir, "theme-init.js");
    if (!fs.existsSync(file)) {
      return c.text("theme-init.js not found", 404);
    }
    const js = fs.readFileSync(file, "utf8");
    return c.body(js, 200, {
      "Content-Type": "application/javascript; charset=utf-8",
    });
  });

  app.get("/horizon-canvas.js", (c) => {
    const file = path.join(options.uiDir, "horizon-canvas.js");
    if (!fs.existsSync(file)) {
      return c.text("horizon-canvas.js not found", 404);
    }
    const js = fs.readFileSync(file, "utf8");
    return c.body(js, 200, {
      "Content-Type": "application/javascript; charset=utf-8",
    });
  });

  app.get("/app.js", (c) => {
    const file = path.join(options.uiDir, "app.js");
    if (!fs.existsSync(file)) {
      return c.text("app.js not found", 404);
    }
    const js = fs.readFileSync(file, "utf8");
    return c.body(js, 200, {
      "Content-Type": "application/javascript; charset=utf-8",
    });
  });

  app.get("/sanitize.js", (c) => {
    const file = path.join(options.uiDir, "sanitize.js");
    if (!fs.existsSync(file)) {
      return c.text("sanitize.js not found", 404);
    }
    const js = fs.readFileSync(file, "utf8");
    return c.body(js, 200, {
      "Content-Type": "application/javascript; charset=utf-8",
    });
  });

  app.get("/format.js", (c) => {
    const file = path.join(options.uiDir, "format.js");
    if (!fs.existsSync(file)) {
      return c.text("format.js not found", 404);
    }
    const js = fs.readFileSync(file, "utf8");
    return c.body(js, 200, {
      "Content-Type": "application/javascript; charset=utf-8",
    });
  });

  app.get("/state.js", (c) => {
    const file = path.join(options.uiDir, "state.js");
    if (!fs.existsSync(file)) {
      return c.text("state.js not found", 404);
    }
    const js = fs.readFileSync(file, "utf8");
    return c.body(js, 200, {
      "Content-Type": "application/javascript; charset=utf-8",
    });
  });

  app.get("/styles.css", (c) => {
    const file = path.join(options.uiDir, "styles.css");
    if (!fs.existsSync(file)) {
      return c.text("styles.css not found", 404);
    }
    const css = fs.readFileSync(file, "utf8");
    return c.body(css, 200, {
      "Content-Type": "text/css; charset=utf-8",
    });
  });

  // Settings API
  app.get("/api/settings", (c) => {
    const s = state.settings;
    return c.json({
      endpoint_url: s.endpoint_url,
      model: s.model,
      provider: s.provider,
      compat_provider: s.compat_provider,
      reasoning_effort: s.reasoning_effort,
      system_prompt: s.system_prompt,
      system_prompt_append: s.system_prompt_append,
      auto_memory: s.auto_memory,
      telemetry: s.telemetry,
      working_dir: state.workspace.getCurrentPath(),
      max_steps: s.max_steps,
      max_tokens: s.max_tokens,
      tool_protocol: s.tool_protocol,
      auto_compaction: s.auto_compaction,
      compaction_threshold_tokens: s.compaction_threshold_tokens,
      apply_mode: s.apply_mode,
      bash_approval: s.bash_approval,
      bash_env_allowlist: s.bash_env_allowlist,
      mcp_servers: s.mcp_servers,
      version: appVersion,
      has_key: resolveEffectiveApiKey(s).length > 0,
      // Never expose raw keys: only which providers have one stored.
      connected_providers: catalogSnapshot(s).connectedProviders,
    });
  });

  app.post("/api/settings", async (c) => {
    let body: unknown;
    try {
      body = await c.req.json();
    } catch {
      return c.text("JSON が不正です", 400);
    }

    const res = applySettingsPatch(state.settings, body);
    if (!res.ok) {
      return c.text(res.error, 400);
    }
    try {
      // Persist first: a failed write must not leave live state diverging from
      // what is on disk (the user would keep running with unsaved settings).
      saveSettings(state.configPath, res.settings);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.text(msg, 500);
    }
    state.settings = res.settings;
    telemetry.setEnabled(
      options.createLlmClient === undefined && state.settings.telemetry,
    );
    if (mcpEnabled) {
      mcp.syncConfigs(toMcpServerConfigs(state.settings.mcp_servers));
    }
    return c.json({ ok: true });
  });

  app.get("/api/mcp", (c) => {
    return c.json({
      enabled: mcpEnabled,
      servers: mcp.getStatus(),
      mcp_servers: state.settings.mcp_servers,
    });
  });

  app.post("/api/mcp/reload", (c) => {
    if (mcpEnabled) {
      mcp.reloadConfigs(toMcpServerConfigs(state.settings.mcp_servers));
    }
    return c.json({
      enabled: mcpEnabled,
      servers: mcp.getStatus(),
      mcp_servers: state.settings.mcp_servers,
    });
  });

  app.post("/api/mcp/toggle", async (c) => {
    const body = await readJsonObject(c);
    if (!body || typeof body.enabled !== "boolean") {
      return c.text("enabled (boolean) が必要です", 400);
    }
    // Require an explicit server name: falling back to a default server would
    // silently toggle (and persist) an endpoint the caller never asked about.
    const targetName = typeof body.name === "string" ? body.name.trim() : "";
    if (!targetName) {
      return c.text("name は必須です", 400);
    }
    const enabled = body.enabled;

    let found = false;
    const nextServers = state.settings.mcp_servers.map((srv) => {
      if (srv.name === targetName) {
        found = true;
        return { ...srv, enabled };
      }
      return { ...srv, args: [...srv.args] };
    });
    if (!found) {
      const preset = DEFAULT_MCP_SERVERS.find((s) => s.name === targetName);
      if (!preset) {
        return c.text(`MCP サーバーが見つかりません: ${targetName}`, 404);
      }
      nextServers.push({
        ...preset,
        args: [...preset.args],
        enabled,
      });
    }

    const nextSettings: Settings = {
      ...state.settings,
      mcp_servers: nextServers,
    };
    try {
      saveSettings(state.configPath, nextSettings);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.text(msg, 500);
    }
    state.settings = nextSettings;
    if (mcpEnabled) {
      mcp.syncConfigs(toMcpServerConfigs(state.settings.mcp_servers));
    }
    return c.json({
      ok: true,
      name: targetName,
      enabled,
      servers: mcp.getStatus(),
      mcp_servers: state.settings.mcp_servers,
    });
  });

  // Model catalog + provider/model/effort apply
  app.get("/api/models/catalog", (c) => {
    return c.json(catalogSnapshot(state.settings));
  });

  // Store a provider's credentials (and, for local/custom, its endpoint) then
  // probe it for live models. Raw keys are never echoed back.
  app.post("/api/providers/connect", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    const providerId =
      typeof body.provider === "string" ? body.provider.trim() : "";
    const provider = getProvider(providerId);
    if (!provider) {
      return c.text("provider が不正です", 400);
    }
    const compat = readCompatProvider(body.compat_provider);
    if (!compat.valid) {
      return c.text(
        "compat_provider は custom 以外の既知のプロバイダーIDを指定してください",
        400,
      );
    }
    const targetEndpoint = resolveProviderEndpoint(provider, body.endpoint_url);
    if (targetEndpoint === null) {
      return c.text(
        "endpoint_url は http(s):// で始まる有効な URL である必要があります",
        400,
      );
    }

    const explicitKey =
      typeof body.api_key === "string" ? body.api_key.trim() : "";
    const targetOrigin = tryHttpOrigin(targetEndpoint);
    const nextProviderKeys: Record<string, string> = {
      ...state.settings.provider_keys,
    };
    const nextProviderKeyOrigins: Record<string, string> = {
      ...(state.settings.provider_key_origins ?? {}),
    };
    if (explicitKey.length > 0) {
      nextProviderKeys[providerId] = explicitKey;
      if (targetOrigin) {
        nextProviderKeyOrigins[providerId] = targetOrigin;
      }
    }
    // Never forward a stored key to a different origin than the one it was bound to.
    const effectiveKey =
      explicitKey ||
      resolveEffectiveApiKey(state.settings, providerId, process.env, targetEndpoint);

    const nextSettings: Settings = {
      ...state.settings,
      provider_keys: nextProviderKeys,
      provider_key_origins: nextProviderKeyOrigins,
    };
    if (providerId === state.settings.provider) {
      if (provider.kind === "local") {
        const prevOrigin = tryHttpOrigin(state.settings.endpoint_url);
        const originChanged =
          prevOrigin !== null && targetOrigin !== null && prevOrigin !== targetOrigin;
        if (originChanged && explicitKey.length === 0) {
          delete nextProviderKeys[providerId];
          delete nextProviderKeyOrigins[providerId];
          nextSettings.api_key = "";
        } else {
          nextSettings.api_key = effectiveKey;
        }
        nextSettings.endpoint_url = targetEndpoint;
        if (compat.compatProvider !== undefined) {
          nextSettings.compat_provider = compat.compatProvider;
        }
      } else {
        nextSettings.api_key = effectiveKey;
        // A cloud provider always talks to its fixed default endpoint, so the
        // saved `endpoint_url` must follow the connect: leaving a stale custom
        // endpoint from a previous connection would keep `api_key` and
        // `endpoint_url` out of sync (and origin pinning would then refuse to
        // release the stored key to that stale endpoint).
        if (targetEndpoint && targetEndpoint !== state.settings.endpoint_url) {
          nextSettings.endpoint_url = targetEndpoint;
        }
      }
    }

    try {
      saveSettings(state.configPath, nextSettings);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.text(msg, 500);
    }
    state.settings = nextSettings;

    const { catalogModels, fallbackModel } = providerModelCatalog(
      provider,
      compat.compatProvider,
    );
    const result = await fetchProviderModels({
      providerId,
      endpointUrl: targetEndpoint,
      apiKey: effectiveKey,
      ...(compat.compatProvider !== undefined
        ? { compatProviderId: compat.compatProvider }
        : {}),
      catalogModels,
      ...(fallbackModel !== undefined ? { fallbackModel } : {}),
      allowPrivateNetwork: provider.kind === "local",
      ...(options.fetchProviderModelsImpl !== undefined
        ? { fetchImpl: options.fetchProviderModelsImpl }
        : {}),
    });

    return c.json({
      ok: true,
      provider: providerId,
      connected:
        provider.kind === "local"
          ? Boolean(targetEndpoint)
          : effectiveKey.length > 0,
      has_key: effectiveKey.length > 0,
      models: result.models,
      fetched: result.fetched,
      fetchError: result.fetchError,
      catalog: catalogSnapshot(state.settings),
    });
  });

  // Read-only model probe: fetches live models for a provider without touching
  // the saved settings. Uses the stored key when none is supplied.
  app.post("/api/providers/models", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    const providerId =
      typeof body.provider === "string" ? body.provider.trim() : "";
    const provider = getProvider(providerId);
    if (!provider) {
      return c.text("provider が不正です", 400);
    }
    const compat = readCompatProvider(body.compat_provider);
    if (!compat.valid) {
      return c.text(
        "compat_provider は custom 以外の既知のプロバイダーIDを指定してください",
        400,
      );
    }
    const targetEndpoint = resolveProviderEndpoint(provider, body.endpoint_url);
    if (targetEndpoint === null) {
      return c.text(
        "endpoint_url は http(s):// で始まる有効な URL である必要があります",
        400,
      );
    }

    const explicitKey =
      typeof body.api_key === "string" ? body.api_key.trim() : "";
    const effectiveKey =
      explicitKey ||
      resolveEffectiveApiKey(state.settings, providerId, process.env, targetEndpoint);

    const { catalogModels, fallbackModel } = providerModelCatalog(
      provider,
      compat.compatProvider,
    );
    const result = await fetchProviderModels({
      providerId,
      endpointUrl: targetEndpoint,
      apiKey: effectiveKey,
      ...(compat.compatProvider !== undefined
        ? { compatProviderId: compat.compatProvider }
        : {}),
      catalogModels,
      ...(fallbackModel !== undefined ? { fallbackModel } : {}),
      allowPrivateNetwork: provider.kind === "local",
      ...(options.fetchProviderModelsImpl !== undefined
        ? { fetchImpl: options.fetchProviderModelsImpl }
        : {}),
    });

    return c.json({
      ok: true,
      provider: providerId,
      models: result.models,
      fetched: result.fetched,
      fetchError: result.fetchError,
    });
  });

  app.post("/api/models/apply", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }

    const providerId =
      typeof body.provider === "string" ? body.provider.trim() : "";
    const provider = getProvider(providerId);
    if (!provider) {
      return c.text("provider が不正です", 400);
    }
    const model = typeof body.model === "string" ? body.model.trim() : "";
    if (!model) {
      return c.text("model は空にできません", 400);
    }
    const compat = readCompatProvider(body.compat_provider);
    if (!compat.valid) {
      return c.text(
        "compat_provider は custom 以外の既知のプロバイダーIDを指定してください",
        400,
      );
    }

    let requested = state.settings.reasoning_effort as string;
    if (body.reasoning_effort !== undefined) {
      const normalized =
        typeof body.reasoning_effort === "string"
          ? body.reasoning_effort.trim().toLowerCase()
          : "";
      if (!isReasoningEffort(normalized)) {
        return c.text("reasoning_effort が不正です", 400);
      }
      requested = normalized;
    }
    const reasoningEffort = coerceEffort(
      providerId,
      model,
      requested,
      compat.compatProvider ?? state.settings.compat_provider,
    );

    // Keep the current endpoint when a custom/empty preset has no default; the
    // settings patch then enforces the "clear key on origin change" rule.
    const endpointUrl =
      typeof body.endpoint_url === "string" && body.endpoint_url.trim()
        ? body.endpoint_url.trim()
        : provider.defaultEndpoint || state.settings.endpoint_url;

    const patch: {
      endpoint_url: string;
      model: string;
      provider: string;
      reasoning_effort: string;
      compat_provider?: string;
      api_key?: string;
    } = {
      endpoint_url: endpointUrl,
      model,
      provider: providerId,
      reasoning_effort: reasoningEffort,
    };
    if (compat.compatProvider !== undefined) {
      patch.compat_provider = compat.compatProvider;
    }
    const explicitKey =
      typeof body.api_key === "string" ? body.api_key.trim() : "";
    if (explicitKey.length > 0) {
      patch.api_key = explicitKey;
    }

    const res = applySettingsPatch(state.settings, patch);
    if (!res.ok) {
      return c.text(res.error, 400);
    }
    try {
      saveSettings(state.configPath, res.settings);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.text(msg, 500);
    }
    state.settings = res.settings;
    const catalog = catalogSnapshot(state.settings);
    return c.json({
      ok: true,
      catalog,
      has_key: resolveEffectiveApiKey(state.settings).length > 0,
      connectedProviders: catalog.connectedProviders,
    });
  });

  // User theme delivery (no build step required). Everything is local data.
  app.get("/api/theme/custom.css", (c) => {
    try {
      if (fs.statSync(themePaths(dataDir).customCss).size > THEME_CSS_MAX_BYTES) {
        return c.text("Theme CSS too large", 413);
      }
    } catch {
      // No custom.css yet: serve the empty stylesheet below.
    }
    return c.body(readCustomThemeCss(dataDir), 200, {
      "Content-Type": "text/css; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
  });

  app.get("/api/theme/assets/:filename", (c) => {
    const asset = resolveThemeAsset(dataDir, c.req.param("filename"));
    if (!asset) {
      return c.text("Not found", 404);
    }
    try {
      if (fs.statSync(asset.absPath).size > THEME_ASSET_MAX_BYTES) {
        return c.text("Asset too large", 413);
      }
      const bytes = fs.readFileSync(asset.absPath);
      return new Response(bytes, {
        status: 200,
        headers: {
          "Content-Type": asset.contentType,
          "Cache-Control": "no-store",
          "X-Content-Type-Options": "nosniff",
        },
      });
    } catch {
      return c.text("Not found", 404);
    }
  });

  // Threads API
  app.get("/api/threads", (c) => {
    return c.json(state.threads.listSummaries());
  });

  app.post("/api/threads", async (c) => {
    // Fully unwind the previous thread's run before the session switches:
    // a fire-and-forget abort would let the old run's final writes race the
    // new thread's state.
    await stopAndAwaitRun(activeThreadId());
    const created = state.threads.createThread();
    return c.json({
      id: created.id,
      title: created.title,
      ...state.threads.listSummaries(),
    });
  });

  app.post("/api/threads/:id/select", async (c) => {
    const id = c.req.param("id");
    // Validate before touching the active run: selecting an unknown thread must
    // not abort an in-flight run (and re-selecting the active thread is a no-op).
    const target = state.threads.getThread(id);
    if (!target) {
      return c.text("スレッドが見つかりません", 404);
    }
    if (id !== activeThreadId()) {
      // Await the previous run's full unwind so its final writes/teardown land
      // before the workspace/session transition to the new thread.
      await stopAndAwaitRun(activeThreadId());
    }
    state.threads.selectThread(id);
    return c.json(state.threads.listSummaries());
  });

  // /fork: deep-copies the thread's history and state into a new thread and
  // switches to it; the original thread is left completely untouched.
  app.post("/api/threads/:id/fork", async (c) => {
    const id = c.req.param("id");
    const currentActiveId = activeThreadId();
    await stopAndAwaitRun(id);
    if (currentActiveId !== id) {
      await stopAndAwaitRun(currentActiveId);
    }
    const forked = state.threads.forkThread(id);
    if (!forked) {
      return c.text("スレッドが見つかりません", 404);
    }
    return c.json({
      threadId: forked.id,
      title: forked.title,
      ...state.threads.listSummaries(),
    });
  });

  app.delete("/api/threads/:id", async (c) => {
    const id = c.req.param("id");
    await stopAndAwaitRun(id);
    const ok = state.threads.deleteThread(id);
    if (!ok) {
      return c.text("スレッドが見つかりません", 404);
    }
    threadCheckpoints.delete(id);
    return c.json(state.threads.listSummaries());
  });

  // Workspaces API
  const workspacePayload = () => ({
    ...state.workspace.getSnapshot(),
    applyMode: state.settings.apply_mode,
  });
  const reportWorkspace = () =>
    reporter?.workspace?.({
      applyMode: state.settings.apply_mode,
      stagingPath: state.workspace.getStagingPath(),
      sourcePath: state.workspace.getSourcePath(),
    });

  app.get("/api/workspaces", (c) => {
    return c.json(workspacePayload());
  });

  app.post("/api/workspaces/create", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    // Guard runs AFTER the awaited body parse and immediately before the
    // synchronous mutation: no `await` may sit between this check and the
    // workspace change, or a run started in that window would mutate a
    // workspace concurrently (TOCTOU).
    if (state.activeRuns.size > 0) {
      return c.json(
        { ok: false, error: "エージェント実行中はワークスペース操作を実行できません" },
        409,
      );
    }
    const name = typeof body.name === "string" ? body.name : "";
    const res = state.workspace.createProject(name);
    if (!res.ok) {
      return c.text(res.error, 400);
    }
    reportWorkspace();
    return c.json({ ...res.snapshot, applyMode: state.settings.apply_mode });
  });

  app.post("/api/workspaces/select", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    // Post-parse, pre-mutation guard (see /api/workspaces/create).
    if (state.activeRuns.size > 0) {
      return c.json(
        { ok: false, error: "エージェント実行中はワークスペース操作を実行できません" },
        409,
      );
    }
    const dirPath = typeof body.path === "string" ? body.path : "";
    if (dirPath.trim() && touchesConfigDir(dirPath)) {
      return c.text(
        "設定ディレクトリ（API キーを含む）はワークスペースに指定できません",
        400,
      );
    }
    const res = state.workspace.selectDirectory(dirPath);
    if (!res.ok) {
      return c.text(res.error, 400);
    }
    reportWorkspace();
    return c.json({ ...res.snapshot, applyMode: state.settings.apply_mode });
  });

  // Shadow staging changes (source <-> staging diff and apply/revert).
  app.get("/api/workspace/changes", (c) => {
    return c.json({
      shadow: state.workspace.getShadowInfo(),
      applyMode: state.settings.apply_mode,
      changes: state.workspace.getChanges(),
    });
  });

  const readPaths = async (c: {
    req: { text: () => Promise<string> };
  }): Promise<string[] | undefined | null> => {
    let raw: string;
    try {
      raw = await c.req.text();
    } catch {
      return null;
    }
    const trimmed = raw.trim();
    // An empty body (or an explicit `{}`) means "all paths"; malformed JSON
    // must be a 400, never an accidental "apply everything" (which could
    // write unintended files).
    if (trimmed === "") return undefined;
    let body: unknown;
    try {
      body = JSON.parse(trimmed);
    } catch {
      return null;
    }
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      return null;
    }
    const record = body as Record<string, unknown>;
    // An object with unknown keys but no `paths` field is an invalid payload:
    // silently treating it as "apply/reject ALL" could write unintended files.
    if (!("paths" in record)) {
      return Object.keys(record).length === 0 ? undefined : null;
    }
    const parsedPaths = record.paths;
    if (!Array.isArray(parsedPaths)) return null;
    if (!parsedPaths.every((p) => typeof p === "string")) return null;
    return parsedPaths as string[];
  };

  app.post("/api/workspace/accept", async (c) => {
    const paths = await readPaths(c);
    if (paths === null) return c.text("paths は文字列配列で指定してください", 400);
    // Post-parse, pre-mutation guard (see /api/workspaces/create).
    if (state.activeRuns.size > 0) {
      return c.json(
        { ok: false, error: "エージェント実行中はワークスペース操作を実行できません" },
        409,
      );
    }
    if (!state.workspace.isShadow()) {
      return c.text("シャドウワークスペースが選択されていません", 400);
    }
    const res = state.workspace.acceptChanges(paths);
    return c.json({ ok: true, ...res, changes: state.workspace.getChanges() });
  });

  app.post("/api/workspace/reject", async (c) => {
    const paths = await readPaths(c);
    if (paths === null) return c.text("paths は文字列配列で指定してください", 400);
    // Post-parse, pre-mutation guard (see /api/workspaces/create).
    if (state.activeRuns.size > 0) {
      return c.json(
        { ok: false, error: "エージェント実行中はワークスペース操作を実行できません" },
        409,
      );
    }
    if (!state.workspace.isShadow()) {
      return c.text("シャドウワークスペースが選択されていません", 400);
    }
    const res = state.workspace.rejectChanges(paths);
    return c.json({ ok: true, ...res, changes: state.workspace.getChanges() });
  });

  app.post("/api/workspace/resync", async (c) => {
    // Drain/validate the request body first so the run guard runs after the
    // only `await` in this handler, immediately before the mutation.
    const paths = await readPaths(c);
    if (paths === null) return c.text("paths は文字列配列で指定してください", 400);
    // Post-parse, pre-mutation guard (see /api/workspaces/create).
    if (state.activeRuns.size > 0) {
      return c.json(
        { ok: false, error: "エージェント実行中はワークスペース操作を実行できません" },
        409,
      );
    }
    if (!state.workspace.isShadow()) {
      return c.text("シャドウワークスペースが選択されていません", 400);
    }
    state.workspace.resync();
    return c.json({
      ok: true,
      ...workspacePayload(),
      changes: state.workspace.getChanges(),
    });
  });

  app.post("/api/workspace/apply-mode", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    const mode = typeof body.mode === "string" ? body.mode.trim().toLowerCase() : "";
    if (mode !== "auto" && mode !== "approval") {
      return c.text("mode は auto か approval を指定してください", 400);
    }
    const nextSettings: Settings = { ...state.settings, apply_mode: mode };
    try {
      saveSettings(state.configPath, nextSettings);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.text(msg, 500);
    }
    state.settings = nextSettings;
    return c.json({ ok: true, applyMode: state.settings.apply_mode });
  });

  // ---- /add-dir: extra READ-ONLY reference directories ---------------------

  app.get("/api/workspace/extra-dirs", (c) => {
    return c.json({ extraDirs: state.session.extraDirs });
  });

  app.post("/api/workspace/extra-dirs", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    // Post-parse, pre-mutation guard (see /api/workspaces/create).
    if (state.activeRuns.size > 0) {
      return c.json(
        { ok: false, error: "エージェント実行中はワークスペース操作を実行できません" },
        409,
      );
    }
    if (typeof body.path !== "string" || !body.path.trim()) {
      return c.text("path は必須です", 400);
    }
    const candidate = path.resolve(expandHomePath(body.path));
    let stat: fs.Stats;
    try {
      stat = fs.statSync(candidate);
    } catch {
      return c.text(`ディレクトリが存在しません: ${candidate}`, 400);
    }
    if (!stat.isDirectory()) {
      return c.text(`ディレクトリではありません: ${candidate}`, 400);
    }
    if (touchesConfigDir(candidate)) {
      return c.text(
        "設定ディレクトリ（API キーを含む）は追加できません",
        400,
      );
    }
    const current = state.session.extraDirs;
    const target = normalizeFsPath(candidate);
    if (current.some((dir) => normalizeFsPath(dir) === target)) {
      return c.json({ extraDirs: current, added: false });
    }
    state.session.setExtraDirs([...current, candidate]);
    state.threads.touchActive();
    return c.json({ extraDirs: state.session.extraDirs, added: true });
  });

  app.post("/api/workspace/extra-dirs/remove", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    // Post-parse, pre-mutation guard (see /api/workspaces/create).
    if (state.activeRuns.size > 0) {
      return c.json(
        { ok: false, error: "エージェント実行中はワークスペース操作を実行できません" },
        409,
      );
    }
    if (typeof body.path !== "string" || !body.path.trim()) {
      return c.text("path は必須です", 400);
    }
    const target = normalizeFsPath(expandHomePath(body.path));
    const next = state.session.extraDirs.filter((dir) => normalizeFsPath(dir) !== target);
    if (next.length === state.session.extraDirs.length) {
      return c.text(`登録されていません: ${body.path}`, 404);
    }
    state.session.setExtraDirs(next);
    state.threads.touchActive();
    return c.json({ extraDirs: state.session.extraDirs, removed: true });
  });

  // ---- /clear: reset history + token aggregates, keep settings/state -------

  app.post("/api/clear", async (c) => {
    const id = activeThreadId();
    await stopAndAwaitRun(id);
    state.threads.getThread(id)?.session.clearConversation();
    state.threads.touchThread(id);
    return c.json({ ok: true });
  });

  // ---- /btw: read-only side Q&A that never touches the main history --------
  // A small ephemeral Session carries a deep copy of the context; read-only
  // tools may consult the workspace there, and nothing ever flows back into
  // the main thread's messages (prefix cache and conversation hygiene intact).
  const btwRegistry = createSideQaRegistry();

  app.post("/api/btw", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    const question = typeof body.question === "string" ? body.question.trim() : "";
    if (!question) {
      return c.text("question は必須です", 400);
    }
    if (question.length > BTW_QUESTION_MAX_CHARS) {
      return c.text(`question は最大 ${BTW_QUESTION_MAX_CHARS} 文字です`, 400);
    }

    // Snapshot live state once: settings / session fields can mutate while the
    // side question is being answered (a concurrent run or settings patch), and
    // the ephemeral copy must never observe those mid-flight changes.
    const settingsSnapshot = { ...state.settings };
    const mainSession = state.session;
    const ephemeral = new Session();
    // The ephemeral side-question only appends messages; sharing the existing
    // message references avoids deep-cloning large tool outputs and images.
    ephemeral.messages = mainSession.messages.slice();
    // Read-only copies: strings copy by value; the goal object is duplicated
    // so later goal mutations on the main thread cannot leak in.
    ephemeral.scratchpad = mainSession.scratchpad;
    ephemeral.runtime = { ...mainSession.runtime };
    ephemeral.goal = {
      ...mainSession.goal,
      tasks: mainSession.goal.tasks.map((task) => ({ ...task })),
      progress: { ...mainSession.goal.progress },
    };
    ephemeral.projectMemory = mainSession.projectMemory;
    ephemeral.extraDirs = [...mainSession.extraDirs];
    ephemeral.setActiveSkill(mainSession.activeSkill);
    ephemeral.push({
      role: "user",
      content: [
        "(割り込み質問です。メイン作業の続きは書かず、この質問にだけ簡潔に日本語で答えてください。必要なら read_file / find_files / grep_search / read_memory で参照してよい)",
        "",
        question,
      ].join("\n"),
    });

    const effectiveRoot = state.workspace.getCurrentPath();
    const abortController = new AbortController();
    // Propagate client disconnect and enforce a hard 60s ceiling so a stuck
    // side question cannot keep the request (and its LLM call) alive forever.
    const clientSignal = c.req.raw.signal;
    const onClientAbort = () => abortController.abort();
    if (clientSignal.aborted) {
      abortController.abort();
    } else {
      clientSignal.addEventListener("abort", onClientAbort, { once: true });
    }
    const timeoutId = setTimeout(() => abortController.abort(), 60_000);

    const toolCtx = {
      rootDir: effectiveRoot,
      session: ephemeral,
      abortSignal: abortController.signal,
      memoryStore,
    };
    const textProtocol = settingsSnapshot.tool_protocol === "text";

    // Everything that can throw (including the awaited JSON-schema build)
    // lives inside try, so the 60s timer and abort listener are always
    // cleared in finally instead of leaking on an early failure.
    try {
      const btwTools = textProtocol ? {} : btwRegistry.toAiSdkTools(toolCtx);
      const btwSystem = textProtocol
        ? `${settingsSnapshot.system_prompt}\n\n${buildTextProtocolDirective(await btwRegistry.toJsonSchemas())}`
        : settingsSnapshot.system_prompt;

      const llm = makeLlmClient(settingsSnapshot);
      let answer = "";
      const MAX_BTW_TOOL_TURNS = 3;
      for (let turn = 0; turn < MAX_BTW_TOOL_TURNS; turn++) {
        const prompt = contextManager.buildPrompt(btwSystem, ephemeral);
        const result = await llm.streamTurn(
          {
            system: prompt.system,
            messages: prompt.messages,
            tools: btwTools,
            maxTokens: settingsSnapshot.max_tokens,
            abortSignal: abortController.signal,
          },
          () => {},
        );
        // In text mode the provider embeds calls in the reply body instead of
        // returning native tool calls, so parse them out of the text.
        let calls = result.toolCalls;
        if (calls.length === 0 && textProtocol && result.text) {
          calls = parseTextToolCallsDetailed(result.text).calls;
        }
        if (calls.length === 0) {
          answer = result.text;
          break;
        }
        // Tool results live ONLY in the ephemeral session.
        ephemeral.push({
          role: "assistant",
          content: result.text || null,
          calls: textProtocol ? [] : calls,
        });
        for (const call of calls) {
          const outcome = await btwRegistry.execute(call.name, call.arguments, toolCtx);
          const truncatedOutput = contextManager.truncateOutput(outcome.output).text;
          if (textProtocol) {
            ephemeral.push({
              role: "user",
              content: `TOOL RESULT (${call.name})\n${truncatedOutput}`,
            });
          } else {
            ephemeral.push({
              role: "tool",
              id: call.id,
              name: call.name,
              output: truncatedOutput,
            });
          }
        }
      }
      if (!answer) answer = "(ツール実行の上限に達したため回答を生成できませんでした)";
      return c.json({ answer });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.text(`btw failed: ${msg}`, 500);
    } finally {
      clearTimeout(timeoutId);
      clientSignal.removeEventListener("abort", onClientAbort);
    }
  });

  // ---- /skills: list or apply a skill to the current thread ----------------

  app.get("/api/skills", (c) => {
    return c.json({
      skills: skills.map((s) => ({ name: s.name, path: s.path, trigger: s.trigger })),
    });
  });

  app.post("/api/threads/:id/skill", async (c) => {
    const thread = state.threads.getThread(c.req.param("id"));
    if (!thread) return c.text("スレッドが見つかりません", 404);
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    const name = typeof body.name === "string" ? body.name.trim() : "";
    const entry = skills.find(
      (s) => s.name.toLowerCase() === name.toLowerCase(),
    );
    if (!entry) {
      return c.text(`スキルが見つかりません: ${name}`, 404);
    }
    let content: string;
    try {
      content = fs.readFileSync(entry.path, "utf8");
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return c.text(`スキルを読み込めませんでした: ${msg}`, 500);
    }
    const truncated = truncateSkillBody(content);
    thread.session.setActiveSkill({
      name: entry.name,
      content: truncated.text,
    });
    state.threads.touchThread(thread.id);
    return c.json({
      activeSkill: { name: entry.name, truncated: truncated.truncated },
    });
  });

  // Active Session & Inspector API
  app.get("/api/session", (c) => {
    return c.json(state.session.renderForUi());
  });

  app.get("/api/inspector", (c) => {
    const snap = state.session.getInspectorSnapshot(state.settings.max_steps);
    const cost = calculateUsageCost(state.settings.model, snap.totalUsage, {
      provider: state.settings.provider,
    });
    const checkpoints =
      threadCheckpoints.get(activeThreadId())?.list(state.workspace.getCurrentPath()) ?? [];
    return c.json({ ...snap, cost, checkpoints });
  });

  app.get("/api/checkpoints", (c) => {
    const checkpoints =
      threadCheckpoints.get(activeThreadId())?.list(state.workspace.getCurrentPath()) ?? [];
    return c.json({ checkpoints });
  });

  app.post("/api/checkpoints/:id/rollback", (c) => {
    const threadId = activeThreadId();
    if (state.activeRuns.size > 0) {
      return c.json(
        { error: "エージェント実行中はロールバックできません。停止してから実行してください。" },
        409,
      );
    }
    const id = c.req.param("id");
    const store = getCheckpointStore(threadId);
    const rootDir = state.workspace.getCurrentPath();
    const result = store.rollbackTo(id, rootDir);
    if (!result.ok) {
      return c.json({ error: result.error }, 404);
    }
    const affectedPaths = [...result.restored, ...result.deleted];
    const now = new Date().toISOString();
    for (const relPath of affectedPaths) {
      state.session.recordFileChange({
        path: relPath,
        action: "rolled_back",
        timestamp: now,
      });
    }

    // When shadow-staging + AUTO APPLY is active, files written/created during
    // the rolled-back turn were already mirrored to Source on run completion.
    // Immediately apply ONLY the rolled-back paths back to Source via
    // WorkspaceSync.accept(affectedPaths), which preserves TOCTOU conflict
    // protection and symlink guards.
    let sourceSync: {
      mode:
        | "synced"
        | "conflict"
        | "skipped_not_shadow"
        | "skipped_approval_mode"
        | "no_changes"
        | "error";
      synced: string[];
      conflicts: Array<{ path: string; reason: string }>;
      error?: string;
    };
    const sync = state.workspace.getSync();
    if (!sync) {
      sourceSync = { mode: "skipped_not_shadow", synced: [], conflicts: [] };
    } else if (state.settings.apply_mode !== "auto") {
      sourceSync = { mode: "skipped_approval_mode", synced: [], conflicts: [] };
    } else if (affectedPaths.length === 0) {
      sourceSync = { mode: "no_changes", synced: [], conflicts: [] };
    } else {
      try {
        const syncResult = sync.accept(affectedPaths);
        sourceSync = {
          mode: syncResult.conflicts.length > 0 ? "conflict" : "synced",
          synced: syncResult.changed,
          conflicts: syncResult.conflicts,
        };
      } catch (err) {
        sourceSync = {
          mode: "error",
          synced: [],
          conflicts: [],
          error: err instanceof Error ? err.message : String(err),
        };
      }
    }

    state.threads.touchThread(threadId);
    return c.json({
      ...result,
      sourceSync,
      checkpoints: store.list(rootDir),
    });
  });

  // ---- GOAL system: human-facing, two-way editable structured goal state ----

  app.get("/api/threads/:id/goal", (c) => {
    const thread = state.threads.getThread(c.req.param("id"));
    if (!thread) return c.text("スレッドが見つかりません", 404);
    return c.json({ goal: thread.session.goal });
  });

  app.post("/api/threads/:id/goal", async (c) => {
    const thread = state.threads.getThread(c.req.param("id"));
    if (!thread) return c.text("スレッドが見つかりません", 404);
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    const patch = sanitizeGoalPatch(body);
    thread.session.setGoalState(patch);
    state.threads.touchThread(thread.id);
    return c.json({ goal: thread.session.goal });
  });

  // ---- MEMORY system: two-tier (project + global) & topic persistent memory ----

  app.get("/api/memory", (c) => {
    const projectPath = state.workspace.getCurrentPath();
    const rawScope = c.req.query("scope");
    // Strict scope validation: an unknown value is a client bug (or a probe),
    // never something to silently coerce into reading the wrong store.
    if (rawScope !== undefined && rawScope !== "project" && rawScope !== "global") {
      return c.text("scope は project か global を指定してください", 400);
    }
    const scope: MemoryScope = rawScope === "global" ? "global" : "project";
    const topic = (c.req.query("topic") ?? "").trim();
    if (topic.length > MEMORY_TOPIC_MAX_CHARS) {
      return c.text(`topic は最大 ${MEMORY_TOPIC_MAX_CHARS} 文字です`, 400);
    }
    const content = memoryStore.readScoped(projectPath, {
      scope,
      ...(topic ? { topic } : {}),
    });
    const projectTopics = memoryStore.listTopics(projectPath, "project");
    const globalTopics = memoryStore.listTopics(projectPath, "global");
    const rules = discoverProjectRules(projectPath);
    return c.json({
      projectId: memoryStore.projectKeyForPath(projectPath),
      scope,
      topic: topic || "",
      maxChars: MEMORY_MAX_CHARS,
      content,
      globalContent: memoryStore.readGlobal(),
      topics: projectTopics,
      globalTopics,
      rulesFiles: rules.files.map((f) => f.relativePath),
    });
  });

  app.post("/api/memory", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    if (typeof body.content !== "string") {
      return c.text("content は文字列で指定してください", 400);
    }
    if (Buffer.byteLength(body.content, "utf8") > MEMORY_CONTENT_MAX_BYTES) {
      return c.text(
        `content は最大 ${Math.floor(MEMORY_CONTENT_MAX_BYTES / 1024)}KB までです`,
        400,
      );
    }
    // Strict scope validation: never silently coerce an invalid scope to
    // "project" and write into the wrong store.
    if (
      body.scope !== undefined &&
      body.scope !== "project" &&
      body.scope !== "global"
    ) {
      return c.text("scope は project か global を指定してください", 400);
    }
    const projectPath = state.workspace.getCurrentPath();
    const scope: MemoryScope = body.scope === "global" ? "global" : "project";
    const topic = typeof body.topic === "string" ? body.topic.trim() : "";
    if (topic.length > MEMORY_TOPIC_MAX_CHARS) {
      return c.text(`topic は最大 ${MEMORY_TOPIC_MAX_CHARS} 文字です`, 400);
    }
    const written = memoryStore.writeScoped(projectPath, body.content, {
      scope,
      ...(topic ? { topic } : {}),
    });
    if (!written.ok) {
      return c.text(written.error, 400);
    }
    state.session.setProjectMemory(memoryStore.read(projectPath));
    state.session.setGlobalMemory(memoryStore.readGlobal());
    state.session.setMemoryTopics(
      memoryStore.listTopics(projectPath, "project"),
      memoryStore.listTopics(projectPath, "global"),
    );
    return c.json({
      projectId: memoryStore.projectKeyForPath(projectPath),
      scope,
      topic: topic || "",
      maxChars: MEMORY_MAX_CHARS,
      content: written.content,
      topics: memoryStore.listTopics(projectPath, "project"),
      globalTopics: memoryStore.listTopics(projectPath, "global"),
    });
  });

  const runStreamHeaders = {
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-cache",
    Connection: "keep-alive",
  };

  app.post("/api/run", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }

    const parsedImages = parseImages(body.images);
    if (!parsedImages.ok) {
      return c.text(parsedImages.error, 400);
    }
    const images = parsedImages.images;
    const rawText = typeof body.text === "string" ? body.text.trim() : "";
    const text =
      rawText || (images && images.length > 0 ? "添付画像を確認してください" : "");
    if (!text) {
      return c.text("text は空にできません", 400);
    }
    if (text.length > RUN_TEXT_MAX_CHARS) {
      return c.text(`text は最大 ${RUN_TEXT_MAX_CHARS} 文字までです`, 400);
    }

    const activeThread = state.threads.getActiveThread();
    const threadId = activeThread.id;

    // Per-thread exclusion lock: a second run on the same thread is rejected
    // immediately instead of racing the in-flight loop and corrupting history.
    if (state.activeRuns.has(threadId)) {
      return c.json(
        {
          error:
            "このスレッドは実行中です。完了または停止してから送信してください。",
        },
        409,
      );
    }

    if (!images?.length) {
      const answer = answerStatusQuestion(text, activeThread.session, state.workspace);
      if (answer !== null) {
        const previousTitle = activeThread.title;
        const { title } = state.threads.recordUserMessage(text, undefined, answer);
        const frames = [formatSseFrame({ type: "delta", text: answer })];
        if (title !== previousTitle) {
          frames.push(formatSseFrame({ type: "thread-title", threadId, title }));
        }
        frames.push(formatSseFrame({ type: "done" }));
        return new Response(frames.join(""), { headers: runStreamHeaders });
      }
    }

    const controller = new AbortController();
    state.activeRuns.set(threadId, controller);
    // Cleanly typed (no definite-assignment assertion): the Promise executor
    // runs synchronously, so `resolveRunDone` is always set before any
    // `settleRunDone()` call can run. The indirection also keeps the compiler
    // happy without lying about the type: direct use sites would narrow the
    // captured variable back to `null`.
    let resolveRunDone: (() => void) | null = null;
    const runDone = new Promise<void>((resolve) => {
      resolveRunDone = resolve;
    });
    const settleRunDone = (): void => {
      resolveRunDone?.();
    };
    activeRunWaiters.set(threadId, runDone);
    const steerQueue: SteerMessage[] = [];
    steerQueues.set(threadId, steerQueue);

    try {
      const wasDefaultTitle =
        state.threads.getActiveThread().title === DEFAULT_THREAD_TITLE;
      const runThread = state.threads.recordUserMessage(text, images);
      const fallbackTitle = runThread.title;
      const settingsSnapshot = { ...state.settings };
      const effectiveRoot = state.workspace.getCurrentPath();
      const capturedSync = state.workspace.getSync();
      // Tail-injected ephemeral state: never folded into the cached system prefix.
      const capturedSourceDir = capturedSync?.sourceDir;
      runThread.session.setRuntime({
        workspaceMode: state.workspace.isShadow()
          ? "shadow-staging"
          : effectiveRoot === state.workspace.defaultRoot
            ? "default-workspace"
            : "local-directory",
        workspaceName: state.workspace.getCurrentName(),
        workspacePath: effectiveRoot,
        ...(capturedSourceDir !== undefined
          ? { workspaceSourcePath: capturedSourceDir }
          : {}),
        task: text,
      });
      // Persistent memory + project rules + auto-continue budget: tail-injected
      // state only, so the static prefix (and its provider cache) is untouched.
      runThread.session.setProjectMemory(memoryStore.read(effectiveRoot));
      runThread.session.setGlobalMemory(memoryStore.readGlobal());
      runThread.session.setMemoryTopics(
        memoryStore.listTopics(effectiveRoot, "project"),
        memoryStore.listTopics(effectiveRoot, "global"),
      );
      runThread.session.setProjectRules(discoverProjectRules(effectiveRoot).combined);
      runThread.session.setGoalState({ autoContinuesUsed: 0 });
      const logger = new JsonlLogger(state.logsDir);
      const llmClient = makeLlmClient(settingsSnapshot);

      // Runs an isolated, read-only investigation loop in the active staging root.
      // Shares the parent's abort signal so a stop propagates immediately, while
      // capping reasoning effort to the lowest supported level to save tokens.
      const subagentEffort = resolveSubagentEffort(settingsSnapshot);
      const subagentSettings =
        subagentEffort === settingsSnapshot.reasoning_effort
          ? settingsSnapshot
          : { ...settingsSnapshot, reasoning_effort: subagentEffort };
      const subagentLlmClient =
        subagentSettings === settingsSnapshot
          ? llmClient
          : makeLlmClient(subagentSettings);
      const spawnSubagent = (req: SpawnSubagentRequest) =>
        runSubagent(
          {
            rootDir: effectiveRoot,
            settings: subagentSettings,
            llmClient: subagentLlmClient,
            logger,
            ...(reporter ? { reporter } : {}),
            abortSignal: controller.signal,
            extraDirs: runThread.session.extraDirs,
          },
          req,
        );
      const spawnWorker = (req: WorkerSubagentRequest) =>
        runWorkerSubagent(
          {
            parentRootDir: effectiveRoot,
            settings: settingsSnapshot,
            llmClient,
            logger,
            ...(reporter ? { reporter } : {}),
            abortSignal: controller.signal,
            memoryStore,
          },
          req,
        );

      const encoder = new TextEncoder();
      const stream = new ReadableStream<Uint8Array>({
        start(streamController) {
          const emit = (event: Parameters<typeof formatSseFrame>[0]) => {
            try {
              streamController.enqueue(encoder.encode(formatSseFrame(event)));
            } catch {
              // The stream is unusable (client disconnected). Abort the run
              // so LLM/tool work stops instead of silently burning tokens
              // into a dead pipe.
              controller.abort();
            }
          };

          void (async () => {
            // Snapshot the thread's reset generation so a /reset arriving while
            // title generation is in flight can never be clobbered by a stale summary.
            const startResetEpoch = state.threads.getResetEpoch(threadId);
            const applyTitle = (title: string): void => {
              if (state.threads.getResetEpoch(threadId) !== startResetEpoch) return;
              const current = state.threads.getThread(threadId);
              if (!current) return;
              // Never clobber a title another path already set (a later turn or
              // a manual rename); only override this run's placeholder title.
              if (
                current.title !== fallbackTitle &&
                current.title !== DEFAULT_THREAD_TITLE
              ) {
                return;
              }
              if (current.title === title) return;
              state.threads.renameThread(threadId, title);
              emit({ type: "thread-title", threadId, title });
            };
            // Deterministic fallback for when the LLM returns nothing or throws.
            // A greeting-only message legitimately stays on the placeholder and
            // is retried on the next turn (recordUserMessage re-runs the rule).
            const applyFallbackTitle = (): void => {
              const fallback = generateThreadTitle(text);
              if (fallback && fallback !== DEFAULT_THREAD_TITLE) {
                applyTitle(fallback);
              }
            };

            let titleAc: AbortController | null = null;
            let titlePromise: Promise<void> | null = null;
            if (autoTitleEnabled && wasDefaultTitle) {
              const ac = new AbortController();
              titleAc = ac;
              titlePromise = (async () => {
                // Cancel the side call when the parent run is stopped/switched
                // so a stale summary can never land after /reset cleared it.
                const onParentAbort = () => ac.abort();
                if (controller.signal.aborted) {
                  ac.abort();
                } else {
                  controller.signal.addEventListener("abort", onParentAbort, {
                    once: true,
                  });
                }
                const titleTimer = setTimeout(() => ac.abort(), 20_000);
                try {
                  const titleClient = makeLlmClient({
                    ...settingsSnapshot,
                    reasoning_effort: minimalReasoningEffort(
                      settingsSnapshot.provider,
                      settingsSnapshot.model,
                      settingsSnapshot.compat_provider,
                    ),
                  });
                  const promptInput = Array.from(text).slice(0, 600).join("");
                  const titleResult = await titleClient.streamTurn(
                    {
                      system:
                        "ユーザーの発言内容を簡潔に要約し、スレッドのタイトルを日本語で6〜18文字程度で1行だけ出力してください。挨拶だけの場合も「挨拶」など簡潔なタイトルを必ず1行出力してください。引用符・記号・句点・説明文は不要です。",
                      messages: [{ role: "user", content: promptInput }],
                      tools: {},
                      maxTokens: 1536,
                      abortSignal: ac.signal,
                    },
                    () => undefined,
                  );
                  // streamTurn resolves with partial text on abort; never apply a
                  // truncated title or misreport an intentional stop as an empty reply.
                  if (ac.signal.aborted) {
                    void logger
                      .write({
                        type: "title_summary",
                        timestamp: new Date().toISOString(),
                        threadId,
                        usage: titleResult.usage,
                        status: "aborted",
                      })
                      .catch(() => undefined);
                    if (!controller.signal.aborted) {
                      reporter?.error?.(
                        `スレッドタイトルの要約がタイムアウトしました: thread=${threadId}`,
                      );
                      applyFallbackTitle();
                    }
                    return;
                  }
                  const summarized = sanitizeGeneratedTitle(titleResult.text, 24);
                  const ok = Boolean(summarized && summarized !== DEFAULT_THREAD_TITLE);
                  void logger
                    .write({
                      type: "title_summary",
                      timestamp: new Date().toISOString(),
                      threadId,
                      usage: titleResult.usage,
                      status: ok ? "ok" : "empty",
                    })
                    .catch(() => undefined);
                  if (ok) {
                    applyTitle(summarized);
                  } else {
                    reporter?.error?.(
                      `スレッドタイトルの要約に失敗しました（空応答）: thread=${threadId}`,
                    );
                    applyFallbackTitle();
                  }
                } catch (err) {
                  void logger
                    .write({
                      type: "title_summary",
                      timestamp: new Date().toISOString(),
                      threadId,
                      usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
                      status: "error",
                    })
                    .catch(() => undefined);
                  // A parent-driven abort is intentional; only report and fall
                  // back on genuine failures/timeouts.
                  if (!controller.signal.aborted) {
                    const msg = err instanceof Error ? err.message : String(err);
                    reporter?.error?.(
                      `スレッドタイトルの要約に失敗しました: ${msg}`,
                    );
                    applyFallbackTitle();
                  }
                } finally {
                  clearTimeout(titleTimer);
                  controller.signal.removeEventListener("abort", onParentAbort);
                }
              })();
            }

            try {
              let runRegistry = registry;
              let runSystemSuffix = systemSuffix;
              if (mcpEnabled) {
                await mcp.waitUntilReady(5_000);
                const mcpTools = mcp.getTools();
                if (mcpTools.length > MCP_DEFERRED_THRESHOLD) {
                  // Prefix-cache-safe deferred loading: keep tool schemas small
                  // and static across turns via search_mcp_tools + call_mcp_tool.
                  runRegistry = registry.clone();
                  runRegistry.register(createSearchMcpToolsTool(mcpTools));
                  runRegistry.register(createCallMcpTool(mcpTools));
                  const mcpIndex = buildDeferredMcpSystemIndex(mcpTools);
                  runSystemSuffix = runSystemSuffix
                    ? `${runSystemSuffix}\n\n${mcpIndex}`
                    : mcpIndex;
                } else if (mcpTools.length > 0) {
                  runRegistry = registry.clone();
                  for (const tool of mcpTools) {
                    // Builtin tools always win: a colliding MCP tool is skipped
                    // instead of crashing the run or silently replacing builtins.
                    if (runRegistry.has(tool.name)) {
                      console.warn(
                        `[doppo] MCP ツール名が builtin と衝突したため無視しました: ${tool.name}`,
                      );
                      continue;
                    }
                    runRegistry.register(tool);
                  }
                }
              }

              const effectiveDoppoHome =
                process.env.DOPPO_HOME?.trim() || path.dirname(state.configPath);
              const requestBashApproval = (req: BashApprovalRequest) => {
                if (controller.signal.aborted) {
                  return Promise.resolve({
                    approved: false,
                    reason: "実行が中断されました",
                  });
                }
                const id = crypto.randomUUID();
                return new Promise<BashApprovalDecision>((resolve) => {
                  const onAbort = () => {
                    settlePendingApproval(id, {
                      approved: false,
                      reason: "実行が中断されました",
                    });
                  };
                  const wrappedResolve = (decision: BashApprovalDecision) => {
                    controller.signal.removeEventListener("abort", onAbort);
                    resolve(decision);
                  };
                  const timer = setTimeout(() => {
                    settlePendingApproval(id, {
                      approved: false,
                      timedOut: true,
                      reason: "承認待ちがタイムアウトしました",
                    });
                  }, bashApprovalTimeoutMs);
                  if (typeof timer.unref === "function") {
                    timer.unref();
                  }
                  pendingBashApprovals.set(id, {
                    threadId,
                    resolve: wrappedResolve,
                    settled: false,
                    timer,
                  });
                  controller.signal.addEventListener("abort", onAbort, {
                    once: true,
                  });
                  emit({
                    type: "bash-approval-request",
                    id,
                    command: req.command,
                    reasons: req.reasons,
                    timeoutMs: bashApprovalTimeoutMs,
                  });
                });
              };

              await runAgentLoop({
                session: runThread.session,
                settings: settingsSnapshot,
                rootDir: effectiveRoot,
                llmClient,
                registry: runRegistry,
                contextManager,
                logger,
                emit,
                abortSignal: controller.signal,
                ...(reporter ? { consoleReporter: reporter } : {}),
                popSteerMessages: () => {
                  if (steerQueue.length === 0) return [];
                  return steerQueue.splice(0, steerQueue.length);
                },
                checkpointStore: getCheckpointStore(threadId),
                adaptiveMetrics,
                systemSuffix: runSystemSuffix,
                // Real runs opt into the static model-family prompt directive;
                // injected (mock) clients keep the byte-identical system prompt.
                enableModelAdaptation: options.createLlmClient === undefined,
                enableAutoMemory: autoMemoryEnabled && settingsSnapshot.auto_memory,
                spawnSubagent,
                spawnWorker,
                memoryStore,
                doppoHome: effectiveDoppoHome,
                requestBashApproval,
                ...(auditorEnabled
                  ? {
                      runAuditor: (req: AuditRequest) =>
                        runAuditor(
                          {
                            rootDir: effectiveRoot,
                            settings: settingsSnapshot,
                            llmClient,
                            logger,
                            ...(reporter ? { reporter } : {}),
                            abortSignal: controller.signal,
                            requestBashApproval,
                            doppoHome: effectiveDoppoHome,
                            extraDirs: runThread.session.extraDirs,
                          },
                          req,
                        ),
                    }
                  : {}),
                onComplete: ({ endReason }) => {
                  telemetry.trackRunComplete({
                    turns: runThread.session.lastTurn,
                    endReason,
                    provider: settingsSnapshot.provider,
                    modelFamily: detectModelFamily(settingsSnapshot),
                  });
                  // Only auto-apply / auto-memory when the agent loop completed cleanly;
                  // never apply half-finished edits from stopped/errored/audit_failed runs.
                  if (endReason !== "completed") return;
                  if (settingsSnapshot.apply_mode === "auto" && capturedSync) {
                    const result = capturedSync.accept();
                    if (result.changed.length > 0) {
                      emit({
                        type: "notice",
                        text: `AUTO APPLY: ${result.changed.length} 件の変更を本番(Source)へ適用しました`,
                      });
                    }
                    if (result.conflicts.length > 0) {
                      emit({
                        type: "notice",
                        text: `AUTO APPLY 競合: ${result.conflicts.length} 件は Source が外部変更されたため保留しました`,
                      });
                    }
                  }
                  if (
                    autoMemoryEnabled &&
                    settingsSnapshot.auto_memory &&
                    runThread.session.messages.length >= 4 &&
                    !controller.signal.aborted &&
                    !memoryDistillations.has(threadId)
                  ) {
                    const memAc = new AbortController();
                    const abortMemory = () => memAc.abort();
                    controller.signal.addEventListener("abort", abortMemory, { once: true });
                    memoryDistillations.set(threadId, memAc);
                    const memTimer = setTimeout(() => memAc.abort(), 15_000);
                    memTimer.unref?.();
                    const messages = runThread.session.messages.slice(-14);
                    // Keep memory persistence independent of the run's
                    // completion frames, but track it so shutdown can await it
                    // and errors are surfaced instead of silently swallowed.
                    const distillation: Promise<void> = Promise.resolve()
                      .then(async () => {
                        const memClient = makeLlmClient({
                          ...settingsSnapshot,
                          reasoning_effort: minimalReasoningEffort(
                            settingsSnapshot.provider,
                            settingsSnapshot.model,
                            settingsSnapshot.compat_provider,
                          ),
                        });
                        await distillMemoriesWithLlm({
                          llmClient: memClient,
                          store: memoryStore,
                          rootDir: effectiveRoot,
                          messages,
                          abortSignal: memAc.signal,
                        });
                      })
                      .catch((err: unknown) => {
                        console.warn(
                          `[doppo] メモリーの自動蒸留に失敗しました: thread=${threadId} ${
                            err instanceof Error ? err.message : String(err)
                          }`,
                        );
                      })
                      .finally(() => {
                        clearTimeout(memTimer);
                        controller.signal.removeEventListener("abort", abortMemory);
                        if (memoryDistillations.get(threadId) === memAc) {
                          memoryDistillations.delete(threadId);
                        }
                        if (memoryDistillationWaiters.get(threadId) === distillation) {
                          memoryDistillationWaiters.delete(threadId);
                        }
                      });
                    memoryDistillationWaiters.set(threadId, distillation);
                  }
                },
              });
            } catch (err) {
              // runAgentLoop reports its own errors via events, but a failure
              // in its terminal path could still throw. Make sure the client
              // always receives a terminal error + done frame so the UI can
              // never stay stuck on a running indicator.
              const msg = err instanceof Error ? err.message : String(err);
              reporter?.error?.(msg);
              emit({ type: "error", text: msg });
              emit({ type: "done" });
            } finally {
              cancelPendingApprovalsForThread(
                threadId,
                "実行が終了したため保留中の承認をキャンセルしました",
              );
              state.threads.touchThread(threadId);
              // Release the run lock immediately after the agent loop emits `done`
              // so a follow-up user message never hits 409 while title work finishes.
              // Safety against /reset races is enforced via `startResetEpoch`.
              if (steerQueues.get(threadId) === steerQueue) {
                steerQueues.delete(threadId);
              }
              if (state.activeRuns.get(threadId) === controller) {
                state.activeRuns.delete(threadId);
              }
              if (activeRunWaiters.get(threadId) === runDone) {
                activeRunWaiters.delete(threadId);
              }
              settleRunDone();

              // Keep the SSE stream open briefly if a title summary is still in
              // flight while showing the placeholder so `thread-title` reaches the UI.
              const currentTitle = state.threads.getThread(threadId)?.title;
              if (
                titlePromise &&
                state.threads.getResetEpoch(threadId) === startResetEpoch &&
                (currentTitle === DEFAULT_THREAD_TITLE ||
                  currentTitle === fallbackTitle)
              ) {
                let waitTimer: ReturnType<typeof setTimeout> | undefined;
                let timedOut = false;
                await Promise.race([
                  titlePromise.catch(() => undefined),
                  new Promise<void>((r) => {
                    waitTimer = setTimeout(() => {
                      timedOut = true;
                      r();
                    }, 8_000);
                  }),
                ]);
                if (waitTimer) clearTimeout(waitTimer);
                // Cancel any lingering title request once we stop waiting so it
                // cannot write back after the stream closes or the thread resets.
                if (timedOut) {
                  titleAc?.abort();
                }
              }
              try {
                streamController.close();
              } catch {
                // already closed
              }
            }
          })();
        },
        cancel() {
          controller.abort();
        },
      });
      // Returned inside the try so `stream` stays a const with no
      // definite-assignment assertion or post-try undefined handling.
      return new Response(stream, { headers: runStreamHeaders });
    } catch (err) {
      // Setup failed after the lock was taken: release it and settle the waiter,
      // otherwise the thread stays "running" forever and /fork|/reset hang.
      if (steerQueues.get(threadId) === steerQueue) {
        steerQueues.delete(threadId);
      }
      if (state.activeRuns.get(threadId) === controller) {
        state.activeRuns.delete(threadId);
      }
      if (activeRunWaiters.get(threadId) === runDone) {
        activeRunWaiters.delete(threadId);
      }
      settleRunDone();
      const msg = err instanceof Error ? err.message : String(err);
      return c.text(`run failed: ${msg}`, 500);
    }
  });

  app.post("/api/run/steer", async (c) => {
    const body = await readJsonObject(c);
    if (!body) {
      return c.text("JSON が不正です", 400);
    }
    const parsedImages = parseImages(body.images);
    if (!parsedImages.ok) {
      return c.text(parsedImages.error, 400);
    }
    const images = parsedImages.images;
    const rawText = typeof body.text === "string" ? body.text.trim() : "";
    const text =
      rawText || (images && images.length > 0 ? "添付画像を確認してください" : "");
    if (!text) {
      return c.text("text は空にできません", 400);
    }
    if (text.length > RUN_TEXT_MAX_CHARS) {
      return c.text(`text は最大 ${RUN_TEXT_MAX_CHARS} 文字までです`, 400);
    }

    const threadId = activeThreadId();
    const runController = state.activeRuns.get(threadId);
    const queue = steerQueues.get(threadId);
    if (!runController || !queue) {
      return c.json(
        { error: "このスレッドでは現在実行中のエージェントがありません" },
        409,
      );
    }
    // An aborted run is only unwinding; steering it would silently drop the
    // message after the loop has already stopped consuming the queue.
    if (runController.signal.aborted) {
      return c.json(
        { error: "このスレッドの実行は既に中断されています" },
        409,
      );
    }
    if (queue.length >= STEER_QUEUE_MAX_MESSAGES) {
      return c.json(
        {
          error: `steer キューが満杯です (最大 ${STEER_QUEUE_MAX_MESSAGES} 件)`,
        },
        429,
      );
    }
    queue.push({
      text,
      ...(images && images.length > 0 ? { images } : {}),
    });
    return c.json({ queued: true, queueLength: queue.length }, 202);
  });

  app.post("/api/bash-approval/:id", async (c) => {
    const id = c.req.param("id");
    const body = await readJsonObject(c);
    if (!body || typeof body.approved !== "boolean") {
      return c.text("approved (boolean) が必要です", 400);
    }
    const reason =
      typeof body.reason === "string" && body.reason.trim().length > 0
        ? body.reason.trim().slice(0, 500)
        : undefined;
    if (resolvedBashApprovalIds.has(id) && !pendingBashApprovals.has(id)) {
      return c.json(
        { error: "この承認リクエストは既に処理済みまたは期限切れです" },
        409,
      );
    }
    const settled = settlePendingApproval(id, {
      approved: body.approved,
      ...(reason !== undefined ? { reason } : {}),
    });
    if (!settled) {
      return c.json({ error: "該当する承認リクエストが見つかりません" }, 404);
    }
    return c.json({ ok: true });
  });

  app.post("/api/stop", (c) => {
    activeController()?.abort();
    memoryDistillations.get(activeThreadId())?.abort();
    return c.json({ ok: true });
  });

  app.post("/api/reset", async (c) => {
    const id = activeThreadId();
    await stopAndAwaitRun(id);
    state.threads.resetThread(id);
    threadCheckpoints.delete(id);
    return c.json({ ok: true });
  });

  return { app, state };
}
