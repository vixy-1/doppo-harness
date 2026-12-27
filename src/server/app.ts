import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Hono, type Context } from "hono";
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
import { WorkerCoordinator } from "../core/worker-coordinator.js";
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
  SessionAuthManager,
  type SessionAuthOptions,
} from "./auth.js";
import {
  applySecurityHeaders,
  getRequestPrincipalId,
  registerSecurityMiddlewareAndAuthRoutes,
  renderAuthGateHtml,
} from "./middleware/security.js";
import {
  ApprovalBindingStore,
  ExecutionActivityTracker,
  computeStagedFileDigest,
  evaluateMcpOperationPolicy,
  evaluateSettingsSecurityPolicy,
  evaluateWorkspaceMutationPolicy,
  normalizeWorkspaceRelPath,
  stricterBashApproval,
  verifyExpectedStagedDigests,
} from "./security-policy.js";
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
  /** In-memory bootstrap-code and session Cookie+CSRF manager. */
  auth: SessionAuthManager;
  /** Unified live-activity tracker (runs, subagents, background processes). */
  activity: ExecutionActivityTracker;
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
   * Require session Cookie + CSRF authentication on `/api/*` requests so
   * local child processes cannot mutate settings or self-approve commands.
   * Defaults to true in production and false in unit tests.
   */
  requireApiToken?: boolean;
  /**
   * Optional explicit programmatic API token (tests/automation only).
   * Never exposed in HTML, URLs, logs, or error bodies.
   */
  apiToken?: string;
  /** Optional auth lifecycle configuration (TTL, retry limits, clock injection). */
  authOptions?: SessionAuthOptions;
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
  const requireAuth =
    options.requireApiToken ??
    (options.createLlmClient === undefined && process.env.VITEST === undefined);
  const auth = new SessionAuthManager({
    ...options.authOptions,
    ...(options.apiToken !== undefined
      ? { explicitApiToken: options.apiToken }
      : {}),
  });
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
  const approvalBindings = new ApprovalBindingStore();

  const activeRunWaiters = new Map<string, Promise<void>>();
  const activeRuns = new Map<string, AbortController>();
  const activeRunOwners = new Map<string, string | null>();
  const activity = new ExecutionActivityTracker(activeRuns);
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
    approvalBindings.cancelAll("サーバー終了のため承認をキャンセルしました");
    auth.revokeAll();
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
    auth,
    activity,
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
    if (!isHttpEndpointUrl(endpoint)) return null;
    // Reject embedded credentials (user:pass@host) just like applySettingsPatch
    // so /api/providers/connect cannot persist credentials in endpoint_url.
    try {
      const parsed = new URL(endpoint);
      if (parsed.username || parsed.password) return null;
    } catch {
      return null;
    }
    return endpoint;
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

  // Never leak stack traces or internal errors to HTTP callers, and ensure
  // even unhandled 500 responses include all browser security headers.
  app.onError((err, c) => {
    const msg = err instanceof Error ? err.message : String(err);
    reporter?.error?.(`HTTP handler error on ${c.req.method} ${c.req.path}: ${msg}`);
    const res = c.json({ error: "Internal Server Error" }, 500, {
      "Cache-Control": "no-store",
    });
    applySecurityHeaders(res.headers);
    return res;
  });

  // Real-time request logging for the terminal (skipped for static assets).
  // Registered before security middleware so 403/415/409 blocks are logged
  // with method/path/status only (never query strings, headers, or secrets).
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

  registerSecurityMiddlewareAndAuthRoutes(app, { auth, requireAuth });

  app.get("/", (c) => {
    const forceReauth = c.req.query("reauth") === "1";
    if (
      requireAuth &&
      (forceReauth || !auth.getSessionFromCookie(c.req.header("cookie")))
    ) {
      return c.html(renderAuthGateHtml(), 200, { "Cache-Control": "no-store" });
    }
    const file = path.join(options.uiDir, "index.html");
    if (!fs.existsSync(file)) {
      return c.text("index.html not found", 404);
    }
    // Never embed any API/CSRF token in HTML; authenticated browsers use the
    // origin-isolated CSRF token issued once by POST /api/auth/exchange.
    const html = fs.readFileSync(file, "utf8");
    return c.html(html, 200, { "Cache-Control": "no-store" });
  });

  app.get("/auth-gate.js", (c) => {
    const file = path.join(options.uiDir, "auth-gate.js");
    if (!fs.existsSync(file)) {
      return c.text("auth-gate.js not found", 404);
    }
    const js = fs.readFileSync(file, "utf8");
    return c.body(js, 200, {
      "Content-Type": "application/javascript; charset=utf-8",
      "Cache-Control": "no-store",
    });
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

  /**
   * Sanitizes MCP server configs for HTTP responses: never echoes raw `env`
   * secret values back to the browser, exposing only key names when present.
   */
  const sanitizeMcpServersForApi = (
    servers: Settings["mcp_servers"],
  ) =>
    servers.map((srv) => ({
      name: srv.name,
      command: srv.command,
      args: [...srv.args],
      enabled: srv.enabled,
      ...(srv.env && Object.keys(srv.env).length > 0
        ? { envKeys: Object.keys(srv.env).sort() }
        : {}),
    }));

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
      mcp_servers: sanitizeMcpServersForApi(s.mcp_servers),
      version: appVersion,
      has_key: resolveEffectiveApiKey(s).length > 0,
      // Never expose raw keys: only which providers have one stored.
      connected_providers: catalogSnapshot(s).connectedProviders,
    });
  });

  /**
   * Centralized, race-free settings commit gate shared by `/api/settings`,
   * `/api/mcp/toggle`, `/api/providers/connect`, `/api/models/apply`, and
   * `/api/workspace/apply-mode`.
   */
  const commitSettingsMutation = (
    nextSettings: Settings,
    onApplied?: (applied: Settings) => void,
  ):
    | { ok: true; settings: Settings }
    | { ok: false; status: 409 | 500; error: string } => {
    const releaseLock = activity.acquireSettingsMutation();
    if (!releaseLock) {
      return {
        ok: false,
        status: 409,
        error: "設定変更またはエージェント起動が進行中のため、しばらく待ってから再試行してください",
      };
    }
    try {
      const verdict = evaluateSettingsSecurityPolicy(
        state.settings,
        nextSettings,
        activity.snapshot(),
      );
      if (!verdict.allowed) {
        return {
          ok: false,
          status: verdict.status ?? 409,
          error: verdict.error ?? "エージェント実行中はセキュリティ設定を緩和できません",
        };
      }
      try {
        // Persist first: a failed write must not leave live state diverging from
        // what is on disk (the user would keep running with unsaved settings).
        saveSettings(state.configPath, nextSettings);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { ok: false, status: 500, error: msg };
      }
      state.settings = nextSettings;
      onApplied?.(nextSettings);
      return { ok: true, settings: nextSettings };
    } finally {
      releaseLock();
    }
  };

  const respondSettingsCommitError = (
    c: Context,
    committed: { ok: false; status: 409 | 500; error: string },
  ) =>
    committed.status === 409
      ? c.json({ ok: false, error: committed.error }, 409)
      : c.text(committed.error, committed.status);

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
    const committed = commitSettingsMutation(res.settings, (applied) => {
      telemetry.setEnabled(
        options.createLlmClient === undefined && applied.telemetry,
      );
      if (mcpEnabled) {
        mcp.syncConfigs(toMcpServerConfigs(applied.mcp_servers));
      }
    });
    if (!committed.ok) {
      return respondSettingsCommitError(c, committed);
    }
    return c.json({ ok: true });
  });

  app.get("/api/mcp", (c) => {
    return c.json({
      enabled: mcpEnabled,
      servers: mcp.getStatus(),
      mcp_servers: sanitizeMcpServersForApi(state.settings.mcp_servers),
    });
  });

  app.post("/api/mcp/reload", (c) => {
    const verdict = evaluateMcpOperationPolicy("reload", activity.snapshot());
    if (!verdict.allowed) {
      return c.json({ ok: false, error: verdict.error }, verdict.status ?? 409);
    }
    if (mcpEnabled) {
      mcp.reloadConfigs(toMcpServerConfigs(state.settings.mcp_servers));
    }
    return c.json({
      enabled: mcpEnabled,
      servers: mcp.getStatus(),
      mcp_servers: sanitizeMcpServersForApi(state.settings.mcp_servers),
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

    const mcpVerdict = evaluateMcpOperationPolicy(
      enabled ? "enable" : "disable",
      activity.snapshot(),
      targetName,
    );
    if (!mcpVerdict.allowed) {
      return c.json(
        { ok: false, error: mcpVerdict.error },
        mcpVerdict.status ?? 409,
      );
    }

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
    const committed = commitSettingsMutation(nextSettings, (applied) => {
      if (mcpEnabled) {
        mcp.syncConfigs(toMcpServerConfigs(applied.mcp_servers));
      }
    });
    if (!committed.ok) {
      return respondSettingsCommitError(c, committed);
    }
    return c.json({
      ok: true,
      name: targetName,
      enabled,
      servers: mcp.getStatus(),
      mcp_servers: sanitizeMcpServersForApi(state.settings.mcp_servers),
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

    const committed = commitSettingsMutation(nextSettings);
    if (!committed.ok) {
      return respondSettingsCommitError(c, committed);
    }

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
    const committed = commitSettingsMutation(res.settings);
    if (!committed.ok) {
      return respondSettingsCommitError(c, committed);
    }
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

  const ensureCallerCanControlRun = (
    c: Context,
    threadId: string,
  ): Response | null => {
    if (!state.activeRuns.has(threadId)) return null;
    const owner = activeRunOwners.get(threadId) ?? null;
    const caller = getRequestPrincipalId(c);
    if (owner !== null && caller !== owner) {
      return c.json(
        {
          error:
            "Forbidden: 実行中のエージェントを開始したセッション以外からは操作できません",
        },
        403,
      );
    }
    return null;
  };

  // Threads API
  app.get("/api/threads", (c) => {
    return c.json(state.threads.listSummaries());
  });

  app.post("/api/threads", async (c) => {
    const activeId = activeThreadId();
    const denied = ensureCallerCanControlRun(c, activeId);
    if (denied) return denied;
    const releaseTransition = activity.beginThreadTransition();
    try {
      // Fully unwind the previous thread's run before the session switches:
      // a fire-and-forget abort would let the old run's final writes race the
      // new thread's state.
      await stopAndAwaitRun(activeId);
      if (state.activeRuns.size > 0) {
        return c.json(
          { error: "他の実行が進行中のためスレッドを作成できません" },
          409,
        );
      }
      const created = state.threads.createThread();
      return c.json({
        id: created.id,
        title: created.title,
        ...state.threads.listSummaries(),
      });
    } finally {
      releaseTransition();
    }
  });

  app.post("/api/threads/:id/select", async (c) => {
    const id = c.req.param("id");
    // Validate before touching the active run: selecting an unknown thread must
    // not abort an in-flight run (and re-selecting the active thread is a no-op).
    const target = state.threads.getThread(id);
    if (!target) {
      return c.text("スレッドが見つかりません", 404);
    }
    const activeId = activeThreadId();
    if (id !== activeId) {
      const denied = ensureCallerCanControlRun(c, activeId);
      if (denied) return denied;
      const releaseTransition = activity.beginThreadTransition();
      try {
        // Await the previous run's full unwind so its final writes/teardown land
        // before the workspace/session transition to the new thread.
        await stopAndAwaitRun(activeId);
        if (state.activeRuns.size > 0) {
          return c.json(
            { error: "他の実行が進行中のためスレッドを切り替えられません" },
            409,
          );
        }
        state.threads.selectThread(id);
      } finally {
        releaseTransition();
      }
    } else {
      state.threads.selectThread(id);
    }
    return c.json(state.threads.listSummaries());
  });

  // /fork: deep-copies the thread's history and state into a new thread and
  // switches to it; the original thread is left completely untouched.
  app.post("/api/threads/:id/fork", async (c) => {
    const id = c.req.param("id");
    const currentActiveId = activeThreadId();
    const deniedTarget = ensureCallerCanControlRun(c, id);
    if (deniedTarget) return deniedTarget;
    if (currentActiveId !== id) {
      const deniedActive = ensureCallerCanControlRun(c, currentActiveId);
      if (deniedActive) return deniedActive;
    }
    const releaseTransition = activity.beginThreadTransition();
    try {
      await stopAndAwaitRun(id);
      if (currentActiveId !== id) {
        await stopAndAwaitRun(currentActiveId);
      }
      if (state.activeRuns.size > 0) {
        return c.json(
          { error: "他の実行が進行中のためスレッドをフォークできません" },
          409,
        );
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
    } finally {
      releaseTransition();
    }
  });

  app.delete("/api/threads/:id", async (c) => {
    const id = c.req.param("id");
    const denied = ensureCallerCanControlRun(c, id);
    if (denied) return denied;
    const releaseTransition = activity.beginThreadTransition();
    try {
      await stopAndAwaitRun(id);
      if (state.activeRuns.has(id)) {
        return c.json(
          { error: "実行中のスレッドは削除できません" },
          409,
        );
      }
      const ok = state.threads.deleteThread(id);
      if (!ok) {
        return c.text("スレッドが見つかりません", 404);
      }
      threadCheckpoints.delete(id);
      return c.json(state.threads.listSummaries());
    } finally {
      releaseTransition();
    }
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
    const wsVerdict = evaluateWorkspaceMutationPolicy(activity.snapshot());
    if (!wsVerdict.allowed) {
      return c.json(
        { ok: false, error: wsVerdict.error },
        wsVerdict.status ?? 409,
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
    const wsVerdict = evaluateWorkspaceMutationPolicy(activity.snapshot());
    if (!wsVerdict.allowed) {
      return c.json(
        { ok: false, error: wsVerdict.error },
        wsVerdict.status ?? 409,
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
    const stagingDir = state.workspace.getStagingPath();
    const rawChanges = state.workspace.getChanges();
    const changes = stagingDir
      ? rawChanges.map((item) => ({
          ...item,
          digest: computeStagedFileDigest(stagingDir, item.path),
        }))
      : rawChanges;
    return c.json({
      shadow: state.workspace.getShadowInfo(),
      applyMode: state.settings.apply_mode,
      changes,
    });
  });

  const readWorkspacePayload = async (
    c: { req: { text: () => Promise<string> } },
    options?: { allowExpectedDigests?: boolean },
  ): Promise<
    | { paths: string[] | undefined; expectedDigests?: Record<string, string> }
    | null
  > => {
    let raw: string;
    try {
      raw = await c.req.text();
    } catch {
      return null;
    }
    const trimmed = raw.trim();
    // An empty body (or `{}`) means "all paths"; malformed JSON or unknown keys
    // must be a 400, never an accidental "apply/reject everything".
    if (trimmed === "") return { paths: undefined };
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
    const allowedKeys = options?.allowExpectedDigests
      ? new Set(["paths", "expectedDigests"])
      : new Set(["paths"]);
    for (const k of Object.keys(record)) {
      if (!allowedKeys.has(k)) return null;
    }
    let paths: string[] | undefined;
    if ("paths" in record) {
      if (
        !Array.isArray(record.paths) ||
        !record.paths.every((p) => typeof p === "string")
      ) {
        return null;
      }
      paths = record.paths as string[];
    }
    let expectedDigests: Record<string, string> | undefined;
    if (options?.allowExpectedDigests && "expectedDigests" in record) {
      const rawDigests = record.expectedDigests;
      if (
        rawDigests === null ||
        typeof rawDigests !== "object" ||
        Array.isArray(rawDigests)
      ) {
        return null;
      }
      const entries = Object.entries(rawDigests as Record<string, unknown>);
      if (!entries.every(([, v]) => typeof v === "string" && v.length > 0)) {
        return null;
      }
      expectedDigests = Object.fromEntries(entries) as Record<string, string>;
    }
    return expectedDigests !== undefined ? { paths, expectedDigests } : { paths };
  };

  const readPaths = async (c: {
    req: { text: () => Promise<string> };
  }): Promise<string[] | undefined | null> => {
    const parsed = await readWorkspacePayload(c, { allowExpectedDigests: false });
    return parsed === null ? null : parsed.paths;
  };

  app.post("/api/workspace/accept", async (c) => {
    const payload = await readWorkspacePayload(c, { allowExpectedDigests: true });
    if (payload === null) return c.text("paths は文字列配列で指定してください", 400);
    // Post-parse, pre-mutation guard via centralized workspace policy.
    const wsVerdict = evaluateWorkspaceMutationPolicy(activity.snapshot());
    if (!wsVerdict.allowed) {
      return c.json(
        { ok: false, error: wsVerdict.error },
        wsVerdict.status ?? 409,
      );
    }
    if (!state.workspace.isShadow()) {
      return c.text("シャドウワークスペースが選択されていません", 400);
    }
    const stagingDir = state.workspace.getStagingPath();
    if (!stagingDir) {
      return c.text("シャドウワークスペースが選択されていません", 400);
    }

    // Resolve the exact pending change paths that `acceptChanges` will touch
    // using the same path normalization as WorkspaceSync.selectChanges().
    const pendingChanges = state.workspace.getChanges();
    const selectedPaths =
      payload.paths === undefined
        ? pendingChanges.map((item) => item.path)
        : (() => {
            const wanted = new Set(payload.paths.map(normalizeWorkspaceRelPath));
            return pendingChanges
              .filter((item) => wanted.has(normalizeWorkspaceRelPath(item.path)))
              .map((item) => item.path);
          })();

    if (selectedPaths.length > 0 && (requireAuth || payload.expectedDigests !== undefined)) {
      if (!payload.expectedDigests) {
        return c.json(
          {
            ok: false,
            error: "変更の適用には expectedDigests による内容検証が必要です",
          },
          400,
        );
      }
      const digestCheck = verifyExpectedStagedDigests(
        stagingDir,
        payload.expectedDigests,
        selectedPaths,
      );
      if (!digestCheck.ok) {
        return c.json(
          {
            ok: false,
            error: `承認後に変更内容が更新されたため適用を中止しました: ${digestCheck.mismatched.join(", ")}`,
            mismatched: digestCheck.mismatched,
          },
          409,
        );
      }
    }
    const res = state.workspace.acceptChanges(payload.paths);
    return c.json({ ok: true, ...res, changes: state.workspace.getChanges() });
  });

  app.post("/api/workspace/reject", async (c) => {
    const paths = await readPaths(c);
    if (paths === null) return c.text("paths は文字列配列で指定してください", 400);
    // Post-parse, pre-mutation guard (see /api/workspaces/create).
    const wsVerdict = evaluateWorkspaceMutationPolicy(activity.snapshot());
    if (!wsVerdict.allowed) {
      return c.json(
        { ok: false, error: wsVerdict.error },
        wsVerdict.status ?? 409,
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
    const wsVerdict = evaluateWorkspaceMutationPolicy(activity.snapshot());
    if (!wsVerdict.allowed) {
      return c.json(
        { ok: false, error: wsVerdict.error },
        wsVerdict.status ?? 409,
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
    const committed = commitSettingsMutation(nextSettings);
    if (!committed.ok) {
      return respondSettingsCommitError(c, committed);
    }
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
    const wsVerdict = evaluateWorkspaceMutationPolicy(activity.snapshot());
    if (!wsVerdict.allowed) {
      return c.json(
        { ok: false, error: wsVerdict.error },
        wsVerdict.status ?? 409,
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
    const wsVerdict = evaluateWorkspaceMutationPolicy(activity.snapshot());
    if (!wsVerdict.allowed) {
      return c.json(
        { ok: false, error: wsVerdict.error },
        wsVerdict.status ?? 409,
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
    const denied = ensureCallerCanControlRun(c, id);
    if (denied) return denied;
    const releaseTransition = activity.beginThreadTransition();
    try {
      await stopAndAwaitRun(id);
      if (state.activeRuns.has(id)) {
        return c.json({ error: "実行中のスレッドをクリアできません" }, 409);
      }
      state.threads.getThread(id)?.session.clearConversation();
      state.threads.touchThread(id);
      return c.json({ ok: true });
    } finally {
      releaseTransition();
    }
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
    // lives inside try, so the 60s timer, abort listener, and activity count
    // are always cleaned up in finally instead of leaking on an early failure.
    activity.beginSubagent();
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
      activity.endSubagent();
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
    const skillVerdict = evaluateWorkspaceMutationPolicy(
      activity.snapshot(),
      "エージェント実行中はアクティブスキルを変更できません",
    );
    if (!skillVerdict.allowed) {
      return c.json(
        { ok: false, error: skillVerdict.error },
        skillVerdict.status ?? 409,
      );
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
    const rollbackVerdict = evaluateWorkspaceMutationPolicy(
      activity.snapshot(),
      "エージェント実行中はロールバックできません。停止してから実行してください。",
    );
    if (!rollbackVerdict.allowed) {
      return c.json(
        { error: rollbackVerdict.error },
        rollbackVerdict.status ?? 409,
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
        const syncResult = sync.accept(affectedPaths, {
          allowExecutionRisk: false,
        });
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
    // Changing verificationContract / autoContinue / maxAutoContinues mid-run
    // could silently skip the Independent Verification Auditor or loop bounds.
    if (
      state.activeRuns.has(thread.id) ||
      (activity.snapshot().isBusy &&
        (patch.verificationContract !== undefined ||
          patch.autoContinue !== undefined ||
          patch.maxAutoContinues !== undefined))
    ) {
      return c.json(
        {
          ok: false,
          error: "エージェント実行中はゴール・検証条件を変更できません",
        },
        409,
      );
    }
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
    const memVerdict = evaluateWorkspaceMutationPolicy(
      activity.snapshot(),
      "エージェント実行中はメモリを直接更新できません",
    );
    if (!memVerdict.allowed) {
      return c.json(
        { ok: false, error: memVerdict.error },
        memVerdict.status ?? 409,
      );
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

    if (!activity.beginRunStart()) {
      return c.json(
        {
          error:
            "設定変更が進行中のため、完了してから実行を開始してください。",
        },
        409,
      );
    }
    const runPrincipalId = getRequestPrincipalId(c);
    const controller = new AbortController();
    let settingsSnapshot: Settings;
    try {
      // Single-workspace exclusion: never allow two threads to run concurrently
      // against the shared staging workspace (closes thread-switch TOCTOU).
      if (state.activeRuns.size > 0) {
        return c.json(
          {
            error:
              "別のエージェントが実行中です。完了または停止してから送信してください。",
          },
          409,
        );
      }
      state.activeRuns.set(threadId, controller);
      activeRunOwners.set(threadId, runPrincipalId);
      settingsSnapshot = { ...state.settings };
    } finally {
      activity.endRunStart();
    }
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
      const spawnSubagent = async (req: SpawnSubagentRequest) => {
        activity.beginSubagent();
        try {
          return await runSubagent(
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
        } finally {
          activity.endSubagent();
        }
      };
      const workerCoordinator = new WorkerCoordinator("reject");
      const spawnWorker = async (req: WorkerSubagentRequest) => {
        activity.beginSubagent();
        try {
          return await runWorkerSubagent(
            {
              parentRootDir: effectiveRoot,
              settings: settingsSnapshot,
              llmClient,
              logger,
              ...(reporter ? { reporter } : {}),
              abortSignal: controller.signal,
              memoryStore,
              coordinator: workerCoordinator,
            },
            req,
          );
        } finally {
          activity.endSubagent();
        }
      };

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
                    approvalBindings.settleInternal(id, {
                      approved: false,
                      reason: "実行が中断されました",
                    });
                  };
                  const wrappedResolve = (decision: BashApprovalDecision) => {
                    controller.signal.removeEventListener("abort", onAbort);
                    resolve(decision);
                  };
                  const record = approvalBindings.register({
                    id,
                    threadId,
                    ownerPrincipalId: runPrincipalId,
                    command: req.command,
                    rootDir: effectiveRoot,
                    timeoutMs: bashApprovalTimeoutMs,
                    onTimeout: () => {
                      approvalBindings.settleInternal(id, {
                        approved: false,
                        timedOut: true,
                        reason: "承認待ちがタイムアウトしました",
                      });
                    },
                    resolve: wrappedResolve,
                  });
                  controller.signal.addEventListener("abort", onAbort, {
                    once: true,
                  });
                  emit({
                    type: "bash-approval-request",
                    id,
                    command: req.command,
                    commandHash: record.commandHash,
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
                onBackgroundProcessManager: (mgr) =>
                  activity.registerBackgroundManager(mgr),
                getBashApprovalMode: () =>
                  stricterBashApproval(
                    settingsSnapshot.bash_approval,
                    state.settings.bash_approval,
                  ),
                getBashEnvAllowlist: () => {
                  const live = new Set(state.settings.bash_env_allowlist);
                  return settingsSnapshot.bash_env_allowlist.filter((name) =>
                    live.has(name),
                  );
                },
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
                  if (
                    settingsSnapshot.apply_mode === "auto" &&
                    state.settings.apply_mode === "auto" &&
                    capturedSync
                  ) {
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
              approvalBindings.cancelForThread(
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
                activeRunOwners.delete(threadId);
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
        activeRunOwners.delete(threadId);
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
    const denied = ensureCallerCanControlRun(c, threadId);
    if (denied) return denied;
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
    if (body.commandHash !== undefined && typeof body.commandHash !== "string") {
      return c.json({ error: "commandHash は文字列で指定してください" }, 400);
    }
    if (body.command !== undefined && typeof body.command !== "string") {
      return c.json({ error: "command は文字列で指定してください" }, 400);
    }
    const reason =
      typeof body.reason === "string" && body.reason.trim().length > 0
        ? body.reason.trim().slice(0, 500)
        : undefined;
    const expectedCommandHash =
      typeof body.commandHash === "string" ? body.commandHash.trim() : undefined;
    const expectedCommand =
      typeof body.command === "string" ? body.command : undefined;

    const outcome = approvalBindings.settleFromCaller({
      id,
      callerPrincipalId: getRequestPrincipalId(c),
      decision: {
        approved: body.approved,
        ...(reason !== undefined ? { reason } : {}),
      },
      ...(expectedCommandHash !== undefined ? { expectedCommandHash } : {}),
      ...(expectedCommand !== undefined ? { expectedCommand } : {}),
    });
    if (!outcome.ok) {
      return c.json({ error: outcome.error }, outcome.status);
    }
    return c.json({ ok: true });
  });

  app.post("/api/stop", (c) => {
    const id = activeThreadId();
    const denied = ensureCallerCanControlRun(c, id);
    if (denied) return denied;
    activeController()?.abort();
    memoryDistillations.get(id)?.abort();
    return c.json({ ok: true });
  });

  app.post("/api/reset", async (c) => {
    const id = activeThreadId();
    const denied = ensureCallerCanControlRun(c, id);
    if (denied) return denied;
    const releaseTransition = activity.beginThreadTransition();
    try {
      await stopAndAwaitRun(id);
      if (state.activeRuns.has(id)) {
        return c.json({ error: "実行中のスレッドをリセットできません" }, 409);
      }
      state.threads.resetThread(id);
      threadCheckpoints.delete(id);
      return c.json({ ok: true });
    } finally {
      releaseTransition();
    }
  });

  return { app, state };
}
