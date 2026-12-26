"use strict";

(() => {
  const $ = (id) => document.getElementById(id);

  const CSRF_STORAGE_KEY = "doppo_csrf_token";

  // Defensive hygiene: if an already-authenticated tab opens `/#code=...`,
  // scrub the fragment immediately so the one-time code never lingers in URL history.
  try {
    if (
      typeof window !== "undefined" &&
      window.location &&
      typeof window.location.hash === "string" &&
      window.location.hash.includes("code=")
    ) {
      if (typeof history !== "undefined" && typeof history.replaceState === "function") {
        history.replaceState(null, "", window.location.pathname || "/");
      } else {
        window.location.hash = "";
      }
    }
  } catch {
    // ignore URL scrubbing errors
  }

  // Extract a human-readable error message from either JSON `{ error }` or plain text.
  async function readResponseError(res) {
    try {
      const text = await res.text();
      if (!text) return `HTTP ${res.status}`;
      try {
        const parsed = JSON.parse(text);
        if (parsed && typeof parsed.error === "string" && parsed.error.trim()) {
          return parsed.error.trim();
        }
      } catch {
        // plain-text error body
      }
      return text;
    } catch {
      return `HTTP ${res.status}`;
    }
  }

  // Attach the origin-scoped CSRF token (issued once by POST /api/auth/exchange
  // and stored in exact-origin localStorage, never fetched from a cookie-only
  // endpoint) to every same-origin /api/* call, and redirect cleanly to the
  // auth gate on 403 (session expiry or server restart).
  if (typeof window.fetch === "function") {
    const nativeFetch = window.fetch.bind(window);
    let reauthRedirecting = false;

    const readStoredCsrfToken = () => {
      try {
        return window.localStorage.getItem(CSRF_STORAGE_KEY) || "";
      } catch {
        return "";
      }
    };

    const clearStoredCsrfToken = () => {
      try {
        window.localStorage.removeItem(CSRF_STORAGE_KEY);
      } catch {
        // ignore storage errors
      }
    };

    const resolveSameOriginApiPath = (rawUrl) => {
      if (!rawUrl || typeof location === "undefined" || !location.origin) return "";
      try {
        const parsed = new URL(rawUrl, location.origin);
        if (parsed.origin !== location.origin) return "";
        return parsed.pathname.startsWith("/api/") ? parsed.pathname : "";
      } catch {
        return "";
      }
    };

    window.fetch = async (input, init) => {
      // Normalize `string`, `URL`, and `Request` inputs alike so the CSRF token
      // is attached to every same-origin /api/* call regardless of call style.
      let url = "";
      try {
        if (typeof input === "string") url = input;
        else if (typeof URL === "function" && input instanceof URL) url = input.href;
        else if (input && typeof input.url === "string") url = input.url;
      } catch {
        url = "";
      }
      const apiPath = resolveSameOriginApiPath(url);
      if (apiPath && apiPath !== "/api/auth/exchange") {
        const token = readStoredCsrfToken();
        const headers = new Headers(
          init?.headers || (input instanceof Request ? input.headers : undefined),
        );
        if (token && !headers.has("X-Doppo-Token")) {
          headers.set("X-Doppo-Token", token);
        }
        const res = await nativeFetch(input, {
          credentials: "same-origin",
          ...(init || {}),
          headers,
        });
        if (
          res.status === 403 &&
          !reauthRedirecting &&
          apiPath !== "/api/bash-approval/" &&
          !apiPath.startsWith("/api/bash-approval/")
        ) {
          reauthRedirecting = true;
          clearStoredCsrfToken();
          if (typeof window.location?.replace === "function") {
            window.location.replace("/?reauth=1");
          }
        }
        return res;
      }
      return nativeFetch(input, init);
    };
  }

  // DOM references
  const threadSidebar = $("threadSidebar");
  const threadListEl = $("threadList");
  const newThreadBtn = $("newThreadBtn");
  const toggleSidebarBtn = $("toggleSidebarBtn");

  const logEl = $("log");
  const timelineInner = $("timelineInner");
  const emptyStateEl = $("emptyState");
  const inputEl = $("input");
  const sendOrStopBtn = $("sendOrStopBtn");
  const sendOrStopLabel = $("sendOrStopLabel");
  const resetBtn = $("resetBtn");

  const openSettingsBtn = $("openSettingsBtn");
  const closeSettingsBtn = $("closeSettingsBtn");
  const cancelSettingsBtn = $("cancelSettingsBtn");
  const saveSettingsBtn = $("saveSettingsBtn");
  const settingsModal = $("settingsModal");
  const settingsError = $("settingsError");

  const bashApprovalModal = $("bashApprovalModal");
  const bashApprovalQueueEl = $("bashApprovalQueue");
  const bashApprovalReasons = $("bashApprovalReasons");
  const bashApprovalCmd = $("bashApprovalCmd");
  const bashApprovalTimeout = $("bashApprovalTimeout");
  const bashApprovalApprove = $("bashApprovalApprove");
  const bashApprovalDeny = $("bashApprovalDeny");

  const workspaceTriggerBtn = $("workspaceTriggerBtn");
  const workspaceTriggerName = $("workspaceTriggerName");
  const workspaceMenu = $("workspaceMenu");
  const wsCurrentPathLabel = $("wsCurrentPathLabel");
  const wsProjectList = $("wsProjectList");
  const wsCreateBtn = $("wsCreateBtn");
  const wsSelectLocalBtn = $("wsSelectLocalBtn");

  const workspaceModal = $("workspaceModal");
  const wsModalTitle = $("wsModalTitle");
  const wsModalDesc = $("wsModalDesc");
  const wsModalInput = $("wsModalInput");
  const wsModalError = $("wsModalError");
  const wsModalCloseBtn = $("wsModalCloseBtn");
  const wsModalCancelBtn = $("wsModalCancelBtn");
  const wsModalSubmitBtn = $("wsModalSubmitBtn");

  const toggleInspectorBtn = $("toggleInspectorBtn");
  const inspectorPane = $("inspectorPane");
  const tabScratchpad = $("tabScratchpad");
  const tabFiles = $("tabFiles");
  const panelScratchpad = $("panelScratchpad");
  const panelFiles = $("panelFiles");
  const scratchpadContent = $("scratchpadContent");
  const scratchpadTime = $("scratchpadTime");
  const filesEmpty = $("filesEmpty");
  const filesList = $("filesList");
  const checkpointsList = $("checkpointsList");
  const checkpointsEmpty = $("checkpointsEmpty");
  const composerBox = document.querySelector(".composer-box");
  const composerAttachments = $("composerAttachments");
  const composerAttachBtn = $("composerAttachBtn");
  const composerImageInput = $("composerImageInput");
  const composerSteer = $("composerSteer");
  const composerSteerText = $("composerSteerText");
  const composerImages = [];
  const MAX_COMPOSER_IMAGES = 4;
  const MAX_IMAGE_BYTES = 4 * 1024 * 1024;
  let steerInFlight = false;
  let checkpointsSeq = 0;

  function hasComposerPayload() {
    return Boolean(
      (inputEl && inputEl.value.trim().length > 0) || composerImages.length > 0,
    );
  }
  const fileCountBadge = $("fileCountBadge");
  const applyModeToggle = $("applyModeToggle");
  const acceptAllBtn = $("acceptAllBtn");
  const rejectAllBtn = $("rejectAllBtn");
  const tabModel = $("tabModel");
  const panelModel = $("panelModel");
  const threadTitle = $("threadTitle");
  const headerStopBtn = $("headerStopBtn");
  const workspaceCategory = $("workspaceCategory");
  const workspaceCategoryToggle = $("workspaceCategoryToggle");
  const sidebarWorkspaceName = $("sidebarWorkspaceName");
  const sidebarThreadCount = $("sidebarThreadCount");
  const sidebarStatusDot = $("sidebarStatusDot");
  const sidebarStatusText = $("sidebarStatusText");
  const sidebarVersion = $("sidebarVersion");
  const providerPills = $("providerPills");
  const providerConnectCard = $("providerConnectCard");
  const providerConnectName = $("providerConnectName");
  const providerConnectStatus = $("providerConnectStatus");
  const providerConnectEndpoint = $("providerConnectEndpoint");
  const providerCloudFields = $("providerCloudFields");
  const providerCustomFields = $("providerCustomFields");
  const providerApiKeyInput = $("providerApiKeyInput");
  const providerConnectBtn = $("providerConnectBtn");
  const providerFetchHint = $("providerFetchHint");
  const localPresetChips = $("localPresetChips");
  const localEndpointInput = $("localEndpointInput");
  const localApiKeyInput = $("localApiKeyInput");
  const localCompatSelect = $("localCompatSelect");
  const modelSearch = $("modelSearch");
  const modelCount = $("modelCount");
  const modelList = $("modelList");
  const refreshModelsBtn = $("refreshModelsBtn");
  const modelCustomInput = $("modelCustomInput");
  const effortSegments = $("effortSegments");
  const effortHint = $("effortHint");
  const modelApplyBtn = $("modelApplyBtn");
  const modelSummary = $("modelSummary");
  const reloadThemeBtn = $("reloadThemeBtn");
  const badgeModel = $("badgeModel");
  const composerTodo = $("composerTodo");
  const composerTodoHead = $("composerTodoHead");
  const composerTodoDot = $("composerTodoDot");
  const composerTodoCount = $("composerTodoCount");
  const composerTodoCurrent = $("composerTodoCurrent");
  const composerTodoFill = $("composerTodoFill");
  const composerTodoList = $("composerTodoList");
  const playwrightToggleBtn = $("playwrightToggleBtn");
  const playwrightStateLabel = $("playwrightStateLabel");
  const composerPlusBtn = $("composerPlusBtn");
  const composerToolsMenu = $("composerToolsMenu");
  const composerSlashTriggerBtn = $("composerSlashTriggerBtn");
  const drawerScrim = $("drawerScrim");
  const composerModelTriggerBtn = $("composerModelTriggerBtn");
  const composerModelName = $("composerModelName");
  const composerModelSep = $("composerModelSep");
  const composerModelEffort = $("composerModelEffort");
  const composerModelMenu = $("composerModelMenu");
  const composerModelProviders = $("composerModelProviders");
  const composerModelManageBtn = $("composerModelManageBtn");
  const composerModelSearch = $("composerModelSearch");
  const composerModelList = $("composerModelList");
  const composerModelEffortBar = $("composerModelEffortBar");
  const composerModelEfforts = $("composerModelEfforts");
  const toastStack = $("toastStack");
  const themeToggle = $("themeToggle");
  const tabGoal = $("tabGoal");
  const panelGoal = $("panelGoal");
  const goalTurnText = $("goalTurnText");
  const goalStatusSelect = $("goalStatusSelect");
  const goalTextInput = $("goalTextInput");
  const goalContractInput = $("goalContractInput");
  const goalAutoContinue = $("goalAutoContinue");
  const goalMaxAuto = $("goalMaxAuto");
  const taskListEl = $("taskList");
  const goalTaskCount = $("goalTaskCount");
  const taskAddInput = $("taskAddInput");
  const taskAddBtn = $("taskAddBtn");
  const gpDoing = $("gpDoing");
  const gpDone = $("gpDone");
  const gpBlockers = $("gpBlockers");
  const goalSaveBtn = $("goalSaveBtn");
  const memoryEditor = $("memoryEditor");
  const memoryMeta = $("memoryMeta");
  const memorySaveBtn = $("memorySaveBtn");
  const memoryReloadBtn = $("memoryReloadBtn");
  const sidebarModeText = $("sidebarModeText");
  const sidebarWsFooterName = $("sidebarWsFooterName");
  const slashMenu = $("slashMenu");

  // ---- Slash commands (/goal /btw /fork /add-dir /clear /skills) ----------
  const SLASH_COMMANDS = [
    { name: "/goal", args: "<プロンプト>", hint: "GOAL に設定して即実行（引数なしで状態表示）" },
    { name: "/btw", args: "<質問>", hint: "メイン履歴を汚さないサイドQ&A" },
    { name: "/fork", args: "[プロンプト]", hint: "ここから新スレッドへ分岐して切替" },
    { name: "/add-dir", args: "[パス]", hint: "読み取り専用ディレクトリ追加 / 一覧 / remove" },
    { name: "/clear", args: "", hint: "会話履歴とトークン集計を初期化" },
    { name: "/skills", args: "[スキル名] [追加指示]", hint: "スキル一覧 / スキル適用して実行" },
  ];
  let slashItems = [];
  let slashActive = 0;
  let skillIndexCache = null;

  // Tools whose consecutive runs collapse into a single summary row.
  const REFERENCE_TOOLS = new Set(["read_file", "find_files", "grep_search"]);

  // App state
  let running = false;
  let submitInFlight = false;
  let currentTurn = null;
  let autoScroll = true;
  let workspaceSnapshot = null;
  let currentApplyMode = "approval";
  // FIFO queue of bash commands awaiting explicit user approval. The active
  // item is rendered in #bashApprovalModal; the rest wait here.
  const bashApprovalQueue = [];
  let activeBashApproval = null;
  let bashApprovalPosting = false;
  let modelCatalog = null;
  let modelDraft = {
    provider: "openai-compatible",
    model: "",
    effort: "none",
    query: "",
    endpoint: "",
    compatProvider: "openai-compatible",
  };
  let liveModelsByProvider = {};
  let modelFetchInFlight = {};
  // Monotonic generations: a stale provider-models response (out-of-order or
  // pre-endpoint-change) must never overwrite fresh catalog/draft state.
  let modelFetchSeq = 0;
  let modelApplySeq = 0;
  let composerTodoCollapsed = false;
  let composerTodoSeen = false;
  let runState = "idle";
  let lastRunHadError = false;
  let changesRefreshTimer = null;
  let wsModalMode = "create";
  let activeThreadId = null;
  let goalState = null;
  let runAbortController = null;
  let sessionRenderSeq = 0;
  // Generation counters: an older async response must never paint over newer
  // state (thread list, goal/memory panel, pending changes).
  let threadsLoadSeq = 0;
  // Background sidebar refreshes must never cancel an in-flight user mutation
  // (selectThread/createThread/deleteThread/fork). While one is active,
  // `loadThreads()` defers itself; the mutation's completion runs it.
  let threadsUserOpsInFlight = 0;
  let threadsRefreshQueued = false;
  let goalLoadSeq = 0;
  let goalSaveSeq = 0;
  let memoryLoadSeq = 0;
  let workspaceChangesSeq = 0;
  let workspaceLoadSeq = 0;
  let workspaceModalBusy = false;
  let settingsReturnFocus = null;
  let workspaceModalReturnFocus = null;

  // =========================================================================
  // Theme presets (horizon-night / sky-twilight / sky-day) + localStorage
  // =========================================================================

  const THEME_KEY = "doppo:theme:v2";
  const THEME_ORDER = ["horizon-night", "sky-twilight", "sky-day"];

  function currentTheme() {
    const raw = document.documentElement.dataset.theme;
    return THEME_ORDER.includes(raw) ? raw : "horizon-night";
  }

  function updateThemeToggleIcon() {
    const t = currentTheme();
    const icon =
      t === "horizon-night"
        ? "sparkles"
        : t === "sky-twilight"
          ? "moon-star"
          : "sun-medium";
    setIconName(themeToggle, icon, 16);
  }

  function applyTheme(theme) {
    const next = THEME_ORDER.includes(theme) ? theme : "horizon-night";
    if (document.documentElement.dataset.theme !== next) {
      document.documentElement.dataset.theme = next;
    }
    try {
      if (localStorage.getItem(THEME_KEY) !== next) {
        localStorage.setItem(THEME_KEY, next);
      }
    } catch {
      // localStorage unavailable: theme still applies for this session
    }
    const hljsCss = document.getElementById("hljsThemeCss");
    if (hljsCss) {
      const href = `https://cdn.jsdelivr.net/npm/highlight.js@11.10.0/styles/${
        next === "sky-day" ? "github" : "github-dark"
      }.min.css`;
      // Reassigning an identical href reloads the external stylesheet and
      // forces a synchronous style pass on boot; only touch it when needed.
      if (hljsCss.getAttribute("href") !== href) hljsCss.href = href;
    }
    updateThemeToggleIcon();
  }

  if (themeToggle) {
    themeToggle.addEventListener("click", () => {
      const idx = THEME_ORDER.indexOf(currentTheme());
      applyTheme(THEME_ORDER[(idx + 1) % THEME_ORDER.length]);
    });
  }

  // =========================================================================
  // Utilities
  // =========================================================================

  function configureMarkdown() {
    if (window.marked) {
      window.marked.setOptions({ gfm: true, breaks: true });
    }
  }

  function refreshIcons(root) {
    if (window.lucide && typeof window.lucide.createIcons === "function") {
      try {
        window.lucide.createIcons({ root: root || document });
      } catch {
        // ignore icon refresh failures
      }
    }
  }

  function makeIcon(name, size = 14) {
    const i = document.createElement("i");
    i.setAttribute("data-lucide", name);
    i.setAttribute("width", String(size));
    i.setAttribute("height", String(size));
    return i;
  }

  // Lucide swaps `<i data-lucide>` for `<svg class="lucide lucide-{name}">`, so
  // a plain `querySelector("i")` misses rendered icons. Read the name from
  // either form and only rebuild when it actually changes, so per-keystroke
  // callers (the send button) do not churn the DOM.
  function iconNameOf(node) {
    if (!node) return null;
    const direct = node.getAttribute?.("data-lucide");
    if (direct) return direct;
    const classes = node.classList;
    if (classes) {
      for (const cls of classes) {
        if (cls.startsWith("lucide-")) return cls.slice("lucide-".length);
      }
    }
    return null;
  }

  function setIconName(container, name, size = 14) {
    if (!container) return;
    const cur = container.querySelector("i, svg");
    if (!cur) return;
    if (iconNameOf(cur) === name) return;
    cur.replaceWith(makeIcon(name, size));
    refreshIcons(container);
  }

  const timeFormatter =
    typeof Intl !== "undefined" && typeof Intl.DateTimeFormat === "function"
      ? new Intl.DateTimeFormat("ja-JP", {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        })
      : null;

  function formatTime(iso) {
    if (!iso) return "";
    try {
      const date = new Date(iso);
      if (Number.isNaN(date.getTime())) return "";
      return timeFormatter
        ? timeFormatter.format(date)
        : date.toLocaleTimeString("ja-JP", {
            hour: "2-digit",
            minute: "2-digit",
            second: "2-digit",
          });
    } catch {
      return "";
    }
  }

  function formatTokens(n) {
    return Number(n || 0).toLocaleString("en-US");
  }

  // Copy/tool feedback must not race: rapid clicks used to leave an earlier
  // timeout restoring the label while a newer request was still pending.
  function flashButton(btn, label, resetLabel, ms) {
    if (!btn) return;
    btn.textContent = label;
    clearTimeout(btn._flashTimer);
    btn._flashTimer = setTimeout(() => {
      btn._flashTimer = null;
      btn.textContent = resetLabel;
    }, ms);
  }

  // Pure formatting lives in the shared `format.js` module so it is unit-testable
  // in Node. Falls back gracefully if that module failed to load.
  function formatCompactTokens(n) {
    const f = typeof window !== "undefined" ? window.HarnessFormat : null;
    if (f && typeof f.formatCompactTokens === "function") {
      return f.formatCompactTokens(n);
    }
    return formatTokens(n);
  }

  function formatUsd(value) {
    const f = typeof window !== "undefined" ? window.HarnessFormat : null;
    if (f && typeof f.formatUsd === "function") return f.formatUsd(value);
    const n = Number(value);
    if (!Number.isFinite(n) || n < 0) return "—";
    if (n === 0) return "$0.00";
    if (n < 0.01) return "<$0.01";
    if (n >= 1000) return `$${(n / 1000).toFixed(1)}k`;
    return `$${n.toFixed(2)}`;
  }

  function formatJpy(value) {
    const n = Number(value);
    if (!Number.isFinite(n) || n <= 0) return "¥0";
    if (n >= 1) return `¥${Math.round(n)}`;
    return `¥${n.toFixed(2).replace(/0+$/, "").replace(/\.$/, "")}`;
  }

  function computeCacheStats(usage) {
    const f = typeof window !== "undefined" ? window.HarnessFormat : null;
    if (f && typeof f.computeCacheStats === "function") {
      return f.computeCacheStats(usage);
    }
    const input = Number((usage && usage.inputTokens) || 0);
    const cached = Number((usage && usage.cachedInputTokens) || 0);
    return { input, cached, newInput: Math.max(0, input - cached), rate: 0 };
  }

  function pad2(n) {
    return String(Number(n || 0)).padStart(2, "0");
  }

  function stripToolUseTags(text) {
    return String(text || "")
      .replace(/<tool_use>[\s\S]*?<\/tool_use>/g, "")
      .replace(/<tool_use>[\s\S]*$/g, "")
      .replace(/<[｜|]DSML[｜|]\s*(?:function_)?calls>[\s\S]*?<\/[｜|]DSML[｜|]\s*(?:function_)?calls>/g, "")
      .replace(/<[｜|]DSML[｜|]\s*(?:function_)?calls>[\s\S]*$/g, "")
      .replace(/<[｜|]DSML[｜|]\s*invoke[\s\S]*?<\/[｜|]DSML[｜|]\s*invoke>/g, "")
      .replace(/<[｜|]DSML[｜|]\s*invoke[\s\S]*$/g, "")
      .trim();
  }

  function renderMarkdownInto(container, markdownText, options) {
    const raw = markdownText || "";
    const purifier = typeof window !== "undefined" ? window.DOMPurify : null;
    const sanitizerReady = !!purifier && typeof purifier.sanitize === "function";
    const safeRender =
      typeof window !== "undefined" && typeof window.renderMarkdownSafely === "function"
        ? window.renderMarkdownSafely
        : null;

    // Fail closed: without a working DOMPurify.sanitize we never write innerHTML.
    if (!sanitizerReady || !safeRender) {
      container.textContent = raw;
      return;
    }

    const { usedFallback } = safeRender(container, raw, {
      marked: window.marked,
      DOMPurify: purifier,
    });
    // Streaming callers pass { decorate: false } so highlight.js runs once, at
    // finalize time, instead of re-highlighting on every throttled frame.
    if (!usedFallback && (!options || options.decorate !== false)) {
      decorateCodeBlocks(container);
    }
  }

  function decorateCodeBlocks(container) {
    const pres = container.querySelectorAll("pre");
    for (const pre of pres) {
      if (pre.parentElement && pre.parentElement.classList.contains("code-block")) {
        continue;
      }
      const codeEl = pre.querySelector("code");
      if (!codeEl) continue;

      let lang = "";
      const langClass = Array.from(codeEl.classList).find((c) => c.startsWith("language-"));
      if (langClass) lang = langClass.replace("language-", "");

      if (window.hljs) {
        try {
          window.hljs.highlightElement(codeEl);
        } catch {
          // ignore unknown language
        }
      }

      const wrap = document.createElement("div");
      wrap.className = "code-block";

      const header = document.createElement("div");
      header.className = "code-block-head";

      const langSpan = document.createElement("span");
      langSpan.textContent = lang || "text";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "code-copy";
      copyBtn.textContent = "COPY";
      copyBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(codeEl.textContent || "");
          flashButton(copyBtn, "COPIED", "COPY", 1500);
        } catch {
          flashButton(copyBtn, "ERR", "COPY", 1500);
        }
      });

      header.append(langSpan, copyBtn);
      pre.parentNode.insertBefore(wrap, pre);
      wrap.append(header, pre);
    }
  }

  function hideEmptyState() {
    if (emptyStateEl) emptyStateEl.classList.add("hidden");
  }

  function showEmptyState() {
    if (emptyStateEl) emptyStateEl.classList.remove("hidden");
  }

  let scrollRafId = 0;
  let pendingScrollForce = false;
  // Long threads are replayed newest-first in pages so opening a 200+ message
  // session does not build/layout every historical tool row at once.
  const REPLAY_PAGE_SIZE = 60;

  function performScrollToBottom() {
    scrollRafId = 0;
    if (!logEl) return;
    if (!pendingScrollForce && !autoScroll) return;
    pendingScrollForce = false;
    // `.timeline` uses `scroll-behavior: smooth`. Smooth scrolling emits
    // intermediate scroll events while the stream keeps growing, and the
    // transient gap would flip autoScroll off mid-response. Follow instantly
    // instead so the bottom pin is deterministic.
    const previous = logEl.style.scrollBehavior;
    logEl.style.scrollBehavior = "auto";
    logEl.scrollTop = logEl.scrollHeight;
    logEl.style.scrollBehavior = previous;
  }

  function scrollToBottom(force) {
    if (!logEl) return;
    if (!force && !autoScroll) return;
    if (force) pendingScrollForce = true;
    // Coalesce bursts (streaming deltas, tool events, replay) into one layout
    // read/write per frame instead of forcing a reflow on every append.
    if (scrollRafId) return;
    scrollRafId = requestAnimationFrame(performScrollToBottom);
  }

  if (logEl) {
    logEl.addEventListener("scroll", () => {
      // Only auto-follow while the user is parked near the bottom; scrolling up
      // to read older output opts out until they come back down.
      const api = stateApi();
      autoScroll =
        api && typeof api.isNearBottom === "function"
          ? api.isNearBottom(logEl.scrollHeight, logEl.scrollTop, logEl.clientHeight, 80)
          : logEl.scrollHeight - logEl.scrollTop - logEl.clientHeight < 80;
    });
  }

  // =========================================================================
  // Slash commands + autocomplete
  // =========================================================================

  function slashCandidates(value) {
    if (!value.startsWith("/") || value.includes("\n")) return null;
    const firstSpace = value.search(/\s/);
    if (firstSpace === -1) {
      const head = value.toLowerCase();
      return SLASH_COMMANDS.filter((c) => c.name.startsWith(head)).map((c) => ({
        complete: `${c.name} `,
        label: c.name,
        hint: c.args,
        desc: c.hint,
      }));
    }
    const head = value.slice(0, firstSpace).toLowerCase();
    const cmd = SLASH_COMMANDS.find((c) => c.name === head);
    if (!cmd) return [];
    if (cmd.name === "/skills") {
      const rest = value.slice(firstSpace + 1);
      if (!rest.includes(" ")) {
        const q = rest.trim().toLowerCase();
        return (skillIndexCache || [])
          .filter((s) => !q || s.name.toLowerCase().includes(q))
          .slice(0, 8)
          .map((s) => ({
            complete: `/skills ${s.name} `,
            label: s.name,
            hint: "skill",
            desc: s.trigger || "",
          }));
      }
    }
    return [];
  }

  function closeSlashMenu() {
    slashItems = [];
    slashActive = 0;
    if (slashMenu) {
      slashMenu.classList.add("hidden");
      slashMenu.innerHTML = "";
    }
  }

  function renderSlashMenu() {
    if (!slashMenu) return;
    slashMenu.innerHTML = "";
    if (slashItems.length === 0) {
      closeSlashMenu();
      return;
    }
    slashMenu.classList.remove("hidden");
    slashItems.forEach((item, i) => {
      const row = document.createElement("div");
      row.className = "slash-item";
      row.dataset.active = String(i === slashActive);
      row.setAttribute("role", "option");

      const label = document.createElement("span");
      label.className = "slash-label";
      label.textContent = item.label;

      const hint = document.createElement("span");
      hint.className = "slash-hint";
      hint.textContent = item.hint;

      const desc = document.createElement("span");
      desc.className = "slash-desc";
      desc.textContent = item.desc;

      row.append(label, hint, desc);
      row.addEventListener("mousedown", (e) => e.preventDefault());
      row.addEventListener("mouseenter", () => {
        slashActive = i;
        syncSlashActive();
      });
      row.addEventListener("click", () => completeSlash(item));
      slashMenu.appendChild(row);
    });
  }

  function syncSlashActive() {
    if (!slashMenu) return;
    const rows = slashMenu.querySelectorAll(".slash-item");
    rows.forEach((row, i) => {
      row.dataset.active = String(i === slashActive);
    });
    rows[slashActive]?.scrollIntoView({ block: "nearest" });
  }

  function completeSlash(item) {
    inputEl.value = item.complete;
    autoResizeInput();
    inputEl.focus();
    // Re-evaluate immediately: completing "/skills" should flow straight into
    // skill-name candidates; commands with no further args just close the menu.
    void updateSlashMenu();
  }

  async function ensureSkillIndex() {
    if (skillIndexCache) return;
    try {
      const res = await fetch("/api/skills");
      if (!res.ok) {
        // Surface the failure but leave the cache unset (null) so the next
        // invocation retries instead of being permanently poisoned.
        reportError(new Error(`HTTP ${res.status}`), "スキル一覧の取得");
        return;
      }
      const body = await res.json();
      skillIndexCache = (body && body.skills) || [];
    } catch (err) {
      // Transient network failure: keep the cache unset so a later
      // `/skills` invocation retries the fetch rather than showing a
      // permanently empty list.
      reportError(err, "スキル一覧の取得");
    }
  }

  async function updateSlashMenu() {
    const value = inputEl.value;
    if (!value.startsWith("/") || value.includes("\n")) {
      closeSlashMenu();
      return;
    }
    if (/^\/skills(?:\s|$)/i.test(value) && !skillIndexCache) {
      // Drop stale candidates from the previous input before yielding to the
      // skill-index fetch; otherwise Enter could complete an old command.
      closeSlashMenu();
      await ensureSkillIndex();
    }
    // The user may have typed/erased while the skill index was loading; never
    // paint candidates for an input value that is no longer current.
    if (inputEl.value !== value) return;
    const items = slashCandidates(value) || [];
    if (items.length === 0) {
      closeSlashMenu();
      return;
    }
    // Typing continues to narrow the list; keep the selection anchored at 0.
    slashItems = items;
    slashActive = 0;
    renderSlashMenu();
  }

  function handleSlashKeys(e) {
    if (!slashItems.length) return false;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      slashActive = (slashActive + 1) % slashItems.length;
      syncSlashActive();
      return true;
    }
    if (e.key === "ArrowUp") {
      e.preventDefault();
      slashActive = (slashActive - 1 + slashItems.length) % slashItems.length;
      syncSlashActive();
      return true;
    }
    if (e.key === "Tab" || e.key === "Enter") {
      e.preventDefault();
      completeSlash(slashItems[slashActive] ?? slashItems[0]);
      return true;
    }
    if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      closeSlashMenu();
      return true;
    }
    return false;
  }

  // ---- Side responses (temporary, never persisted to session.messages) ----

  function appendSideNote(title, lines) {
    const el = document.createElement("div");
    el.className = "msg-side";
    const head = document.createElement("div");
    head.className = "msg-side-head";
    head.textContent = title;
    const body = document.createElement("div");
    body.className = "msg-side-body";
    body.textContent = lines.join("\n");
    el.append(head, body);
    timelineInner.appendChild(el);
    scrollToBottom();
  }

  function appendGoalStateNote(goal) {
    if (!goal) return;
    const lines = [
      `ゴール: ${goal.goal || "(未設定)"}`,
      `ステータス: ${goal.status} / Auto-Continue: ${goal.autoContinue ? `on (${goal.autoContinuesUsed}/${goal.maxAutoContinues})` : "off"}`,
    ];
    if (goal.verificationContract) lines.push(`検証契約: ${goal.verificationContract}`);
    const tasks = Array.isArray(goal.tasks) ? goal.tasks : [];
    if (tasks.length > 0) {
      for (const t of tasks) {
        lines.push(`- [${t.status}] ${t.title}`);
      }
    } else {
      lines.push("タスク: なし");
    }
    appendSideNote("/goal", lines);
  }

  function appendBtwExchange(question, answer) {
    const el = document.createElement("div");
    el.className = "msg-btw";
    const head = document.createElement("div");
    head.className = "msg-btw-head";
    head.textContent = "BTW — サイドQ&A（メイン履歴には保存されません）";
    const q = document.createElement("div");
    q.className = "msg-btw-q";
    q.textContent = question;
    const a = document.createElement("div");
    a.className = "msg-btw-a md";
    renderMarkdownInto(a, answer);
    el.append(head, q, a);
    timelineInner.appendChild(el);
    scrollToBottom();
  }

  async function runBtw(question) {
    const seq = sessionRenderSeq;
    try {
      const res = await fetch("/api/btw", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ question }),
      });
      if (seq !== sessionRenderSeq) return;
      if (!res.ok) {
        showToast(await readResponseError(res), "error");
        return;
      }
      const body = await res.json();
      if (seq !== sessionRenderSeq) return;
      appendBtwExchange(question, body.answer || "(回答なし)");
    } catch (e) {
      if (seq === sessionRenderSeq) showToast(String(e), "error");
    }
  }

  async function showExtraDirs() {
    const seq = sessionRenderSeq;
    try {
      const res = await fetch("/api/workspace/extra-dirs");
      if (seq !== sessionRenderSeq) return;
      if (!res.ok) {
        reportError(new Error(`HTTP ${res.status}`), "ディレクトリ一覧の取得");
        return;
      }
      const body = await res.json();
      if (seq !== sessionRenderSeq) return;
      const dirs = body.extraDirs || [];
      appendSideNote(
        "/add-dir",
        dirs.length > 0
          ? ["登録済みの読み取り専用ディレクトリ:", ...dirs.map((d) => `- ${d}`), "追加: /add-dir <パス> / 削除: /add-dir remove <パス>"]
          : ["読み取り専用ディレクトリは未登録です。", "追加: /add-dir <パス>"],
      );
    } catch (err) {
      reportError(err, "ディレクトリ一覧の取得");
    }
  }

  async function runSlashCommand(text) {
    const m = /^\/([A-Za-z-]+)(?:\s+([\s\S]*))?$/.exec(text.trim());
    if (!m) {
      appendSideNote("コマンド", [`不明なコマンド: ${text}`]);
      return;
    }
    const cmd = m[1].toLowerCase();
    const arg = (m[2] || "").trim();
    if (!activeThreadId) {
      appendSideNote("コマンド", ["アクティブなスレッドがありません"]);
      return;
    }
    switch (cmd) {
      case "goal": {
        if (!arg) {
          const res = await fetch(`/api/threads/${encodeURIComponent(activeThreadId)}/goal`);
          if (!res.ok) {
            showToast(await res.text(), "error");
            return;
          }
          appendGoalStateNote((await res.json()).goal);
          return;
        }
        await saveGoal({ goal: arg, status: "working" });
        appendSideNote("/goal", [`ゴールを設定しました: ${arg}`]);
        if (!running) await runOrStop(arg);
        return;
      }
      case "btw": {
        if (!arg) {
          appendSideNote("/btw", ["使い方: /btw <質問> — メイン履歴を汚さず割り込み質問できます"]);
          return;
        }
        await runBtw(arg);
        return;
      }
      case "fork": {
        const seq = beginThreadsUserOp();
        try {
          const res = await fetch(`/api/threads/${encodeURIComponent(activeThreadId)}/fork`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: "{}",
          });
          if (seq !== threadsLoadSeq) return;
          if (!res.ok) {
            showToast(await res.text(), "error");
            return;
          }
          const body = await res.json();
          if (!applyThreadList(seq, body)) return;
          await renderSession();
          appendSideNote("/fork", [`新スレッド「${body.title || "新しいスレッド"}」に分岐しました（元スレッドはそのまま残っています）`]);
          if (arg && !running) await runOrStop(arg);
        } finally {
          endThreadsUserOp();
        }
        return;
      }
      case "add-dir": {
        if (!arg || arg === "list") {
          await showExtraDirs();
          return;
        }
        if (arg === "remove" || arg === "削除") {
          appendSideNote("/add-dir", ["削除するパスを指定してください: /add-dir remove <パス>"]);
          return;
        }
        const rm = /^(?:remove|削除)\s+([\s\S]+)$/.exec(arg);
        const url = rm
          ? "/api/workspace/extra-dirs/remove"
          : "/api/workspace/extra-dirs";
        const payload = rm ? { path: rm[1].trim() } : { path: arg };
        const res = await fetch(url, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
        if (!res.ok) {
          showToast(await res.text(), "error");
          return;
        }
        const body = await res.json();
        const dirs = Array.isArray(body.extraDirs) ? body.extraDirs : [];
        appendSideNote(
          "/add-dir",
          rm
            ? [`削除しました。現在の登録: ${dirs.length > 0 ? dirs.join(", ") : "なし"}`]
            : body.added === false
              ? ["すでに登録済みです。", ...dirs.map((d) => `- ${d}`)]
              : ["読み取り専用として登録しました:", ...dirs.map((d) => `- ${d}`)],
        );
        return;
      }
      case "clear": {
        const res = await fetch("/api/clear", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: "{}",
        });
        if (!res.ok) {
          showToast(await res.text(), "error");
          return;
        }
        // Re-render first: renderSession() rebuilds the timeline, so the note
        // must be appended afterwards to stay visible.
        await Promise.all([loadThreads(), renderSession()]);
        appendSideNote("/clear", ["会話履歴とトークン集計を初期化しました（設定・ワークスペース・永続メモリ・GOAL は保持）"]);
        return;
      }
      case "skills": {
        if (!arg) {
          await ensureSkillIndex();
          const list = skillIndexCache || [];
          appendSideNote(
            "/skills",
            list.length > 0
              ? ["利用可能なスキル:", ...list.map((s) => `- ${s.name}${s.trigger ? ` — ${s.trigger}` : ""}`), "適用: /skills <スキル名> [追加指示]"]
              : ["利用可能なスキルがありません"],
          );
          return;
        }
        const firstSpace = arg.search(/\s/);
        const skillName = firstSpace === -1 ? arg : arg.slice(0, firstSpace);
        const rest = firstSpace === -1 ? "" : arg.slice(firstSpace + 1).trim();
        const res = await fetch(`/api/threads/${encodeURIComponent(activeThreadId)}/skill`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ name: skillName }),
        });
        if (!res.ok) {
          showToast(await res.text(), "error");
          return;
        }
        const body = await res.json();
        const skillLabel = (body.activeSkill && body.activeSkill.name) || skillName;
        appendSideNote("/skills", [`スキル「${skillLabel}」をこのスレッドに適用しました（末尾注入・プレフィックス不変）`]);
        if (rest && !running) await runOrStop(rest);
        return;
      }
      default:
        appendSideNote("コマンド", [`不明なコマンド: /${cmd}`]);
    }
  }

  // =========================================================================
  // Run status + telemetry
  // =========================================================================

  function setRunStatus(mode, label) {
    const pill = $("statusPill");
    if (!pill) return;
    pill.dataset.state = mode;
    const text = $("statusText");
    if (text) text.textContent = label;
  }

  // Applies the shared (unit-tested) event→status mapping. When the format
  // module is unavailable we still guarantee a terminal `done` clears the pill,
  // so the header can never be stuck on a running state.
  function applyRunStatus(ev, opts) {
    const f = typeof window !== "undefined" ? window.HarnessFormat : null;
    let next = null;
    if (f && typeof f.resolveRunStatus === "function") {
      next = f.resolveRunStatus(ev, opts);
    } else if (ev && ev.type === "done") {
      next = opts && opts.hasError
        ? { state: "error", label: "エラー" }
        : { state: "idle", label: "待機中" };
    }
    if (next) setRunStatus(next.state, next.label);
    return next;
  }

  // ---------------------------------------------------------------------
  // Single run-state machine + spinner sweep
  // ---------------------------------------------------------------------

  function stateApi() {
    return typeof window !== "undefined" ? window.HarnessState : null;
  }

  function updateSidebarRunStatus() {
    if (!sidebarStatusDot || !sidebarStatusText) return;
    const api = stateApi();
    const errored = lastRunHadError && runState === "idle";
    sidebarStatusDot.dataset.state = errored
      ? "error"
      : runState === "idle"
        ? "idle"
        : "running";
    sidebarStatusText.textContent = errored
      ? "エラー"
      : api && typeof api.runStateLabel === "function"
        ? api.runStateLabel(runState)
        : "待機中";
    const activeDot = threadListEl?.querySelector(
      '.thread-item[data-active="true"] .thread-dot',
    );
    if (activeDot) {
      activeDot.dataset.state = errored
        ? "error"
        : runState === "idle"
          ? "idle"
          : "running";
    }
  }

  /** Clears every thinking spinner (current turn + orphaned/replayed DOM). */
  function sweepThinkingSpinners() {
    if (currentTurn && currentTurn.activeThinking) {
      try {
        currentTurn.stopThinking();
      } catch {
        // ignore
      }
    }
    const nodes = document.querySelectorAll(
      ".thinking.is-thinking, .thinking.spinner-active, .is-thinking, .spinner-active",
    );
    for (const el of nodes) {
      if (el._ccTimer) {
        clearInterval(el._ccTimer);
        el._ccTimer = null;
      }
      el.classList.remove("is-thinking", "spinner-active");
      el.dataset.active = "false";
      const started = Number(el.dataset.started || 0);
      const hasLog = el.dataset.hasLog === "true";
      const label = el.querySelector(".thinking-label");
      const time = el.querySelector(".thinking-time");
      if (time) time.textContent = "";
      if (!hasLog) {
        el.classList.add("leaving");
        setTimeout(() => el.remove(), 220);
        continue;
      }
      if (label) {
        label.textContent =
          started > 0
            ? `Thought for ${((performance.now() - started) / 1000).toFixed(1)}s`
            : "Thought";
      }
    }
  }

  function transitionRunState(ev, opts) {
    const api = stateApi();
    const prevState = runState;
    runState =
      api && typeof api.nextRunState === "function"
        ? api.nextRunState(runState, ev, opts)
        : runState;
    const wantsSweep =
      api && typeof api.shouldSweepSpinners === "function"
        ? api.shouldSweepSpinners(ev, opts)
        : Boolean(opts && opts.streamEnd);
    // Avoid a DOM-wide query on every streamed token: delta only sweeps on the
    // first chunk of a streaming phase.
    const firstDelta = Boolean(ev && ev.type === "delta" && prevState !== "streaming");
    if (wantsSweep && (!ev || ev.type !== "delta" || firstDelta)) {
      sweepThinkingSpinners();
    }
    updateSidebarRunStatus();
    return runState;
  }

  function showToast(text, kind) {
    if (!toastStack) return;
    // Keep rapid-fire failures from piling up indefinitely (each toast used to
    // linger for 2.6s), and clear the timers of evicted nodes.
    while (toastStack.children.length >= 5) {
      const oldest = toastStack.firstElementChild;
      if (!oldest) break;
      clearTimeout(oldest._hideTimer);
      clearTimeout(oldest._removeTimer);
      oldest.remove();
    }
    const el = document.createElement("div");
    el.className = "toast";
    el.dataset.kind = kind || "info";
    el.textContent = String(text || "");
    toastStack.appendChild(el);
    const reducedMotion =
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    el._hideTimer = setTimeout(() => {
      if (reducedMotion) {
        el.remove();
        return;
      }
      el.style.opacity = "0";
      el._removeTimer = setTimeout(() => el.remove(), 220);
    }, 2600);
  }

  // Uniform surface for network/500 failures so a rejected fetch never turns
  // into an unhandled promise rejection (the UI stays usable and audible).
  function reportError(err, context) {
    if (err && err.name === "AbortError") return;
    const detail = err && err.message ? err.message : String(err || "不明なエラー");
    showToast(context ? `${context}: ${detail}` : detail, "error");
  }

  function syncSteerUi() {
    if (!composerSteer) return;
    composerSteer.classList.toggle("hidden", !running);
    if (!running) return;
    const armed = hasComposerPayload();
    composerSteer.dataset.armed = String(armed);
    if (composerSteerText) {
      composerSteerText.textContent = armed
        ? (composerImages.length
            ? `実行中 — 画像 ${composerImages.length} 枚と次のターンへ割り込み送信`
            : "実行中 — Enter で次のターンへ割り込み送信")
        : "実行中 — 入力して送信すると次のターンへ割り込みます";
    }
  }

  function syncSendButtonState() {
    if (!sendOrStopBtn || !sendOrStopLabel) return;
    const hasPayload = hasComposerPayload();
    if (running) {
      sendOrStopBtn.disabled = false;
      const steer = hasPayload;
      sendOrStopBtn.dataset.mode = steer ? "steer" : "stop";
      sendOrStopBtn.setAttribute("aria-label", steer ? "割り込み送信" : "停止");
      sendOrStopLabel.textContent = steer ? "割り込み送信" : "停止";
      sendOrStopBtn.title = steer
        ? "次のターンへ割り込み送信（停止はヘッダーの停止ボタン）"
        : "停止";
      setIconName(sendOrStopBtn, steer ? "arrow-up" : "square", steer ? 16 : 15);
    } else {
      sendOrStopBtn.dataset.mode = "send";
      sendOrStopBtn.disabled = !hasPayload;
      sendOrStopBtn.setAttribute("aria-label", "送信");
      sendOrStopLabel.textContent = "送信";
      sendOrStopBtn.title = "送信";
      setIconName(sendOrStopBtn, "arrow-up", 16);
    }
    syncSteerUi();
  }

  function setComposerRunning(isRunning) {
    running = isRunning;
    syncSendButtonState();
  }

  function updateTurnBadge(turn, maxSteps, totalUsage, cost) {
    const turnText = $("badgeTurnText");
    if (turnText) turnText.textContent = `${pad2(turn)} / ${pad2(maxSteps)}`;
    if (goalTurnText) goalTurnText.textContent = `${pad2(turn)} / ${pad2(maxSteps)}`;

    const setText = (id, value) => {
      const el = $(id);
      if (el) el.textContent = value;
    };
    const costBadge = $("badgeCost");

    if (!totalUsage) {
      if (costBadge) costBadge.classList.add("hidden");
      setText("ttCost", "—");
      setText("ttCacheRate", "—");
      return;
    }

    const total = formatTokens(totalUsage.totalTokens);
    const input = formatTokens(totalUsage.inputTokens);
    const output = formatTokens(totalUsage.outputTokens);
    const stats = computeCacheStats(totalUsage);
    const cachedLabel = formatTokens(stats.cached);
    const newInputLabel = formatTokens(stats.newInput);
    const hasCache = stats.cached > 0;

    // Headline: compact total plus the cache hit ratio, e.g. "972k TOK · 91% cached".
    const tokensText = $("badgeTokensText");
    if (tokensText) tokensText.textContent = formatCompactTokens(totalUsage.totalTokens);
    const cacheChip = $("badgeCacheText");
    if (cacheChip) {
      cacheChip.textContent = hasCache ? `· ${stats.rate}% cached` : "";
    }

    const hasCost =
      cost &&
      typeof cost.totalUsd === "number" &&
      Number.isFinite(cost.totalUsd) &&
      totalUsage.totalTokens > 0;
    const usdLabel = hasCost ? formatUsd(cost.totalUsd) : "—";
    const jpyLabel = hasCost ? formatJpy(cost.totalJpy) : "";
    const costLabel = hasCost
      ? `${cost.knownPricing === false ? "~" : ""}${usdLabel} (${jpyLabel})`
      : "—";

    // Tooltip breakdown must stay consistent with the headline numbers.
    const cacheLine = hasCache
      ? `キャッシュヒット: ${cachedLabel} tok`
      : "キャッシュヒット: —（プロバイダ非対応）";
    const rateLine = hasCache
      ? `キャッシュ率: ${stats.rate}%（入力のうちキャッシュ提供分）`
      : "キャッシュ率: —";
    const tokensBadge = $("badgeTokens");
    if (tokensBadge) {
      tokensBadge.title = [
        `合計: ${total} tok`,
        `入力トークン合計: ${input} tok`,
        `出力トークン合計: ${output} tok`,
        cacheLine,
        rateLine,
        `実質新規入力: ${newInputLabel} tok`,
        `概算コスト: ${costLabel}`,
      ].join("\n");
    }

    if (costBadge) {
      costBadge.classList.toggle("hidden", !hasCost);
      if (hasCost) {
        setText("badgeCostText", `${cost.knownPricing === false ? "~" : ""}${usdLabel}`);
        costBadge.title = `概算コスト ${costLabel}`;
      }
    }

    setText("ttInput", `${input} tok`);
    setText("ttOutput", `${output} tok`);
    setText("ttCache", hasCache ? `${cachedLabel} tok` : "—");
    setText("ttCacheRate", hasCache ? `${stats.rate}%` : "—");
    setText("ttNewInput", `${newInputLabel} tok`);
    setText("ttCost", costLabel);
    setText("ttTotal", `${total} tok`);
  }

  function updateCircuitBadge(cs) {
    const badge = $("badgeCircuit");
    const text = $("badgeCircuitText");
    if (!badge || !text) return;
    if (!cs || cs.state === "ok") {
      badge.dataset.state = "ok";
      text.textContent = "CB OK";
    } else if (cs.state === "warning") {
      badge.dataset.state = "warning";
      text.textContent = `CB ${cs.count}/${cs.max}`;
    } else {
      badge.dataset.state = "tripped";
      text.textContent = `CB TRIPPED ${cs.count}/${cs.max}`;
    }
  }

  // =========================================================================
  // Threads
  // =========================================================================

  function beginThreadsLoad() {
    return ++threadsLoadSeq;
  }

  // Runs a deferred background refresh once every user mutation has settled.
  function maybeRunQueuedThreadsRefresh() {
    if (!threadsRefreshQueued || threadsUserOpsInFlight > 0) return;
    threadsRefreshQueued = false;
    void loadThreads();
  }

  // Marks the start of an explicit user mutation (navigate/create/delete/
  // fork). Background `loadThreads()` calls arriving while a mutation is in
  // flight are queued instead of bumping the sequence counter, so they can
  // never invalidate the mutation's own response.
  function beginThreadsUserOp() {
    threadsUserOpsInFlight += 1;
    return beginThreadsLoad();
  }

  function endThreadsUserOp() {
    threadsUserOpsInFlight = Math.max(0, threadsUserOpsInFlight - 1);
    maybeRunQueuedThreadsRefresh();
  }

  function applyThreadList(seq, data) {
    if (seq !== threadsLoadSeq) return false;
    renderThreadList(data);
    return true;
  }

  function findThreadRow(threadId) {
    if (!threadListEl || !threadId) return null;
    for (const row of threadListEl.querySelectorAll(".thread-item")) {
      if (row.dataset.threadId === threadId) return row;
    }
    return null;
  }

  // A rename event can arrive while the sidebar is still showing the old
  // title (and before loadThreads() resolves); paint it immediately so the row
  // never lags behind the header.
  function updateThreadTitleEverywhere(threadId, title) {
    const row = findThreadRow(threadId);
    const rowTitle = row && row.querySelector(".thread-title");
    if (rowTitle) rowTitle.textContent = title || "(無題)";
    if (threadId === activeThreadId && threadTitle) {
      threadTitle.textContent = title || "新しいスレッド";
      threadTitle.title = title || "";
    }
  }

  function renderThreadList(data) {
    if (!data || !Array.isArray(data.threads) || !threadListEl) return;
    threadListEl.innerHTML = "";
    if (sidebarThreadCount) {
      sidebarThreadCount.textContent = String(data.threads.length);
    }
    const nextActiveThreadId = data.activeThreadId || null;
    activeThreadId = nextActiveThreadId;

    const active =
      data.threads.find((t) => t.id === data.activeThreadId) || null;
    if (threadTitle) {
      threadTitle.textContent = active
        ? active.title || "新しいスレッド"
        : "新しいスレッド";
      threadTitle.title = active ? active.title || "" : "";
    }

    for (const t of data.threads) {
      const isActive = t.id === data.activeThreadId;
      const item = document.createElement("div");
      item.className = "thread-item";
      item.dataset.active = isActive ? "true" : "false";
      item.dataset.threadId = t.id;
      item.tabIndex = 0;
      item.setAttribute("role", "button");
      item.setAttribute("aria-current", isActive ? "true" : "false");
      item.title = t.title || "";

      const dot = document.createElement("span");
      dot.className = "thread-dot";
      dot.dataset.state =
        isActive && lastRunHadError
          ? "error"
          : isActive && runState !== "idle"
            ? "running"
            : "idle";

      const body = document.createElement("div");
      body.className = "thread-body";
      const title = document.createElement("div");
      title.className = "thread-title";
      title.textContent = t.title || "(無題)";
      const meta = document.createElement("div");
      meta.className = "thread-meta";
      meta.textContent = `${t.messageCount} MSG`;
      body.append(title, meta);

      const del = document.createElement("button");
      del.type = "button";
      del.className = "thread-delete";
      del.title = "削除";
      del.append(makeIcon("trash-2", 13));

      item.append(dot, body, del);

      const selectThread = async () => {
        if (isActive) return;
        const seq = beginThreadsUserOp();
        try {
          abortActiveRun();
          const res = await fetch(`/api/threads/${encodeURIComponent(t.id)}/select`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
          });
          if (seq !== threadsLoadSeq) return;
          if (!res.ok) {
            reportError(new Error(`HTTP ${res.status}`), "スレッド切替");
            return;
          }
          if (!applyThreadList(seq, await res.json())) return;
          await renderSession();
        } catch (err) {
          if (seq === threadsLoadSeq) reportError(err, "スレッド切替");
        } finally {
          endThreadsUserOp();
        }
      };

      item.addEventListener("click", () => void selectThread());
      item.addEventListener("keydown", (e) => {
        if (e.target !== item) return;
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          void selectThread();
        }
      });

      del.setAttribute("aria-label", "削除");
      del.addEventListener("click", async (e) => {
        e.stopPropagation();
        const seq = beginThreadsUserOp();
        try {
          // Deleting the running thread must cancel its stream so late events
          // cannot append to the replacement timeline.
          if (isActive) abortActiveRun();
          const res = await fetch(`/api/threads/${encodeURIComponent(t.id)}`, {
            method: "DELETE",
            headers: { "Content-Type": "application/json" },
          });
          if (seq !== threadsLoadSeq) return;
          if (!res.ok) {
            reportError(new Error(`HTTP ${res.status}`), "スレッド削除");
            return;
          }
          const prevActive = activeThreadId;
          if (!applyThreadList(seq, await res.json())) return;
          // Only reload the timeline when the deleted thread was active or the
          // active thread changed; deleting an inactive thread must not wipe an
          // in-progress streaming reply on the active thread.
          if (isActive || activeThreadId !== prevActive) {
            await renderSession();
          }
        } catch (err) {
          if (seq === threadsLoadSeq) reportError(err, "スレッド削除");
        } finally {
          endThreadsUserOp();
        }
      });

      threadListEl.appendChild(item);
    }
    refreshIcons(threadListEl);
  }

  async function loadThreads() {
    // A user thread navigation/create/delete owns the sidebar right now; a
    // background refresh would bump the sequence counter and make the
    // mutation's own response look stale (UI out of sync with the server's
    // active thread). Defer until the mutation settles.
    if (threadsUserOpsInFlight > 0) {
      threadsRefreshQueued = true;
      return;
    }
    const seq = beginThreadsLoad();
    try {
      const res = await fetch("/api/threads");
      if (seq !== threadsLoadSeq) return;
      if (res.ok) applyThreadList(seq, await res.json());
      else reportError(new Error(`HTTP ${res.status}`), "スレッド一覧の取得");
    } catch (err) {
      if (seq === threadsLoadSeq) reportError(err, "スレッド一覧の取得");
    }
  }

  // =========================================================================
  // Workspaces
  // =========================================================================

  function renderWorkspaceSnapshot(snap) {
    if (!snap) return;
    workspaceSnapshot = snap;
    if (snap.applyMode) renderApplyMode(snap.applyMode);
    const shadow = snap.shadow || { enabled: false };
    if (sidebarWorkspaceName) {
      sidebarWorkspaceName.textContent = snap.currentName || "workspace";
    }
    if (sidebarWsFooterName) {
      sidebarWsFooterName.textContent = snap.currentName || "workspace";
    }
    if (workspaceTriggerName) {
      workspaceTriggerName.textContent = snap.currentName || "workspace";
    }
    if (shadow.enabled) {
      if (workspaceTriggerBtn) {
        workspaceTriggerBtn.title = `Source (本番): ${shadow.sourcePath}\nStaging: ${shadow.stagingPath}`;
      }
      if (wsCurrentPathLabel) {
        wsCurrentPathLabel.textContent = `staging: ${shadow.stagingPath}`;
        wsCurrentPathLabel.title = `Source: ${shadow.sourcePath}\nStaging: ${shadow.stagingPath}`;
      }
    } else {
      if (workspaceTriggerBtn) {
        workspaceTriggerBtn.title = `作業ディレクトリ: ${snap.currentPath}`;
      }
      if (wsCurrentPathLabel) {
        wsCurrentPathLabel.textContent = snap.currentPath;
        wsCurrentPathLabel.title = snap.currentPath;
      }
    }

    if (!wsProjectList) return;
    wsProjectList.innerHTML = "";
    for (const p of snap.projects || []) {
      const isCurrent = p.path === snap.currentPath;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "ws-menu-item";
      btn.dataset.active = isCurrent ? "true" : "false";

      const left = document.createElement("span");
      left.style.display = "flex";
      left.style.alignItems = "center";
      left.style.gap = "8px";
      left.style.minWidth = "0";
      left.append(makeIcon(p.isDefault ? "home" : "folder", 13));
      const nameEl = document.createElement("span");
      nameEl.style.overflow = "hidden";
      nameEl.style.textOverflow = "ellipsis";
      nameEl.style.whiteSpace = "nowrap";
      nameEl.textContent = p.name;
      left.append(nameEl);
      btn.append(left);
      if (isCurrent) btn.append(makeIcon("check", 13));

      btn.addEventListener("click", async () => {
        const seq = ++workspaceLoadSeq;
        try {
          const res = await fetch("/api/workspaces/select", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: p.path }),
          });
          if (seq !== workspaceLoadSeq) return;
          if (!res.ok) {
            reportError(new Error(`HTTP ${res.status}`), "ワークスペース切替");
            return;
          }
          workspaceLoadSeq += 1;
          renderWorkspaceSnapshot(await res.json());
          if (workspaceMenu) workspaceMenu.classList.add("hidden");
          void loadWorkspaceChanges();
          void loadMemory();
        } catch (err) {
          if (seq === workspaceLoadSeq) reportError(err, "ワークスペース切替");
        }
      });
      wsProjectList.appendChild(btn);
    }
    refreshIcons(wsProjectList);
  }

  async function loadWorkspaces() {
    const seq = ++workspaceLoadSeq;
    try {
      const res = await fetch("/api/workspaces");
      if (seq !== workspaceLoadSeq) return;
      if (res.ok) renderWorkspaceSnapshot(await res.json());
      else reportError(new Error(`HTTP ${res.status}`), "ワークスペース一覧の取得");
    } catch (err) {
      if (seq === workspaceLoadSeq) reportError(err, "ワークスペース一覧の取得");
    }
  }

  function openWorkspaceModal(mode) {
    if (!workspaceModal) return;
    workspaceModalReturnFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    wsModalMode = mode;
    if (wsModalError) wsModalError.classList.add("hidden");
    if (workspaceMenu) workspaceMenu.classList.add("hidden");
    if (!wsModalInput) return;
    wsModalInput.value = "";

    if (mode === "create") {
      if (wsModalTitle) wsModalTitle.textContent = "新規プロジェクト";
      const base =
        (workspaceSnapshot && workspaceSnapshot.defaultRoot) || "~/workspace";
      if (wsModalDesc) {
        wsModalDesc.textContent = `${base} 配下に新しいプロジェクトフォルダを作成し、作業対象へ切り替えます。`;
      }
      wsModalInput.placeholder = "例: my-next-app";
      if (wsModalSubmitBtn) wsModalSubmitBtn.textContent = "作成して切替";
    } else {
      if (wsModalTitle) wsModalTitle.textContent = "ローカルフォルダを開く";
      if (wsModalDesc) {
        wsModalDesc.textContent = "作業対象にするローカルディレクトリの絶対パスを入力してください。";
      }
      wsModalInput.placeholder = "例: C:\\Users\\user\\Desktop\\my-project";
      wsModalInput.value = workspaceSnapshot
        ? ((workspaceSnapshot.shadow &&
            workspaceSnapshot.shadow.enabled &&
            workspaceSnapshot.shadow.sourcePath) ||
            workspaceSnapshot.currentPath ||
            "")
        : "";
      if (wsModalSubmitBtn) wsModalSubmitBtn.textContent = "このフォルダを開く";
    }

    workspaceModal.classList.remove("hidden");
    wsModalInput.focus();
  }

  function closeWorkspaceModal() {
    if (!workspaceModal || workspaceModal.classList.contains("hidden")) return;
    workspaceModal.classList.add("hidden");
    let el = workspaceModalReturnFocus;
    workspaceModalReturnFocus = null;
    // The opener may have been inside the now-hidden workspace menu.
    if (!el || !document.contains(el) || el.getClientRects().length === 0) {
      el = workspaceTriggerBtn;
    }
    if (el && typeof el.focus === "function") el.focus();
  }

  async function submitWorkspaceModal() {
    if (!wsModalInput || workspaceModalBusy) return;
    if (wsModalError) wsModalError.classList.add("hidden");
    const val = wsModalInput.value.trim();
    if (!val) {
      if (wsModalError) {
        wsModalError.textContent =
          wsModalMode === "create"
            ? "プロジェクト名を入力してください。"
            : "ディレクトリのパスを入力してください。";
        wsModalError.classList.remove("hidden");
      }
      wsModalInput.focus();
      return;
    }
    const url =
      wsModalMode === "create" ? "/api/workspaces/create" : "/api/workspaces/select";
    const payload = wsModalMode === "create" ? { name: val } : { path: val };

    workspaceModalBusy = true;
    if (wsModalSubmitBtn) wsModalSubmitBtn.disabled = true;
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        if (wsModalError) {
          wsModalError.textContent = await res.text();
          wsModalError.classList.remove("hidden");
        }
        return;
      }
      workspaceLoadSeq += 1;
      renderWorkspaceSnapshot(await res.json());
      closeWorkspaceModal();
      void loadWorkspaceChanges();
      void loadMemory();
    } catch (err) {
      reportError(err, "ワークスペースの切替");
    } finally {
      workspaceModalBusy = false;
      if (wsModalSubmitBtn) wsModalSubmitBtn.disabled = false;
    }
  }

  // =========================================================================
  // Inspector: scratchpad + changed files
  // =========================================================================

  function renderScratchpad(content, updatedAt) {
    if (!scratchpadContent) return;
    if (!content || !content.trim()) {
      const empty = document.createElement("div");
      empty.className = "scratch-empty";
      empty.append(document.createTextNode("エージェントが "));
      const code = document.createElement("code");
      code.textContent = "update_scratchpad";
      empty.append(code, document.createTextNode(" で記録した作業メモ・計画・進捗がここに表示されます。"));
      scratchpadContent.replaceChildren(empty);
      if (scratchpadTime) scratchpadTime.textContent = "未記録";
      return;
    }
    renderMarkdownInto(scratchpadContent, content);
    if (scratchpadTime) {
      scratchpadTime.textContent = updatedAt ? formatTime(updatedAt) : "更新済み";
    }
  }

  function splitFilePath(fullPath) {
    const normalized = String(fullPath || "").replace(/\\/g, "/");
    const idx = normalized.lastIndexOf("/");
    if (idx === -1) return { dir: "", name: normalized };
    return { dir: normalized.slice(0, idx + 1), name: normalized.slice(idx + 1) };
  }

  function statusLabel(status) {
    if (status === "added") return "ADDED";
    if (status === "deleted") return "DELETED";
    return "MODIFIED";
  }

  function diffLineClass(line) {
    if (line.startsWith("+++") || line.startsWith("---")) return "diff-meta";
    if (line.startsWith("@@")) return "diff-hunk";
    if (line.startsWith("+")) return "diff-add";
    if (line.startsWith("-")) return "diff-del";
    return "diff-ctx";
  }

  // Renders a unified diff as text nodes only (never innerHTML), so the
  // fail-closed DOMPurify policy holds even for untrusted file content. Lines
  // are built into a detached DocumentFragment to keep the append cheap.
  function renderDiffInto(pre, diff) {
    const frag = document.createDocumentFragment();
    const lines = String(diff || "").split("\n");
    // A trailing newline is not a blank source line; dropping it avoids a
    // phantom empty row. The spans are block-level, so no "\n" text nodes are
    // needed (they used to double-space the diff).
    if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
    for (const line of lines) {
      const span = document.createElement("span");
      span.className = `diff-line ${diffLineClass(line)}`;
      span.textContent = line.length ? line : " ";
      frag.appendChild(span);
    }
    pre.replaceChildren(frag);
  }

  function renderApplyMode(mode) {
    currentApplyMode = mode === "auto" ? "auto" : "approval";
    if (applyModeToggle) {
      applyModeToggle.dataset.mode = currentApplyMode;
      applyModeToggle.textContent =
        currentApplyMode === "auto" ? "AUTO APPLY" : "APPROVAL";
      applyModeToggle.title =
        currentApplyMode === "auto"
          ? "自動適用モード: ターン終了時に本番(Source)へ反映。クリックで承認モードへ"
          : "承認モード: 変更は保留。Accept/Reject で反映。クリックで自動適用へ";
    }
    if (sidebarModeText) {
      sidebarModeText.textContent = currentApplyMode === "auto" ? "AUTO" : "APPROVAL";
    }
    const sel = $("applyMode");
    if (sel) sel.value = currentApplyMode;
  }

  async function setApplyMode(mode) {
    try {
      const res = await fetch("/api/workspace/apply-mode", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mode }),
      });
      if (!res.ok) {
        // A silent failure here strands the toggle in the wrong visual state;
        // surface it so the user knows the server kept the old mode.
        showToast(await readResponseError(res), "error");
        return;
      }
      const body = await res.json();
      renderApplyMode((body && body.applyMode) || mode);
    } catch (err) {
      reportError(err, "適用モードの切替");
    }
  }

  /** Maps each previewed staged change path -> SHA-256 content digest. */
  const latestWorkspaceChangeDigests = new Map();

  function renderWorkspaceChanges(payload) {
    if (payload && payload.applyMode) renderApplyMode(payload.applyMode);
    const changes = payload && Array.isArray(payload.changes) ? payload.changes : [];
    latestWorkspaceChangeDigests.clear();
    for (const ch of changes) {
      if (ch && typeof ch.path === "string" && typeof ch.digest === "string" && ch.digest) {
        latestWorkspaceChangeDigests.set(ch.path, ch.digest);
      }
    }
    if (fileCountBadge) {
      fileCountBadge.textContent = String(changes.length);
      fileCountBadge.dataset.count = String(changes.length);
    }
    if (!filesEmpty || !filesList) return;

    const shadowEnabled =
      payload && payload.shadow ? Boolean(payload.shadow.enabled) : false;
    if (changes.length === 0) {
      filesEmpty.classList.remove("hidden");
      filesEmpty.textContent = shadowEnabled
        ? "保留中の変更はありません。"
        : "シャドウワークスペースが選択されていません。ローカルフォルダを開くと保留変更を表示します。";
      filesList.innerHTML = "";
      return;
    }
    filesEmpty.classList.add("hidden");
    filesList.innerHTML = "";

    // Hidden diff bodies are rendered lazily on first expand so a large change
    // set does not build thousands of spans up front.
    const diffFragmentFor = (pre, diff, binary) => {
      let rendered = false;
      return () => {
        if (rendered) return;
        rendered = true;
        if (binary) pre.textContent = "(binary file — diff not shown)";
        else renderDiffInto(pre, diff || "(no textual diff)");
      };
    };

    for (const ch of changes) {
      const { dir, name } = splitFilePath(ch.path);
      const card = document.createElement("div");
      card.className = "change-card";
      card.dataset.status = ch.status;
      card.dataset.open = "false";
      if (ch.conflict) card.dataset.conflict = "true";

      const top = document.createElement("div");
      top.className = "change-top";

      const head = document.createElement("button");
      head.type = "button";
      head.className = "change-head";

      const info = document.createElement("div");
      info.className = "change-info";
      const nameEl = document.createElement("div");
      nameEl.className = "file-name";
      nameEl.textContent = name;
      nameEl.title = ch.path;
      info.append(nameEl);
      if (dir) {
        const dirEl = document.createElement("div");
        dirEl.className = "file-dir";
        dirEl.textContent = dir;
        info.append(dirEl);
      }
      if (ch.conflict) {
        const warn = document.createElement("span");
        warn.className = "change-conflict";
        warn.textContent = "CONFLICT";
        warn.title = "Source が同期後に外部変更されています";
        info.append(warn);
      }

      const badge = document.createElement("span");
      badge.className = "file-badge";
      badge.dataset.action = ch.status;
      badge.textContent = statusLabel(ch.status);
      head.append(info, badge);

      const actions = document.createElement("div");
      actions.className = "change-actions";
      const acceptBtn = document.createElement("button");
      acceptBtn.type = "button";
      acceptBtn.className = "mini-btn accept";
      acceptBtn.textContent = "Accept";
      acceptBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        void actOnChange("accept", [ch.path]);
      });
      const rejectBtn = document.createElement("button");
      rejectBtn.type = "button";
      rejectBtn.className = "mini-btn reject";
      rejectBtn.textContent = "Reject";
      rejectBtn.addEventListener("click", (e) => {
        e.stopPropagation();
        void actOnChange("reject", [ch.path]);
      });
      actions.append(acceptBtn, rejectBtn);

      top.append(head, actions);
      card.append(top);

      const pre = document.createElement("pre");
      pre.className = "diff-view hidden";
      const ensureDiff = diffFragmentFor(pre, ch.diff, ch.binary);
      card.append(pre);

      head.addEventListener("click", () => {
        const willOpen = card.dataset.open !== "true";
        card.dataset.open = String(willOpen);
        if (willOpen) ensureDiff();
        pre.classList.toggle("hidden", !willOpen);
      });

      filesList.appendChild(card);
    }
    refreshIcons(filesList);
  }

  async function actOnChange(action, paths) {
    try {
      const payload = paths ? { paths } : {};
      if (action === "accept") {
        const targetPaths = paths
          ? paths
          : Array.from(latestWorkspaceChangeDigests.keys());
        if (targetPaths.length > 0) {
          const expectedDigests = {};
          for (const p of targetPaths) {
            const digest = latestWorkspaceChangeDigests.get(p);
            if (digest) expectedDigests[p] = digest;
          }
          payload.expectedDigests = expectedDigests;
        }
      }
      const res = await fetch(`/api/workspace/${action}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        reportError(new Error(await readResponseError(res)), "変更の反映");
        return;
      }
      const body = await res.json();
      // Accept/Reject is authoritative: drop any refresh that was already in
      // flight so it cannot repaint the pre-action list.
      workspaceChangesSeq += 1;
      renderWorkspaceChanges({
        shadow: { enabled: true },
        applyMode: currentApplyMode,
        changes: body.changes || [],
      });
    } catch (err) {
      reportError(err, "変更の反映");
    }
  }

  function renderCheckpoints(payload) {
    const items = Array.isArray(payload)
      ? payload
      : payload && Array.isArray(payload.checkpoints)
        ? payload.checkpoints
        : [];
    if (!checkpointsList || !checkpointsEmpty) return;

    checkpointsList.textContent = "";
    checkpointsEmpty.classList.toggle("hidden", items.length > 0);

    for (const cp of items) {
      const row = document.createElement("div");
      row.className = "checkpoint-row";
      row.dataset.id = String(cp.id || "");

      const info = document.createElement("div");
      info.className = "checkpoint-info";

      const label = document.createElement("span");
      label.className = "checkpoint-label";
      label.textContent = cp.label || `Turn ${pad2(cp.turn || 0)}`;
      label.title = label.textContent;

      const meta = document.createElement("span");
      meta.className = "checkpoint-meta";
      const fileList = Array.isArray(cp.files) ? cp.files : [];
      const fileCount = fileList.length || Number(cp.files || 0);
      meta.textContent = [
        fileCount ? `${fileCount} files` : "",
        cp.createdAt ? formatTime(cp.createdAt) : "",
      ].filter(Boolean).join(" · ");
      if (fileList.length > 0) meta.title = fileList.join("\n");

      const rollback = document.createElement("button");
      rollback.type = "button";
      rollback.className = "mini-btn checkpoint-rollback";
      rollback.textContent = "Rollback";
      rollback.title = "このチェックポイントの直前状態へワークスペースを戻す";
      rollback.addEventListener("click", () => {
        void rollbackToCheckpoint(cp.id, label.textContent);
      });

      info.append(label, meta);
      row.append(info, rollback);
      checkpointsList.appendChild(row);
    }
  }

  async function loadCheckpoints() {
    const seq = ++checkpointsSeq;
    try {
      const res = await fetch("/api/checkpoints");
      if (seq !== checkpointsSeq) return;
      if (!res.ok) {
        reportError(new Error(`HTTP ${res.status}`), "チェックポイントの取得");
        return;
      }
      const body = await res.json();
      // Re-check AFTER the await: a newer load may have started while the
      // body was being parsed.
      if (seq !== checkpointsSeq) return;
      renderCheckpoints(body);
    } catch (err) {
      if (seq === checkpointsSeq) reportError(err, "チェックポイントの取得");
    }
  }

  async function rollbackToCheckpoint(id, label) {
    if (!id || !window.confirm(`「${label}」の直前状態へロールバックしますか？\n以降のファイル変更は元に戻ります。`)) {
      return;
    }
    try {
      const res = await fetch(`/api/checkpoints/${encodeURIComponent(id)}/rollback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
      });
      if (!res.ok) {
        let msg = await res.text();
        try {
          const parsed = JSON.parse(msg);
          if (parsed && parsed.error) msg = parsed.error;
        } catch {
          // keep raw text
        }
        reportError(new Error(msg), "ロールバック");
        return;
      }
      const body = await res.json().catch(() => ({}));
      if (body.checkpoints) renderCheckpoints(body);
      else await loadCheckpoints();
      await loadWorkspaceChanges();
      const syncInfo = body.sourceSync;
      if (syncInfo && syncInfo.mode === "error") {
        reportError(
          new Error(syncInfo.error || "Source 側への同期に失敗しました"),
          "ロールバックの Source 同期",
        );
      } else if (syncInfo && Array.isArray(syncInfo.conflicts) && syncInfo.conflicts.length > 0) {
        const syncedCount = Array.isArray(syncInfo.synced) ? syncInfo.synced.length : 0;
        const sentinel = syncInfo.conflicts.find((c) => c && c.path === ".");
        if (sentinel) {
          showToast(
            `チェックポイントへロールバックしました（Source 同期スキップ: ${sentinel.reason || "ディレクトリ不在"}）`,
          );
        } else {
          showToast(
            `ロールバック完了（Source 反映 ${syncedCount} 件 / 外部変更の競合 ${syncInfo.conflicts.length} 件は PENDING CHANGES に保留）`,
          );
        }
      } else if (syncInfo && syncInfo.mode === "synced" && Array.isArray(syncInfo.synced) && syncInfo.synced.length > 0) {
        showToast(
          `チェックポイントへロールバックしました（Source 側 ${syncInfo.synced.length} 件にも反映）`,
        );
      } else if (syncInfo && syncInfo.mode === "skipped_approval_mode") {
        showToast(
          "チェックポイントへロールバックしました（承認モードのため Source への反映は PENDING CHANGES から実行してください）",
        );
      } else {
        showToast("チェックポイントへロールバックしました");
      }
    } catch (err) {
      reportError(err, "ロールバック");
    }
  }

  async function loadWorkspaceChanges() {
    const seq = ++workspaceChangesSeq;
    try {
      const res = await fetch("/api/workspace/changes");
      if (seq !== workspaceChangesSeq) return;
      if (!res.ok) {
        reportError(new Error(`HTTP ${res.status}`), "保留変更の取得");
        return;
      }
      const body = await res.json();
      // Re-check AFTER the await: a newer refresh may have started while the
      // body was being parsed; a stale paint would flash old diffs.
      if (seq !== workspaceChangesSeq) return;
      renderWorkspaceChanges(body);
      void loadCheckpoints();
    } catch (err) {
      if (seq === workspaceChangesSeq) reportError(err, "保留変更の取得");
    }
  }

  // Coalesce refreshes that arrive while tools are still writing.
  function scheduleChangesRefresh() {
    if (changesRefreshTimer) return;
    changesRefreshTimer = setTimeout(() => {
      changesRefreshTimer = null;
      void loadWorkspaceChanges();
    }, 400);
  }

  // =========================================================================
  // Inline tool rows + reference grouping
  // =========================================================================

  function formatArgsPreview(rawArgs) {
    if (!rawArgs) return "";
    try {
      const obj = typeof rawArgs === "string" ? JSON.parse(rawArgs) : rawArgs;
      if (obj && typeof obj === "object") {
        if (typeof obj.command === "string") return obj.command;
        if (typeof obj.task === "string") return obj.task;
        if (typeof obj.path === "string") return obj.path;
        if (Array.isArray(obj.paths)) return obj.paths.join(", ");
        if (typeof obj.pattern === "string") return obj.pattern;
        if (typeof obj.query === "string") return obj.query;
        if (typeof obj.content === "string") return obj.content.slice(0, 60);
      }
      return JSON.stringify(obj);
    } catch {
      return String(rawArgs);
    }
  }

  function prettyJson(raw) {
    if (!raw) return "{}";
    try {
      const parsed = typeof raw === "string" ? JSON.parse(raw) : raw;
      return JSON.stringify(parsed, null, 2);
    } catch {
      return String(raw);
    }
  }

  function buildToolRow(name, args) {
    const row = document.createElement("div");
    row.className = "tool-row";
    row.dataset.state = "running";
    row.dataset.open = "false";

    // A <button> cannot legally contain the args/out <button>s. Use a div with
    // button semantics so both the row toggle and the section toggles work.
    const head = document.createElement("div");
    head.className = "tool-row-head";
    head.setAttribute("role", "button");
    head.tabIndex = 0;
    head.setAttribute("aria-expanded", "false");

    const dot = document.createElement("span");
    dot.className = "tool-ico";

    const nameEl = document.createElement("span");
    nameEl.className = "tool-name";
    nameEl.textContent = name;

    const argEl = document.createElement("span");
    argEl.className = "tool-arg";
    argEl.textContent = formatArgsPreview(args);

    const durEl = document.createElement("span");
    durEl.className = "tool-dur";
    durEl.textContent = "実行中…";

    const toggles = document.createElement("span");
    toggles.className = "tool-toggles";
    const argsToggle = document.createElement("button");
    argsToggle.type = "button";
    argsToggle.className = "tool-toggle";
    argsToggle.textContent = "args";
    argsToggle.dataset.active = "false";
    const outToggle = document.createElement("button");
    outToggle.type = "button";
    outToggle.className = "tool-toggle";
    outToggle.textContent = "out";
    outToggle.dataset.active = "false";
    toggles.append(argsToggle, outToggle);

    head.append(dot, nameEl, argEl, durEl, toggles);

    const detail = document.createElement("div");
    detail.className = "tool-row-detail";

    const argsSec = document.createElement("div");
    argsSec.className = "tool-sec tool-sec-args";
    const argsLabel = document.createElement("span");
    argsLabel.className = "tool-sec-label";
    argsLabel.textContent = "Arguments";
    const argsPre = document.createElement("pre");
    argsPre.className = "tool-pre";
    argsPre.textContent = prettyJson(args);
    argsSec.append(argsLabel, argsPre);

    const outSec = document.createElement("div");
    outSec.className = "tool-sec tool-sec-out";
    const outHead = document.createElement("div");
    outHead.className = "tool-sec-head";
    const outLabel = document.createElement("span");
    outLabel.className = "tool-sec-label";
    outLabel.textContent = "Output";
    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "tool-copy";
    copyBtn.textContent = "COPY";
    outHead.append(outLabel, copyBtn);
    const outPre = document.createElement("pre");
    outPre.className = "tool-pre tool-out";
    outPre.textContent = "（待機中…）";
    outSec.append(outHead, outPre);

    copyBtn.addEventListener("click", async (e) => {
      e.stopPropagation();
      try {
        await navigator.clipboard.writeText(outPre.textContent || "");
        flashButton(copyBtn, "COPIED", "COPY", 1200);
      } catch {
        flashButton(copyBtn, "ERR", "COPY", 1200);
      }
    });

    detail.append(argsSec, outSec);
    row.append(head, detail);

    const setOpen = (open) => {
      row.dataset.open = String(open);
      head.setAttribute("aria-expanded", String(open));
    };
    const toggleOpen = () => setOpen(row.dataset.open !== "true");
    head.addEventListener("click", toggleOpen);
    head.addEventListener("keydown", (e) => {
      // Let the nested args/out buttons handle their own keyboard activation.
      if (e.target !== head) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggleOpen();
      }
    });
    const setSection = (section) => {
      detail.dataset.section = section;
      setOpen(true);
      argsToggle.dataset.active = String(section === "args");
      outToggle.dataset.active = String(section === "out");
    };
    argsToggle.addEventListener("click", (e) => {
      e.stopPropagation();
      setSection("args");
    });
    outToggle.addEventListener("click", (e) => {
      e.stopPropagation();
      setSection("out");
    });

    const ref = {
      el: row,
      outPre,
      group: null,
      setOk(ok) {
        row.dataset.state = ok ? "ok" : "error";
      },
      setDuration(ms) {
        durEl.textContent = typeof ms === "number" ? `${ms}ms` : "";
      },
      setDurationLabel(label) {
        durEl.textContent = label;
      },
      setOutput(text) {
        outPre.textContent = text || "(no output)";
      },
      setOpen,
    };
    return ref;
  }

  // =========================================================================
  // Agent turn: flat vertical stack (no outer box)
  // =========================================================================

  function buildAgentTurn() {
    const turnEl = document.createElement("div");
    turnEl.className = "turn";

    const metaRow = document.createElement("div");
    metaRow.className = "turn-meta";
    const roleEl = document.createElement("span");
    roleEl.className = "turn-role";
    roleEl.textContent = "AGENT";
    const timeEl = document.createElement("span");
    timeEl.className = "turn-time";
    timeEl.textContent = formatTime(new Date().toISOString());
    metaRow.append(roleEl, timeEl);
    turnEl.appendChild(metaRow);

    const turn = {
      el: turnEl,
      activeText: null,
      refGroup: null,
      pendingRefs: new Set(),
      toolRefsById: new Map(),
      lastAnonymousToolRef: null,
      activeThinking: null,
      hasError: false,
      renderTimer: null,
      lastRenderAt: 0,

      // ---- text segments ------------------------------------------------

      ensureText() {
        if (!this.activeText) {
          const el = document.createElement("div");
          el.className = "agent-text md";
          this.el.appendChild(el);
          this.activeText = { el, raw: "" };
        }
        return this.activeText;
      },

      appendDelta(delta) {
        this.closeRefGroup();
        const t = this.ensureText();
        t.raw += delta;
        // Throttle the expensive markdown re-render to ~80ms so a fast stream
        // cannot trigger O(N^2) work (or clear the user's text selection).
        const now = performance.now();
        const elapsed = now - this.lastRenderAt;
        if (elapsed >= 80) {
          this.lastRenderAt = now;
          if (this.renderTimer) {
            clearTimeout(this.renderTimer);
            this.renderTimer = null;
          }
          this.renderText();
          scrollToBottom();
        } else if (!this.renderTimer) {
          this.renderTimer = setTimeout(() => {
            this.renderTimer = null;
            this.lastRenderAt = performance.now();
            this.renderText();
            scrollToBottom();
          }, 80 - elapsed);
        }
      },

      renderText() {
        if (!this.activeText) return;
        const visible = stripToolUseTags(this.activeText.raw);
        if (!visible) {
          this.activeText.el.classList.add("hidden");
        } else {
          this.activeText.el.classList.remove("hidden");
          renderMarkdownInto(this.activeText.el, visible, { decorate: false });
        }
      },

      finalizeText() {
        if (this.renderTimer) {
          clearTimeout(this.renderTimer);
          this.renderTimer = null;
        }
        if (this.activeText) {
          this.renderText();
          decorateCodeBlocks(this.activeText.el);
          this.activeText = null;
        }
      },

      addTextBlock(text) {
        this.finalizeText();
        this.closeRefGroup();
        const visible = stripToolUseTags(text);
        if (!visible) return;
        const el = document.createElement("div");
        el.className = "agent-text md";
        renderMarkdownInto(el, visible);
        this.el.appendChild(el);
      },

      // ---- reference tool grouping -------------------------------------

      closeRefGroup() {
        const g = this.refGroup;
        if (!g) return;
        this.refGroup = null;
        if (g.count <= 1) {
          const only = g.list.firstElementChild;
          if (only) this.el.insertBefore(only, g.el);
          g.el.remove();
          if (only && g.rows[0]) g.rows[0].group = null;
          return;
        }
        g.dur.textContent = `${g.ms}ms`;
      },

      startTool(id, name, args) {
        this.finalizeText();
        const ref = buildToolRow(name, args);
        this.pendingRefs.add(ref);
        if (id) this.toolRefsById.set(id, ref);
        else this.lastAnonymousToolRef = ref;
        if (REFERENCE_TOOLS.has(name)) {
          let g = this.refGroup;
          if (!g) {
            const el = document.createElement("div");
            el.className = "ref-group";
            el.dataset.open = "false";
            const head = document.createElement("button");
            head.type = "button";
            head.className = "ref-group-head";
            const chev = document.createElement("span");
            chev.className = "ref-chevron";
            chev.append(makeIcon("chevron-right", 13));
            const label = document.createElement("span");
            label.className = "ref-label";
            label.textContent = "ファイル・検索を実行中…";
            const dur = document.createElement("span");
            dur.className = "ref-dur";
            head.append(chev, label, dur);
            const list = document.createElement("div");
            list.className = "ref-list collapsed";
            el.append(head, list);
            head.addEventListener("click", () => {
              el.dataset.open = el.dataset.open === "true" ? "false" : "true";
              list.classList.toggle("collapsed");
            });
            this.el.appendChild(el);
            g = { el, label, dur, list, count: 0, ms: 0, rows: [] };
            this.refGroup = g;
          }
          ref.group = g;
          g.rows.push(ref);
          g.count += 1;
          g.label.textContent = `${g.count}件のファイル・検索を実行 (${g.ms}ms)`;
          g.list.appendChild(ref.el);
        } else {
          this.closeRefGroup();
          this.el.appendChild(ref.el);
        }
      },

      completeTool(ev) {
        let ref = ev.id ? this.toolRefsById.get(ev.id) : this.lastAnonymousToolRef;
        if (!ref) {
          // No matching start event (e.g. replayed or lost tool-start): build a
          // row and attach it, otherwise completing it mutates a detached node.
          ref = buildToolRow(ev.name, "");
          this.el.appendChild(ref.el);
        }
        if (ev.id) this.toolRefsById.delete(ev.id);
        else this.lastAnonymousToolRef = null;
        this.pendingRefs.delete(ref);

        const isOk =
          ev.ok !== undefined ? Boolean(ev.ok) : !String(ev.output || "").startsWith("ERROR:");
        ref.setOutput(ev.output);
        ref.setOk(isOk);
        ref.setDuration(ev.durationMs);
        if (!isOk) {
          ref.setOpen(true);
          this.hasError = true;
        }

        if (ref.group) {
          ref.group.ms += typeof ev.durationMs === "number" ? ev.durationMs : 0;
          ref.group.label.textContent = `${ref.group.count}件のファイル・検索を実行 (${ref.group.ms}ms)`;
        }
        scrollToBottom();
      },

      // ---- compaction ---------------------------------------------------

      addCompaction(ev) {
        this.finalizeText();
        this.closeRefGroup();
        const details = document.createElement("details");
        details.className = "compaction";

        const summary = document.createElement("summary");
        const ruleL = document.createElement("span");
        ruleL.className = "compaction-rule";
        const text = document.createElement("span");
        text.className = "compaction-text";
        text.textContent = `コンテキスト圧縮 (${formatTokens(ev.beforeTokens)} → ${formatTokens(ev.afterTokens)} tok)`;
        const toggle = document.createElement("span");
        toggle.className = "compaction-toggle";
        const whenClosed = document.createElement("span");
        whenClosed.className = "when-closed";
        whenClosed.textContent = "[要約を見る]";
        const whenOpen = document.createElement("span");
        whenOpen.className = "when-open";
        whenOpen.textContent = "[閉じる]";
        toggle.append(whenClosed, whenOpen);
        const ruleR = document.createElement("span");
        ruleR.className = "compaction-rule";

        summary.append(ruleL, text, toggle, ruleR);

        const body = document.createElement("div");
        body.className = "compaction-body md";
        renderMarkdownInto(body, ev.summary || "（要約なし）");

        details.append(summary, body);
        this.el.appendChild(details);
        scrollToBottom();
      },

      // ---- thinking indicator ------------------------------------------

      startThinking() {
        if (this.activeThinking) return;
        const root = document.createElement("div");
        root.className = "thinking is-thinking spinner-active";
        root.dataset.active = "true";
        root.dataset.hasLog = "false";

        const head = document.createElement("button");
        head.type = "button";
        head.className = "thinking-head";
        const orb = document.createElement("span");
        orb.className = "thinking-orb";
        orb.append(document.createElement("span"), document.createElement("span"));
        const label = document.createElement("span");
        label.className = "thinking-label";
        label.textContent = "Thinking";
        const time = document.createElement("span");
        time.className = "thinking-time";
        time.textContent = "0.0s";
        head.append(orb, label, time);

        const log = document.createElement("div");
        log.className = "thinking-log hidden";

        root.append(head, log);
        this.el.appendChild(root);
        scrollToBottom();

        const started = performance.now();
        root.dataset.started = String(started);
        const interval = setInterval(() => {
          time.textContent = `${((performance.now() - started) / 1000).toFixed(1)}s`;
        }, 100);
        root._ccTimer = interval;

        const thinking = {
          root,
          label,
          time,
          log,
          reasoning: "",
          started,
          interval,
          logNeedsSync: false,
        };

        head.addEventListener("click", () => {
          if (root.dataset.hasLog !== "true") return;
          const willOpen = log.classList.contains("hidden");
          if (willOpen) {
            // Reasoning is buffered while the log is collapsed; flush it once
            // on expand instead of reassigning textContent per streamed delta.
            if (thinking.logNeedsSync) {
              log.textContent = thinking.reasoning;
              thinking.logNeedsSync = false;
            }
            log.classList.remove("hidden");
          } else {
            log.classList.add("hidden");
          }
        });

        this.activeThinking = thinking;
      },

      addReasoning(delta) {
        if (!this.activeThinking) this.startThinking();
        const t = this.activeThinking;
        const chunk = String(delta || "");
        if (!chunk) return;
        t.reasoning += chunk;
        t.root.dataset.hasLog = "true";
        // Only append while the log is visible; a collapsed log keeps growing
        // the buffer and is synced on expand.
        if (!t.log.classList.contains("hidden")) {
          t.log.appendChild(document.createTextNode(chunk));
        } else {
          t.logNeedsSync = true;
        }
      },

      stopThinking() {
        const t = this.activeThinking;
        if (!t) return;
        this.activeThinking = null;
        clearInterval(t.interval);
        if (t.root._ccTimer) {
          clearInterval(t.root._ccTimer);
          t.root._ccTimer = null;
        }
        t.root.classList.remove("is-thinking", "spinner-active");
        const sec = (performance.now() - t.started) / 1000;
        const hadReasoning = t.reasoning.trim().length > 0;

        if (hadReasoning) {
          // Flush any buffered reasoning once if the log was never expanded, so
          // the post-run "Thought for …" click still shows the full transcript.
          if (t.logNeedsSync) {
            t.log.textContent = t.reasoning;
            t.logNeedsSync = false;
          }
          t.root.dataset.active = "false";
          t.root.dataset.hasLog = "true";
          t.label.textContent = `Thought for ${sec.toFixed(1)}s`;
          t.time.textContent = "";
        } else if (sec < 0.4) {
          t.root.remove();
        } else {
          t.root.classList.add("leaving");
          setTimeout(() => t.root.remove(), 220);
        }
      },

      // ---- notices ------------------------------------------------------

      appendAlert(text, isError) {
        this.finalizeText();
        const box = document.createElement("div");
        box.className = isError ? "notice error" : "notice";
        box.textContent = text;
        this.el.appendChild(box);
        if (isError) this.hasError = true;
        scrollToBottom();
      },

      finish() {
        this.stopThinking();
        this.finalizeText();
        for (const ref of this.pendingRefs) {
          ref.setOk(false);
          ref.setDurationLabel("中断");
          if (ref.outPre.textContent === "（待機中…）") {
            ref.setOutput("(中断されました)");
          }
        }
        this.pendingRefs.clear();
        this.toolRefsById.clear();
        this.lastAnonymousToolRef = null;
        this.closeRefGroup();
      },
    };

    return turn;
  }

  function createAgentTurnBlock() {
    hideEmptyState();
    currentTurn = buildAgentTurn();
    timelineInner.appendChild(currentTurn.el);
    return currentTurn;
  }

  function ensureCurrentTurn() {
    return currentTurn || createAgentTurnBlock();
  }

  function finalizeCurrentTurn() {
    if (!currentTurn) return;
    currentTurn.finish();
    currentTurn = null;
  }

  // GOAL / MEMORY system: two-way editing against /api/threads/:id/goal and
  // /api/memory. Everything renders via textContent (DOMPurify fail-closed).
  // Agent updates arrive live as SSE goal-update / memory-update events.
  function setIfNotFocused(el, value) {
    if (el && document.activeElement !== el) el.value = value;
  }

  function emptyGoalState() {
    return {
      goal: "",
      status: "idle",
      autoContinue: false,
      maxAutoContinues: 3,
      verificationContract: "",
      tasks: [],
      progress: {},
    };
  }

  // `null` is meaningful: the active thread may have no goal. Rendering a blank
  // state prevents a previous thread's goal from lingering (and being edited
  // against the wrong thread) after a switch or /clear.
  function renderGoalState(goal) {
    goalState = goal && typeof goal === "object" ? goal : null;
    const g = goalState || emptyGoalState();
    setIfNotFocused(goalTextInput, g.goal || "");
    setIfNotFocused(goalContractInput, g.verificationContract || "");
    if (goalStatusSelect && document.activeElement !== goalStatusSelect) {
      goalStatusSelect.value = g.status || "idle";
    }
    if (goalAutoContinue && document.activeElement !== goalAutoContinue) {
      goalAutoContinue.checked = Boolean(g.autoContinue);
    }
    if (goalMaxAuto && document.activeElement !== goalMaxAuto) {
      goalMaxAuto.value = String(g.maxAutoContinues ?? 3);
    }
    if (gpDoing) gpDoing.textContent = g.progress?.doing || "—";
    if (gpDone) gpDone.textContent = g.progress?.completedSummary || "—";
    if (gpBlockers) gpBlockers.textContent = g.progress?.blockers || "—";
    const tasks = Array.isArray(g.tasks) ? g.tasks : [];
    renderTasks(tasks);
    renderComposerTodo(tasks, g.status);
  }

  // Apply task edits optimistically so two quick clicks build on each other
  // instead of both patching the same stale server snapshot.
  function mutateGoalTasks(mutator) {
    if (!goalState) return;
    const current = Array.isArray(goalState.tasks) ? goalState.tasks : [];
    const tasks = mutator(current);
    renderGoalState({ ...goalState, tasks });
    void saveGoal({ tasks });
  }

  function renderTasks(tasks) {
    if (!taskListEl) return;
    taskListEl.innerHTML = "";
    if (goalTaskCount) {
      const doneCount = tasks.filter((t) => t.status === "done").length;
      goalTaskCount.textContent = tasks.length ? `(${doneCount}/${tasks.length} done)` : "";
    }
    for (const task of tasks) {
      const row = document.createElement("div");
      row.className = "task-item";
      row.dataset.status = task.status;

      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = task.status === "done";
      cb.title = task.status === "done" ? "todo に戻す" : "done にする";
      cb.addEventListener("change", () => {
        mutateGoalTasks((current) =>
          current.map((t) =>
            t.id === task.id
              ? { ...t, status: cb.checked ? "done" : "todo" }
              : t,
          ),
        );
      });

      const title = document.createElement("span");
      title.className = "task-title";
      title.textContent = task.title;
      title.title = task.note || task.title;

      const chip = document.createElement("span");
      chip.className = "task-status-chip";
      chip.textContent = task.status;

      const del = document.createElement("button");
      del.type = "button";
      del.className = "task-del";
      del.title = "タスクを削除";
      del.append(makeIcon("x", 11));
      del.addEventListener("click", () => {
        mutateGoalTasks((current) => current.filter((t) => t.id !== task.id));
      });

      row.append(cb, title, chip, del);
      taskListEl.appendChild(row);
    }
    refreshIcons(taskListEl);
  }

  function composerTaskStatusIcon(status) {
    switch (status) {
      case "done":
        return "✓";
      case "doing":
        return "◐";
      case "blocked":
        return "✕";
      default:
        return "○";
    }
  }

  // Docked TODO panel above the composer. Mirrors the GOAL tasks and is kept in
  // sync purely via renderGoalState (SSE goal-update, thread switch, /reset).
  function renderComposerTodo(tasks, goalStatus) {
    if (!composerTodo) return;
    const list = Array.isArray(tasks) ? tasks : [];
    if (list.length === 0) {
      composerTodo.classList.add("hidden");
      composerTodoSeen = false;
      composerTodoCollapsed = false;
      if (composerTodoList) composerTodoList.innerHTML = "";
      return;
    }
    if (!composerTodoSeen) {
      composerTodoSeen = true;
      composerTodoCollapsed = false;
    }
    composerTodo.classList.remove("hidden");

    const effectiveGoalStatus =
      goalStatus !== undefined ? goalStatus : goalState?.status;
    const summary = window.HarnessFormat?.resolveTodoBarState
      ? window.HarnessFormat.resolveTodoBarState(list, effectiveGoalStatus)
      : (() => {
          // Inline fallback: must mirror resolveTodoBarState's states exactly,
          // including the "blocked" case (label "ブロック中").
          const total = list.length;
          const done = list.filter((t) => t.status === "done").length;
          const allTasksDone = done === total;
          const doing = list.find((t) => t.status === "doing");
          const normalizedGoalStatus =
            typeof effectiveGoalStatus === "string"
              ? effectiveGoalStatus.trim().toLowerCase()
              : "";
          if (allTasksDone && normalizedGoalStatus === "working") {
            return {
              total,
              done,
              allTasksDone,
              showCompleted: false,
              label: "タスク完了・検証/作業継続中",
              dotState: "doing",
              fillState: "active",
            };
          }
          if (allTasksDone && normalizedGoalStatus === "blocked") {
            return {
              total,
              done,
              allTasksDone,
              showCompleted: false,
              label: "ブロック中",
              dotState: "idle",
              fillState: "active",
            };
          }
          const showCompleted = allTasksDone;
          return {
            total,
            done,
            allTasksDone,
            showCompleted,
            label: showCompleted
              ? "すべてのタスクが完了しました"
              : doing
                ? doing.title || "進行中のタスク"
                : "",
            dotState: showCompleted ? "done" : doing ? "doing" : "idle",
            fillState: showCompleted ? "done" : "active",
          };
        })();

    if (composerTodoCount) {
      composerTodoCount.textContent = `TODO ${summary.done}/${summary.total}`;
    }
    if (composerTodoCurrent) {
      composerTodoCurrent.textContent = summary.label;
    }
    if (composerTodoDot) {
      composerTodoDot.dataset.state = summary.dotState;
    }
    if (composerTodoFill) {
      const pct = summary.total
        ? Math.round((summary.done / summary.total) * 100)
        : 0;
      composerTodoFill.style.width = `${pct}%`;
      composerTodoFill.dataset.state = summary.fillState;
    }

    const collapsed = composerTodoCollapsed;
    composerTodo.dataset.collapsed = String(collapsed);
    if (composerTodoHead) {
      composerTodoHead.setAttribute("aria-expanded", String(!collapsed));
    }
    if (composerTodoList) {
      composerTodoList.classList.toggle("hidden", collapsed);
      composerTodoList.innerHTML = "";
      for (const task of list) {
        const row = document.createElement("div");
        row.className = "composer-todo-item";
        row.dataset.status = task.status || "todo";

        const statusBtn = document.createElement("button");
        statusBtn.type = "button";
        statusBtn.className = "composer-todo-status";
        statusBtn.dataset.status = task.status || "todo";
        statusBtn.textContent = composerTaskStatusIcon(task.status);
        statusBtn.title =
          task.status === "done" ? "todo に戻す" : "done にする";
        statusBtn.setAttribute("aria-label", statusBtn.title);
        statusBtn.addEventListener("click", () => {
          mutateGoalTasks((current) =>
            current.map((t) =>
              t.id === task.id
                ? { ...t, status: task.status === "done" ? "todo" : "done" }
                : t,
            ),
          );
        });

        const title = document.createElement("span");
        title.className = "composer-todo-title";
        title.textContent = task.title || "";
        title.title = task.note || task.title || "";

        row.append(statusBtn, title);

        if (task.status === "doing" || task.status === "blocked") {
          const chip = document.createElement("span");
          chip.className = "composer-todo-chip";
          chip.dataset.status = task.status;
          chip.textContent = task.status;
          row.appendChild(chip);
        }

        composerTodoList.appendChild(row);
      }
    }
  }

  function toggleComposerTodo() {
    if (!composerTodo || composerTodo.classList.contains("hidden")) return;
    composerTodoCollapsed = !composerTodoCollapsed;
    const tasks = goalState && Array.isArray(goalState.tasks) ? goalState.tasks : [];
    renderComposerTodo(tasks, goalState?.status);
  }

  function collectGoalPatch() {
    const max = Number(goalMaxAuto?.value);
    return {
      goal: goalTextInput ? goalTextInput.value : undefined,
      verificationContract: goalContractInput ? goalContractInput.value : undefined,
      status: goalStatusSelect ? goalStatusSelect.value : undefined,
      autoContinue: goalAutoContinue ? goalAutoContinue.checked : undefined,
      maxAutoContinues:
        Number.isFinite(max) && max >= 1 ? Math.min(10, Math.floor(max)) : undefined,
    };
  }

  let goalSaveChain = Promise.resolve();

  function saveGoal(patch) {
    const threadId = activeThreadId;
    if (!threadId) return Promise.resolve();
    const saveSeq = ++goalSaveSeq;
    // Serialize goal writes so rapid checkbox/input updates never arrive
    // out of order on the server and clobber newer edits.
    const run = async () => {
      try {
        const res = await fetch(
          `/api/threads/${encodeURIComponent(threadId)}/goal`,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(patch),
          },
        );
        // Only the newest save for the still-active thread may paint the panel.
        if (saveSeq !== goalSaveSeq || threadId !== activeThreadId) return;
        if (res.ok) {
          const body = await res.json();
          if (threadId !== activeThreadId) return;
          // This response is newer than any in-flight panel load.
          goalLoadSeq += 1;
          renderGoalState(body.goal || null);
          // The draft and the persisted state now match: the Save button is a
          // dirty indicator, so return it to its disabled resting state.
          if (goalSaveBtn) goalSaveBtn.disabled = true;
        } else {
          showToast(await res.text(), "error");
        }
      } catch (err) {
        if (saveSeq === goalSaveSeq && threadId === activeThreadId) {
          reportError(err, "ゴールの保存");
        }
      }
    };
    goalSaveChain = goalSaveChain.then(run, run);
    return goalSaveChain;
  }

  async function loadGoalPanel() {
    const threadId = activeThreadId;
    // No active thread yet (boot) or the list is empty: renderSession already
    // cleared the panel, so do not clobber a goal it may have just rendered.
    if (!threadId) return;
    const seq = ++goalLoadSeq;
    try {
      const res = await fetch(
        `/api/threads/${encodeURIComponent(threadId)}/goal`,
      );
      if (seq !== goalLoadSeq || threadId !== activeThreadId) return;
      if (res.ok) {
        const body = await res.json();
        if (seq !== goalLoadSeq || threadId !== activeThreadId) return;
        renderGoalState(body.goal || null);
        if (goalSaveBtn) goalSaveBtn.disabled = true;
      }
    } catch {
      // goal panel stays at its last known state
    }
  }

  function setMemoryEditor(content, meta) {
    if (!memoryEditor) return;
    const text = content == null ? "" : String(content);
    memoryEditor.value = text;
    if (memoryMeta) {
      const chars = [...text].length;
      memoryMeta.textContent = meta || `${chars} / 12000 chars`;
    }
  }

  let currentMemoryScope = "project";
  let currentMemoryTopic = "";
  let memoryReady = false;
  // True while a memory save is in flight; an incoming memory-update SSE must
  // not overwrite the editor content currently being saved.
  let memorySaving = false;
  const memoryScopeProjectBtn = $("memoryScopeProject");
  const memoryScopeGlobalBtn = $("memoryScopeGlobal");
  const memoryTopicsBar = $("memoryTopicsBar");
  const memoryRulesBar = $("memoryRulesBar");

  function syncMemoryScopeUi() {
    if (memoryScopeProjectBtn) {
      const isProj = currentMemoryScope === "project";
      memoryScopeProjectBtn.dataset.active = isProj ? "true" : "false";
      memoryScopeProjectBtn.setAttribute("aria-selected", isProj ? "true" : "false");
    }
    if (memoryScopeGlobalBtn) {
      const isGlob = currentMemoryScope === "global";
      memoryScopeGlobalBtn.dataset.active = isGlob ? "true" : "false";
      memoryScopeGlobalBtn.setAttribute("aria-selected", isGlob ? "true" : "false");
    }
    if (memoryEditor) {
      memoryEditor.placeholder =
        currentMemoryScope === "global"
          ? "全プロジェクト共通のユーザー方針・好み・コーディング規約…"
          : "プロジェクト固有の永続メモリ（ビルド/テストコマンド・設計ルール・過去のハマりどころ…）";
    }
  }

  function renderMemoryTopicsAndRules(body) {
    if (memoryTopicsBar) {
      const list =
        currentMemoryScope === "global"
          ? Array.isArray(body.globalTopics) ? body.globalTopics : []
          : Array.isArray(body.topics) ? body.topics : [];
      if (list.length === 0 && !currentMemoryTopic) {
        memoryTopicsBar.classList.add("hidden");
        memoryTopicsBar.replaceChildren();
      } else {
        memoryTopicsBar.classList.remove("hidden");
        memoryTopicsBar.replaceChildren();
        const makeChip = (slug, label) => {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "memory-topic-chip";
          btn.textContent = label;
          btn.dataset.active = currentMemoryTopic === slug ? "true" : "false";
          btn.addEventListener("click", () => {
            currentMemoryTopic = slug;
            void loadMemory();
          });
          return btn;
        };
        memoryTopicsBar.appendChild(makeChip("", "Main"));
        for (const t of list) {
          if (t && typeof t.topic === "string") {
            memoryTopicsBar.appendChild(makeChip(t.topic, t.topic));
          }
        }
      }
    }
    if (memoryRulesBar) {
      const rulesFiles = Array.isArray(body.rulesFiles) ? body.rulesFiles : [];
      if (currentMemoryScope === "project" && rulesFiles.length > 0) {
        memoryRulesBar.classList.remove("hidden");
        memoryRulesBar.textContent = `Rules: ${rulesFiles.join(" · ")}`;
      } else {
        memoryRulesBar.classList.add("hidden");
        memoryRulesBar.textContent = "";
      }
    }
  }

  function memoryMetaLabel(body) {
    const content = typeof body.content === "string" ? body.content : "";
    const base =
      currentMemoryScope === "global"
        ? "global"
        : body.projectId || "workspace";
    const loc = currentMemoryTopic ? `${base}/${currentMemoryTopic}` : base;
    const max = Number(body.maxChars) || 12000;
    return { content, max, meta: `${loc} · ${[...content].length} / ${max}` };
  }

  function setMemoryReady(ready) {
    memoryReady = ready;
    if (memoryEditor) memoryEditor.disabled = !ready;
    if (memorySaveBtn) memorySaveBtn.disabled = !ready;
  }

  async function loadMemory() {
    const seq = ++memoryLoadSeq;
    setMemoryReady(false);
    syncMemoryScopeUi();
    try {
      const params = new URLSearchParams();
      params.set("scope", currentMemoryScope);
      if (currentMemoryTopic) params.set("topic", currentMemoryTopic);
      const res = await fetch(`/api/memory?${params.toString()}`);
      if (seq !== memoryLoadSeq) return;
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const body = await res.json();
      if (seq !== memoryLoadSeq) return;
      renderMemoryTopicsAndRules(body);
      const parsed = memoryMetaLabel(body);
      setMemoryEditor(parsed.content, parsed.meta);
      setMemoryReady(true);
    } catch (err) {
      if (seq !== memoryLoadSeq) return;
      // Fail closed on a failed GET: keep the editor disabled and Save locked
      // instead of clearing the editor and unlocking Save — an unlocked editor
      // holding empty content invites overwriting the persisted memory with
      // nothing on the next save. The Reload button stays enabled so the
      // user can simply retry.
      if (memoryMeta) memoryMeta.textContent = "読み込みに失敗しました（再読み込みで再試行できます）";
      reportError(err, "メモリの読み込み");
      setMemoryReady(false);
    }
  }

  if (memoryScopeProjectBtn) {
    memoryScopeProjectBtn.addEventListener("click", () => {
      if (currentMemoryScope === "project" && !currentMemoryTopic) return;
      currentMemoryScope = "project";
      currentMemoryTopic = "";
      void loadMemory();
    });
  }
  if (memoryScopeGlobalBtn) {
    memoryScopeGlobalBtn.addEventListener("click", () => {
      if (currentMemoryScope === "global" && !currentMemoryTopic) return;
      currentMemoryScope = "global";
      currentMemoryTopic = "";
      void loadMemory();
    });
  }

  if (memorySaveBtn) {
    memorySaveBtn.addEventListener("click", async () => {
      if (!memoryEditor || !memoryReady) return;
      const seq = ++memoryLoadSeq;
      const scope = currentMemoryScope;
      const topic = currentMemoryTopic;
      setMemoryReady(false);
      memorySaving = true;
      try {
        const res = await fetch("/api/memory", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            content: memoryEditor.value,
            scope,
            topic: topic || undefined,
          }),
        });
        if (res.ok) {
          const body = await res.json();
          if (seq === memoryLoadSeq) {
            renderMemoryTopicsAndRules(body);
            const parsed = memoryMetaLabel(body);
            setMemoryEditor(parsed.content, parsed.meta);
          }
          showToast(
            scope === "global"
              ? "グローバルメモリを保存しました"
              : "プロジェクトメモリを保存しました",
          );
        } else {
          showToast(await res.text(), "error");
        }
      } catch (err) {
        if (seq === memoryLoadSeq) reportError(err, "メモリの保存");
      } finally {
        memorySaving = false;
        // ALWAYS unlock the editor and Save button — on success and error
        // alike. Only skip when a newer load/save owns the seq now; that
        // operation re-enables readiness when it settles.
        if (seq === memoryLoadSeq) setMemoryReady(true);
      }
    });
  }
  if (memoryReloadBtn) {
    memoryReloadBtn.addEventListener("click", () => void loadMemory());
  }
  if (goalSaveBtn) {
    goalSaveBtn.addEventListener("click", () => void saveGoal(collectGoalPatch()));
  }
  for (const el of [goalTextInput, goalContractInput, goalStatusSelect, goalAutoContinue, goalMaxAuto]) {
    el?.addEventListener("input", () => {
      if (goalSaveBtn) goalSaveBtn.disabled = false;
    });
  }
  if (taskAddBtn && taskAddInput) {
    const addTask = () => {
      const title = taskAddInput.value.trim();
      if (!title || !goalState) return;
      mutateGoalTasks((current) => [
        ...current,
        { id: `t${Date.now()}`, title, status: "todo" },
      ]);
      taskAddInput.value = "";
    };
    taskAddBtn.addEventListener("click", addTask);
    taskAddInput.addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter") {
        e.preventDefault();
        addTask();
      }
    });
  }

  // Only these image media types may ever reach an <img> src in the timeline.
  const SAFE_IMAGE_MEDIA_TYPES = new Set([
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
  ]);

  function buildUserBubble(text, timestamp, images) {
    const row = document.createElement("div");
    row.className = "msg-user";

    const bubble = document.createElement("div");
    bubble.className = "msg-user-bubble";

    if (Array.isArray(images) && images.length > 0) {
      const strip = document.createElement("div");
      strip.className = "msg-user-images";
      for (const img of images) {
        // Defense-in-depth: only whitelisted image media types and
        // `data:image/` data URLs may be assigned to img.src. A crafted
        // payload (e.g. `data:text/html`) is dropped, not rendered.
        const dataUrl = typeof img.dataUrl === "string" ? img.dataUrl : "";
        const mediaType = typeof img.mediaType === "string" ? img.mediaType : "";
        const src = dataUrl.startsWith("data:image/")
          ? dataUrl
          : SAFE_IMAGE_MEDIA_TYPES.has(mediaType) && img.base64
            ? `data:${mediaType};base64,${img.base64}`
            : "";
        if (!src) continue;
        const el = document.createElement("img");
        el.className = "msg-user-thumb";
        el.src = src;
        el.alt = img.label || img.name || "添付画像";
        strip.appendChild(el);
      }
      if (strip.childNodes.length > 0) bubble.appendChild(strip);
    }

    if (text) {
      const textEl = document.createElement("div");
      textEl.textContent = text;
      bubble.appendChild(textEl);
    }

    const meta = document.createElement("div");
    meta.className = "msg-user-meta";
    meta.textContent = `YOU · ${formatTime(timestamp || new Date().toISOString())}`;

    row.append(bubble, meta);
    return row;
  }

  function appendUserBubble(text, timestamp, images) {
    hideEmptyState();
    finalizeCurrentTurn();
    timelineInner.appendChild(buildUserBubble(text, timestamp, images));
    scrollToBottom();
  }

  // =========================================================================
  // SSE event handling
  // =========================================================================

  function handleEvent(ev) {
    switch (ev.type) {
      case "delta": {
        const turn = ensureCurrentTurn();
        turn.stopThinking();
        turn.appendDelta(ev.text || "");
        break;
      }
      case "status": {
        const turn = ensureCurrentTurn();
        if (ev.status === "thinking") {
          turn.startThinking();
          if (ev.reasoningDelta) turn.addReasoning(ev.reasoningDelta);
        } else {
          turn.stopThinking();
        }
        applyRunStatus(ev);
        break;
      }
      case "thinking-end": {
        // Backend's definitive end of the thinking phase.
        ensureCurrentTurn().stopThinking();
        applyRunStatus(ev);
        break;
      }
      case "tool-start": {
        const turn = ensureCurrentTurn();
        turn.stopThinking();
        setRunStatus("running", "ツール実行中");
        turn.startTool(ev.id, ev.name, ev.args);
        break;
      }
      case "tool-end":
        ensureCurrentTurn().completeTool(ev);
        break;
      case "turn-status":
        updateTurnBadge(ev.turn, ev.maxSteps, ev.totalUsage, ev.cost);
        break;
      case "steer-applied": {
        const queued = timelineInner.querySelector('.msg-user-steer[data-steer="queued"]');
        if (queued) {
          queued.dataset.steer = "applied";
          const metaEl = queued.querySelector(".msg-user-meta");
          if (metaEl) {
            metaEl.textContent = `STEER · 適用済み · ${formatTime(new Date().toISOString())}`;
          }
        } else if (ev.text) {
          appendUserBubble(ev.text, new Date().toISOString(), ev.images);
        }
        break;
      }
      case "checkpoint-created":
        void loadCheckpoints();
        break;
      case "circuit-status":
        updateCircuitBadge(ev);
        break;
      case "scratchpad-update":
        renderScratchpad(ev.content, ev.updatedAt);
        break;
      case "goal-update":
        // A live update is newer than any panel fetch in flight.
        goalLoadSeq += 1;
        renderGoalState(ev.goal);
        break;
      case "memory-update":
        // These events carry project main memory. Keep other scopes and
        // topic editors independent, leave an in-progress edit alone, and
        // never overwrite the exact content a save is currently writing.
        if (
          !memorySaving &&
          memoryReady &&
          currentMemoryScope === "project" &&
          !currentMemoryTopic &&
          document.activeElement !== memoryEditor
        ) {
          setMemoryEditor(ev.content);
        }
        break;
      case "thread-title": {
        const title = String(ev.title || "");
        const threadId = ev.threadId || activeThreadId;
        // Paint immediately (header + sidebar row) instead of waiting for
        // loadThreads(); the request below is just reconciliation.
        if (title && threadId) updateThreadTitleEverywhere(threadId, title);
        void loadThreads();
        break;
      }
      case "file-change":
        // The staging diff is the source of truth; refresh the pending list.
        scheduleChangesRefresh();
        break;
      case "compaction":
        ensureCurrentTurn().addCompaction(ev);
        break;
      case "notice": {
        const turn = ensureCurrentTurn();
        turn.appendAlert(ev.text, false);
        applyRunStatus(ev);
        break;
      }
      case "bash-approval-request":
        enqueueBashApproval(ev);
        break;
      case "error":
        clearBashApprovals();
        ensureCurrentTurn().appendAlert(ev.text, true);
        lastRunHadError = true;
        applyRunStatus(ev);
        break;
      case "done": {
        // The terminal stream event: always settle out of "思考中"/"ツール実行中"
        // so the header can never be left stuck on a running state.
        clearBashApprovals();
        const hasErr = currentTurn ? currentTurn.hasError : false;
        lastRunHadError = hasErr;
        finalizeCurrentTurn();
        applyRunStatus(ev, { hasError: hasErr });
        break;
      }
      case "abort":
        clearBashApprovals();
        applyRunStatus(ev);
        break;
    }
    // Single source of truth for the run phase + spinner sweep.
    transitionRunState(ev);
  }

  // =========================================================================
  // Bash approval gate
  // =========================================================================

  function setBashApprovalButtonsDisabled(disabled) {
    if (bashApprovalApprove) bashApprovalApprove.disabled = disabled;
    if (bashApprovalDeny) bashApprovalDeny.disabled = disabled;
  }

  function renderBashApproval() {
    if (!bashApprovalModal) return;
    const item = activeBashApproval;
    if (!item) {
      bashApprovalModal.classList.add("hidden");
      return;
    }
    // All dynamic content is written with textContent (never innerHTML) so a
    // model-supplied command/reason can never inject markup.
    if (bashApprovalCmd) bashApprovalCmd.textContent = item.command || "";
    if (bashApprovalReasons) {
      bashApprovalReasons.textContent = "";
      for (const reason of item.reasons) {
        const li = document.createElement("li");
        li.textContent = reason;
        bashApprovalReasons.appendChild(li);
      }
      bashApprovalReasons.classList.toggle("hidden", item.reasons.length === 0);
    }
    if (bashApprovalTimeout) {
      const seconds = Math.max(0, Math.round(Number(item.timeoutMs || 0) / 1000));
      bashApprovalTimeout.textContent = String(seconds);
    }
    if (bashApprovalQueueEl) {
      const total = bashApprovalQueue.length + 1;
      bashApprovalQueueEl.textContent = `待機 ${total} 件`;
      bashApprovalQueueEl.classList.toggle("hidden", total <= 1);
    }
    bashApprovalModal.classList.remove("hidden");
  }

  let bashApprovalExpiryTimer = null;

  function clearBashApprovalTimer() {
    if (bashApprovalExpiryTimer) {
      clearTimeout(bashApprovalExpiryTimer);
      bashApprovalExpiryTimer = null;
    }
  }

  function scheduleBashApprovalExpiry(item) {
    clearBashApprovalTimer();
    const timeoutMs = Number(item && item.timeoutMs);
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return;
    bashApprovalExpiryTimer = setTimeout(() => {
      if (activeBashApproval !== item || bashApprovalPosting) return;
      showToast("Bash 承認リクエストがタイムアウトしました", "error");
      advanceBashApproval();
    }, timeoutMs + 500);
  }

  function enqueueBashApproval(ev) {
    if (!ev || !ev.id) return;
    const id = String(ev.id);
    if (
      activeBashApproval &&
      activeBashApproval.id === id
    ) {
      return;
    }
    if (bashApprovalQueue.some((q) => q.id === id)) return;
    const item = {
      id,
      command: String(ev.command || ""),
      commandHash: typeof ev.commandHash === "string" ? ev.commandHash : "",
      reasons: Array.isArray(ev.reasons) ? ev.reasons.map((r) => String(r)) : [],
      timeoutMs: Number(ev.timeoutMs || 0),
    };
    if (activeBashApproval) {
      bashApprovalQueue.push(item);
      renderBashApproval();
      return;
    }
    activeBashApproval = item;
    bashApprovalPosting = false;
    setBashApprovalButtonsDisabled(false);
    renderBashApproval();
    scheduleBashApprovalExpiry(item);
    if (bashApprovalApprove) bashApprovalApprove.focus();
  }

  function advanceBashApproval() {
    clearBashApprovalTimer();
    activeBashApproval = bashApprovalQueue.length > 0 ? bashApprovalQueue.shift() : null;
    bashApprovalPosting = false;
    setBashApprovalButtonsDisabled(false);
    renderBashApproval();
    if (activeBashApproval) {
      scheduleBashApprovalExpiry(activeBashApproval);
      if (bashApprovalApprove) bashApprovalApprove.focus();
    }
  }

  async function resolveBashApproval(approved, reason) {
    if (!activeBashApproval || bashApprovalPosting) return;
    const item = activeBashApproval;
    if (approved && !(typeof item.commandHash === "string" && item.commandHash)) {
      showToast("コマンドの整合性ハッシュが欠落しているため承認できません", "error");
      return;
    }
    bashApprovalPosting = true;
    clearBashApprovalTimer();
    setBashApprovalButtonsDisabled(true);
    const body = { approved: Boolean(approved) };
    if (typeof item.commandHash === "string" && item.commandHash) {
      body.commandHash = item.commandHash;
    }
    if (!approved && reason) body.reason = reason;
    try {
      const res = await fetch(`/api/bash-approval/${encodeURIComponent(item.id)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      // If the run ended or approvals were cleared while POST was in flight,
      // do not touch the newly-active state.
      if (activeBashApproval !== item) return;
      if (!res.ok) {
        const errText = await readResponseError(res);
        showToast(errText, "error");
        // 404/409 means the approval already expired or was settled server-side;
        // advance past it so the modal is never permanently wedged.
        if (res.status === 404 || res.status === 409) {
          advanceBashApproval();
          return;
        }
        bashApprovalPosting = false;
        setBashApprovalButtonsDisabled(false);
        scheduleBashApprovalExpiry(item);
        return;
      }
    } catch (err) {
      if (activeBashApproval !== item) return;
      reportError(err, "Bash 承認リクエスト");
      bashApprovalPosting = false;
      setBashApprovalButtonsDisabled(false);
      scheduleBashApprovalExpiry(item);
      return;
    }
    if (activeBashApproval === item) {
      advanceBashApproval();
    }
  }

  // A finished run (done/error/abort/stop/thread switch) must never leave a
  // stale approval dialog on screen.
  function clearBashApprovals() {
    clearBashApprovalTimer();
    bashApprovalQueue.length = 0;
    activeBashApproval = null;
    bashApprovalPosting = false;
    setBashApprovalButtonsDisabled(false);
    if (bashApprovalModal) bashApprovalModal.classList.add("hidden");
    if (bashApprovalQueueEl) {
      bashApprovalQueueEl.textContent = "";
      bashApprovalQueueEl.classList.add("hidden");
    }
    if (bashApprovalReasons) bashApprovalReasons.textContent = "";
    if (bashApprovalCmd) bashApprovalCmd.textContent = "";
    if (bashApprovalTimeout) bashApprovalTimeout.textContent = "";
  }

  // =========================================================================
  // Settings
  // =========================================================================

  function catalogProvider(id) {
    const providers = (modelCatalog && modelCatalog.providers) || [];
    return providers.find((p) => p.id === id);
  }

  function liveModelsFor(providerId) {
    const entry = liveModelsByProvider[providerId];
    return Array.isArray(entry) ? entry : null;
  }

  function supportedEffortsForUi(providerId, modelId, compatProviderId) {
    const api = stateHelpers();
    if (api && modelCatalog) {
      return api.effortsFor(
        modelCatalog,
        providerId,
        modelId,
        compatProviderId,
        liveModelsFor(providerId),
      );
    }
    const provider = catalogProvider(providerId);
    if (!provider) return [];
    const model = (provider.models || []).find((m) => m.id === modelId);
    if (model) return model.supportedEfforts || [];
    return (provider.fallbackModel && provider.fallbackModel.supportedEfforts) || [];
  }

  function fillCompatSelect(select, selected) {
    if (!select) return;
    const providers = ((modelCatalog && modelCatalog.providers) || []).filter(
      (p) => p.id !== "custom" && p.kind !== "local",
    );
    select.innerHTML = "";
    for (const p of providers) {
      const opt = document.createElement("option");
      opt.value = p.id;
      opt.textContent = p.label || p.id;
      select.appendChild(opt);
    }
    if (selected && providers.some((p) => p.id === selected)) {
      select.value = selected;
    } else if (providers.length > 0) {
      select.value = providers[0].id;
    }
  }

  function renderCatalogControls(
    selectedProvider,
    selectedModel,
    selectedEffort,
    selectedCompat,
  ) {
    const providerSel = $("provider");
    if (!providerSel) return;
    if (modelCatalog) {
      providerSel.innerHTML = "";
      for (const p of modelCatalog.providers || []) {
        const opt = document.createElement("option");
        opt.value = p.id;
        opt.textContent = p.label || p.id;
        providerSel.appendChild(opt);
      }
    }
    if (selectedProvider) providerSel.value = selectedProvider;
    const providerId = providerSel.value;
    const provider = catalogProvider(providerId);

    const compatSel = $("compatProvider");
    if (compatSel) {
      fillCompatSelect(compatSel, selectedCompat);
      if (selectedCompat && compatSel.value !== selectedCompat) {
        compatSel.value = selectedCompat;
      }
    }
    const compat = compatSel ? compatSel.value : selectedCompat;

    const modelOptions = $("modelOptions");
    if (modelOptions) {
      modelOptions.innerHTML = "";
      for (const m of (provider && provider.models) || []) {
        const opt = document.createElement("option");
        opt.value = m.id;
        opt.label = m.label || m.id;
        modelOptions.appendChild(opt);
      }
    }

    const effortSel = $("reasoningEffort");
    if (effortSel) {
      const efforts = supportedEffortsForUi(providerId, selectedModel, compat);
      effortSel.innerHTML = "";
      if (efforts.length === 0) {
        const opt = document.createElement("option");
        opt.value = "none";
        opt.textContent = "none（非対応）";
        effortSel.appendChild(opt);
      } else {
        for (const effort of efforts) {
          const opt = document.createElement("option");
          opt.value = effort;
          opt.textContent = effort;
          effortSel.appendChild(opt);
        }
      }
      effortSel.value = efforts.includes(selectedEffort) ? selectedEffort : "none";
    }
  }

  async function loadModelCatalog() {
    try {
      const res = await fetch("/api/models/catalog");
      if (res.ok) {
        modelCatalog = await res.json();
        syncModelDraft();
        renderModelTab();
        void maybeAutoFetchModels(modelDraft.provider);
      }
    } catch {
      // keep the controls functional with whatever settings are loaded
    }
  }

  // ---------------------------------------------------------------------
  // MODEL tab (provider / model / effort)
  // ---------------------------------------------------------------------

  function stateHelpers() {
    return typeof window !== "undefined" ? window.HarnessState : null;
  }

  function syncModelDraft() {
    const cur = modelCatalog && modelCatalog.current;
    if (!cur) return;
    modelDraft = {
      provider: cur.provider || "openai-compatible",
      model: cur.model || "",
      effort: cur.reasoning_effort || "none",
      query: "",
      endpoint: cur.endpoint_url || "",
      compatProvider: cur.compat_provider || "openai-compatible",
    };
  }

  function currentSummary(catalog, api) {
    const cur = (catalog && catalog.current) || {};
    return api.selectionSummary(catalog, {
      provider: cur.provider,
      model: cur.model,
      effort: cur.reasoning_effort,
    });
  }

  function draftEfforts(api) {
    return api.effortsFor(
      modelCatalog,
      modelDraft.provider,
      modelDraft.model,
      modelDraft.compatProvider,
      liveModelsFor(modelDraft.provider),
    );
  }

  function coerceDraftEffort(api) {
    if (!api) return;
    const efforts = draftEfforts(api);
    if (!efforts.includes(modelDraft.effort)) modelDraft.effort = "none";
  }

  function modelSelectionDraft() {
    return {
      provider: modelDraft.provider,
      model: modelDraft.model,
      effort: modelDraft.effort,
      compatProvider: modelDraft.compatProvider,
      endpointUrl:
        modelDraft.provider === "custom" ? modelDraft.endpoint : undefined,
    };
  }

  function defaultEndpointFor(providerId) {
    const provider = catalogProvider(providerId);
    if (providerId === "custom") {
      const cur = modelCatalog && modelCatalog.current;
      if (modelDraft.endpoint) return modelDraft.endpoint;
      if (cur && cur.provider === "custom" && cur.endpoint_url) {
        return cur.endpoint_url;
      }
      const localPreset =
        provider && provider.localPresets && provider.localPresets[0];
      return (localPreset && localPreset.endpoint) || "";
    }
    return (provider && provider.defaultEndpoint) || "";
  }

  function selectModelProvider(providerId) {
    const api = stateHelpers();
    if (!api || !modelCatalog) return;
    modelDraft.provider = providerId;
    modelDraft.query = "";
    if (modelSearch) modelSearch.value = "";
    const cur = modelCatalog.current || {};
    if (providerId === "custom") {
      if (cur.provider === "custom" && cur.endpoint_url) {
        modelDraft.endpoint = cur.endpoint_url;
      } else {
        const provider = catalogProvider("custom");
        const preset =
          provider && provider.localPresets && provider.localPresets[0];
        modelDraft.endpoint = (preset && preset.endpoint) || "";
      }
      if (!modelDraft.compatProvider) {
        modelDraft.compatProvider = cur.compat_provider || "openai-compatible";
      }
    } else {
      modelDraft.endpoint = defaultEndpointFor(providerId);
    }
    const merged = api.mergeModelsForProvider(
      modelCatalog,
      providerId,
      liveModelsByProvider,
      "",
    );
    modelDraft.model = (merged[0] && merged[0].id) || "";
    modelDraft.effort = "none";
    if (modelCustomInput) modelCustomInput.value = "";
    renderModelTab();
    void maybeAutoFetchModels(providerId);
  }

  function renderProviderConnectCard(api) {
    const provider = catalogProvider(modelDraft.provider);
    if (!provider || !providerConnectCard) return;
    const isCustom = modelDraft.provider === "custom";
    const connected = api.isProviderConnected(modelCatalog, modelDraft.provider);

    if (providerConnectName) {
      providerConnectName.textContent = provider.label || provider.id;
    }
    if (providerConnectStatus) {
      providerConnectStatus.textContent = connected ? "接続済み" : "未接続";
      providerConnectStatus.dataset.connected = String(connected);
    }
    if (providerCloudFields) {
      providerCloudFields.classList.toggle("hidden", isCustom);
    }
    if (providerCustomFields) {
      providerCustomFields.classList.toggle("hidden", !isCustom);
    }
    if (providerConnectEndpoint) {
      providerConnectEndpoint.textContent =
        defaultEndpointFor(modelDraft.provider) || "（未設定）";
    }
    if (providerApiKeyInput) {
      providerApiKeyInput.placeholder = connected
        ? "接続済み（変更時のみ入力）"
        : "API キーを入力…";
    }
    if (localEndpointInput && document.activeElement !== localEndpointInput) {
      localEndpointInput.value = modelDraft.endpoint || "";
    }
    if (localCompatSelect) {
      fillCompatSelect(localCompatSelect, modelDraft.compatProvider);
      if (localCompatSelect.value) {
        modelDraft.compatProvider = localCompatSelect.value;
      }
    }
    if (localPresetChips) {
      localPresetChips.innerHTML = "";
      for (const preset of provider.localPresets || []) {
        const chip = document.createElement("button");
        chip.type = "button";
        chip.className = "preset-chip";
        chip.textContent = preset.label || preset.id;
        chip.title = preset.endpoint || "";
        chip.addEventListener("click", () => {
          modelDraft.endpoint = preset.endpoint || "";
          if (localEndpointInput) localEndpointInput.value = modelDraft.endpoint;
          renderModelTab();
        });
        localPresetChips.appendChild(chip);
      }
    }
    if (providerConnectBtn) {
      providerConnectBtn.textContent = connected
        ? "モデル再取得"
        : "接続 & モデル取得";
      providerConnectBtn.disabled = Boolean(
        modelFetchInFlight[modelDraft.provider],
      );
    }
    if (providerFetchHint) {
      const live = liveModelsFor(modelDraft.provider);
      providerFetchHint.textContent = live
        ? `${live.length} models（取得済み）`
        : connected
          ? "モデル未取得 — 接続ボタンで取得できます"
          : "";
    }
  }

  function renderModelList(api) {
    if (!modelList) return;
    modelList.innerHTML = "";
    const models = api.mergeModelsForProvider(
      modelCatalog,
      modelDraft.provider,
      liveModelsByProvider,
      modelDraft.query,
    );
    const live = liveModelsFor(modelDraft.provider);
    const usingLive = Boolean(live && live.length);
    if (modelCount) {
      modelCount.textContent = usingLive
        ? `${models.length} models (live)`
        : `${models.length} presets`;
    }
    if (models.length === 0) {
      const empty = document.createElement("div");
      empty.className = "files-empty";
      empty.textContent = usingLive
        ? "一致するモデルがありません。"
        : "プリセットなし。下の欄にカスタムモデルIDを入力してください。";
      modelList.appendChild(empty);
      return;
    }
    for (const m of models) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "model-item";
      btn.dataset.active = String(m.id === modelDraft.model);

      const info = document.createElement("span");
      info.className = "model-item-info";
      const name = document.createElement("span");
      name.className = "model-item-name";
      name.textContent = m.label || m.id;
      const id = document.createElement("span");
      id.className = "model-item-id";
      id.textContent = m.id;
      info.append(name, id);

      const meta = document.createElement("span");
      meta.className = "model-item-meta";
      if (m.supportsReasoning) {
        const reasoning = document.createElement("span");
        reasoning.className = "model-badge";
        reasoning.textContent = "reasoning";
        meta.appendChild(reasoning);
      }
      const ctx = document.createElement("span");
      ctx.className = "model-item-ctx";
      ctx.textContent = api.formatContextWindow(m.contextWindow);
      const check = document.createElement("span");
      check.className = "model-item-check";
      check.textContent = m.id === modelDraft.model ? "✓" : "";
      meta.append(ctx, check);

      btn.append(info, meta);
      btn.addEventListener("click", () => {
        modelDraft.model = m.id;
        if (modelCustomInput) modelCustomInput.value = "";
        coerceDraftEffort(api);
        renderModelTab();
      });
      modelList.appendChild(btn);
    }
  }

  function renderEffortControls(api) {
    const efforts = draftEfforts(api);
    if (!efforts.includes(modelDraft.effort)) modelDraft.effort = "none";
    if (effortSegments) {
      effortSegments.innerHTML = "";
      effortSegments.classList.toggle("hidden", efforts.length === 0);
      for (const effort of efforts) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "effort-seg";
        btn.textContent = api.effortLabel(effort);
        btn.dataset.active = String(modelDraft.effort === effort);
        btn.addEventListener("click", () => {
          modelDraft.effort = effort;
          renderModelTab();
        });
        effortSegments.appendChild(btn);
      }
    }
    if (effortHint) {
      effortHint.textContent = efforts.length
        ? `対応: ${efforts.map((e) => api.effortLabel(e)).join(" / ")}`
        : "このモデルは Effort 切替非対応です";
    }
  }

  function renderModelSummary(api) {
    if (!modelSummary) return;
    modelSummary.innerHTML = "";
    const summary = currentSummary(modelCatalog, api);
    const rows = [
      ["Model", summary.modelLabel],
      ["Provider", summary.providerLabel],
      ["Effort", summary.effortLabel],
      ["Context", summary.contextLabel],
    ];
    for (const [label, value] of rows) {
      const row = document.createElement("div");
      row.className = "summary-row";
      const l = document.createElement("span");
      l.className = "summary-label";
      l.textContent = label;
      const v = document.createElement("span");
      v.className = "summary-value";
      v.textContent = value;
      row.append(l, v);
      modelSummary.appendChild(row);
    }
    const badges = document.createElement("div");
    badges.className = "summary-badges";
    for (const b of summary.badges) {
      const badge = document.createElement("span");
      badge.className = "cap-badge";
      badge.dataset.active = String(b.active);
      badge.textContent = b.label;
      badges.appendChild(badge);
    }
    modelSummary.appendChild(badges);
  }

  function renderModelTab() {
    const api = stateHelpers();
    if (!api || !modelCatalog) return;
    const providers = modelCatalog.providers || [];
    const cloudProviders = providers.filter(
      (p) => p.id !== "custom" && p.kind !== "local",
    );
    const localProviders = providers.filter(
      (p) => p.id === "custom" || p.kind === "local",
    );
    if (!modelDraft.compatProvider) {
      modelDraft.compatProvider =
        (modelCatalog.current && modelCatalog.current.compat_provider) ||
        "openai-compatible";
    }

    if (providerPills) {
      providerPills.innerHTML = "";
      const addPill = (p) => {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "provider-pill";
        btn.dataset.active = String(p.id === modelDraft.provider);
        btn.title = p.description || p.defaultEndpoint || "";
        const dot = document.createElement("span");
        dot.className = "provider-dot";
        dot.dataset.connected = String(
          api.isProviderConnected(modelCatalog, p.id),
        );
        const label = document.createElement("span");
        label.textContent = p.label || p.id;
        btn.append(dot, label);
        btn.addEventListener("click", () => selectModelProvider(p.id));
        providerPills.appendChild(btn);
      };
      for (const p of cloudProviders) addPill(p);
      if (cloudProviders.length > 0 && localProviders.length > 0) {
        const divider = document.createElement("span");
        divider.className = "provider-divider";
        divider.setAttribute("aria-hidden", "true");
        providerPills.appendChild(divider);
      }
      for (const p of localProviders) addPill(p);
    }

    renderProviderConnectCard(api);
    renderModelList(api);

    if (modelCustomInput && document.activeElement !== modelCustomInput) {
      // Keep a typed custom ID visible after losing focus (e.g. clicking an
      // Effort button); clear the field only when the draft is a preset model.
      const isPreset =
        typeof api.isPresetModel === "function"
          ? api.isPresetModel(modelCatalog, modelDraft.provider, modelDraft.model)
          : false;
      modelCustomInput.value = modelDraft.model && !isPreset ? modelDraft.model : "";
    }

    renderEffortControls(api);

    if (modelApplyBtn) {
      const enabled = api.applyEnabled(
        modelCatalog,
        modelSelectionDraft(),
        modelCatalog.current,
      );
      modelApplyBtn.disabled = !enabled;
      modelApplyBtn.textContent = enabled ? "Apply" : "Applied";
    }

    renderModelSummary(api);
    renderComposerModelUi();
  }

  function applyProviderModelsPayload(providerId, body, opts) {
    if (!body || typeof body !== "object") return;
    const silent = Boolean(opts && opts.silent);
    // Only genuine live results replace the catalog list; a failed probe falls
    // back to the catalog server-side and must not be labeled "(live)".
    if (
      Array.isArray(body.models) &&
      body.fetched !== false &&
      body.models.length > 0
    ) {
      liveModelsByProvider[providerId] = body.models;
    }
    if (body.catalog && typeof body.catalog === "object") {
      modelCatalog = body.catalog;
    }
    if (Array.isArray(body.connectedProviders) && modelCatalog) {
      modelCatalog.connectedProviders = body.connectedProviders;
    }
    if (body.fetched === false && body.fetchError && !silent) {
      showToast(
        `モデル取得に失敗したためプリセットを表示します: ${body.fetchError}`,
        "error",
      );
    }
  }

  async function fetchModelsForProvider(providerId, opts) {
    const options = opts || {};
    if (!providerId || modelFetchInFlight[providerId]) return;
    if (!options.force && liveModelsFor(providerId)) return;
    const provider = catalogProvider(providerId);
    const endpoint =
      providerId === "custom"
        ? modelDraft.endpoint || ""
        : (provider && provider.defaultEndpoint) || "";
    if (providerId === "custom" && !endpoint) {
      if (!options.silent) {
        showToast("エンドポイント URL を入力してください", "error");
      }
      return;
    }
    modelFetchInFlight[providerId] = true;
    const fetchSeq = ++modelFetchSeq;
    const api = stateHelpers();
    if (api) renderProviderConnectCard(api);
    try {
      const res = await fetch("/api/providers/models", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: providerId,
          endpoint_url: endpoint,
          compat_provider:
            providerId === "custom" ? modelDraft.compatProvider : undefined,
        }),
      });
      if (fetchSeq !== modelFetchSeq) return; // superseded by a newer fetch/endpoint change
      if (!res.ok) {
        if (!options.silent) showToast(await res.text(), "error");
        return;
      }
      const body = await res.json();
      if (fetchSeq !== modelFetchSeq) return;
      applyProviderModelsPayload(providerId, body, options);
      coerceDraftEffort(stateHelpers());
    } catch (err) {
      if (fetchSeq === modelFetchSeq && !options.silent) {
        reportError(err, "モデル一覧の取得");
      }
    } finally {
      modelFetchInFlight[providerId] = false;
      // Always reconcile from CURRENT state (never from the stale payload):
      // a superseded fetch cannot repopulate old custom models this way.
      renderModelTab();
    }
  }

  async function maybeAutoFetchModels(providerId) {
    const api = stateHelpers();
    if (!api || !modelCatalog) return;
    if (providerId !== modelDraft.provider) return;
    if (liveModelsFor(providerId)) return;
    if (!api.isProviderConnected(modelCatalog, providerId)) return;
    await fetchModelsForProvider(providerId, { silent: true });
  }

  async function connectProvider() {
    const providerId = modelDraft.provider;
    const provider = catalogProvider(providerId);
    if (!provider) return;
    const isCustom = providerId === "custom";
    const endpoint = isCustom
      ? localEndpointInput
        ? localEndpointInput.value.trim()
        : modelDraft.endpoint
      : provider.defaultEndpoint || "";
    const apiKey = isCustom
      ? localApiKeyInput
        ? localApiKeyInput.value.trim()
        : ""
      : providerApiKeyInput
        ? providerApiKeyInput.value.trim()
        : "";
    const compat = isCustom
      ? (localCompatSelect && localCompatSelect.value) ||
        modelDraft.compatProvider
      : undefined;

    if (isCustom) {
      if (!endpoint) {
        showToast("エンドポイント URL を入力してください", "error");
        return;
      }
      modelDraft.endpoint = endpoint;
      if (compat) modelDraft.compatProvider = compat;
    }

    if (providerConnectBtn) providerConnectBtn.disabled = true;
    const fetchSeq = ++modelFetchSeq;
    try {
      const res = await fetch("/api/providers/connect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: providerId,
          endpoint_url: endpoint,
          api_key: apiKey,
          compat_provider: compat,
        }),
      });
      if (fetchSeq !== modelFetchSeq) return; // endpoint changed / newer fetch owns state
      if (!res.ok) {
        showToast(await readResponseError(res), "error");
        return;
      }
      const body = await res.json();
      if (fetchSeq !== modelFetchSeq) return;
      applyProviderModelsPayload(providerId, body, { silent: false });
      if (providerApiKeyInput) providerApiKeyInput.value = "";
      if (localApiKeyInput) localApiKeyInput.value = "";
      if (body && Array.isArray(body.models) && !modelDraft.model) {
        const first = body.models[0];
        if (first && first.id) modelDraft.model = first.id;
      }
      coerceDraftEffort(stateHelpers());
      renderModelTab();
      if (!body || body.fetched !== false) {
        showToast(
          apiKey || isCustom
            ? "プロバイダーに接続し、モデル一覧を取得しました"
            : "モデル一覧を再取得しました",
        );
      } else if (!body.fetchError) {
        showToast("接続できませんでした。API キーを確認してください", "error");
      }
    } catch (err) {
      if (fetchSeq === modelFetchSeq) reportError(err, "プロバイダー接続");
    } finally {
      if (providerConnectBtn) providerConnectBtn.disabled = false;
    }
  }

  async function applyModelDraft() {
    if (!modelDraft.model) return;
    const isCustom = modelDraft.provider === "custom";
    const applySeq = ++modelApplySeq;
    try {
      const res = await fetch("/api/models/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: modelDraft.provider,
          model: modelDraft.model,
          reasoning_effort: modelDraft.effort,
          ...(isCustom
            ? {
                endpoint_url: modelDraft.endpoint,
                compat_provider: modelDraft.compatProvider,
              }
            : {}),
        }),
      });
      if (applySeq !== modelApplySeq) return; // superseded by a newer apply/endpoint change
      if (!res.ok) {
        showToast(await readResponseError(res), "error");
        return;
      }
      const body = await res.json();
      if (applySeq !== modelApplySeq) return;
      if (body && body.catalog) modelCatalog = body.catalog;
      const provider = catalogProvider(modelDraft.provider);
      const isCloud = !provider || provider.kind !== "local";
      syncModelDraft();
      renderModelTab();
      const modelEl = $("badgeModelText");
      if (modelEl) modelEl.textContent = modelDraft.model || "-";
      const modelBadge = $("badgeModel");
      if (modelBadge) {
        modelBadge.title = `モデル: ${modelDraft.model || "-"}`;
      }
      if (body && body.has_key === false && isCloud) {
        showToast(
          "API キーが未設定です。上の欄から API キーを入力して接続してください",
          "error",
        );
      } else {
        showToast("モデル設定を適用しました");
      }
    } catch (err) {
      if (applySeq === modelApplySeq) reportError(err, "モデル設定の適用");
    }
  }

  function reloadThemeCss() {
    const link = $("user-custom-css");
    if (!link) return;
    const base = "/api/theme/custom.css";
    link.href = `${base}?t=${Date.now()}`;
    showToast("テーマ CSS を再読み込みしました");
  }

  async function loadSettings() {
    let s;
    try {
      const res = await fetch("/api/settings");
      if (!res.ok) throw new Error(`設定の取得に失敗しました (HTTP ${res.status})`);
      s = await res.json();
    } catch (err) {
      reportError(err, "設定の取得");
      return;
    }
    await loadModelCatalog();
    const setValue = (id, value) => {
      const el = $(id);
      if (el) el.value = value;
    };
    setValue("endpoint", s.endpoint_url || "");
    setValue("model", s.model || "");
    setValue("maxTokens", s.max_tokens || 4096);
    setValue("maxSteps", s.max_steps || 60);
    setValue("toolProtocol", s.tool_protocol || "openai");
    const autoCompaction = $("autoCompaction");
    if (autoCompaction) autoCompaction.checked = s.auto_compaction !== false;
    const autoMemory = $("autoMemory");
    if (autoMemory) autoMemory.checked = s.auto_memory !== false;
    const telemetryToggle = $("telemetryToggle");
    if (telemetryToggle) telemetryToggle.checked = s.telemetry !== false;
    setValue("compactionThreshold", s.compaction_threshold_tokens || 180000);
    setValue("applyMode", s.apply_mode || "approval");
    renderApplyMode(s.apply_mode || "approval");
    setValue("bashApprovalSelect", s.bash_approval || "dangerous");
    renderCatalogControls(
      s.provider || "openai-compatible",
      s.model || "",
      s.reasoning_effort || "none",
      s.compat_provider || "openai-compatible",
    );
    setValue("sysAppend", s.system_prompt_append || "");
    setValue("sys", s.system_prompt || "");
    const keyEl = $("key");
    if (keyEl) {
      keyEl.placeholder = s.has_key ? "（保存済み。空欄で変更なし）" : "sk-...";
    }
    if (sidebarVersion) {
      sidebarVersion.textContent = `doppo · v${s.version || "0.2.0"}`;
    }
    renderModelTab();

    const badgeModelText = $("badgeModelText");
    if (badgeModelText) badgeModelText.textContent = s.model || "-";
    const badgeModel = $("badgeModel");
    if (badgeModel) badgeModel.title = `${s.model || "-"} @ ${s.endpoint_url || ""}`;
    const protocolEl = $("composerProtocol");
    if (protocolEl) {
      protocolEl.textContent = (s.tool_protocol || "openai").toUpperCase();
    }
    syncPlaywrightToggle(s.mcp_servers);
    const badgeTurnText = $("badgeTurnText");
    if (badgeTurnText && badgeTurnText.textContent.startsWith("00")) {
      badgeTurnText.textContent = `00 / ${pad2(s.max_steps || 60)}`;
    }
  }

  async function saveSettings() {
    if (settingsError) settingsError.classList.add("hidden");
    const compatValue = $("compatProvider") ? $("compatProvider").value : "";
    try {
      const r = await fetch("/api/settings", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          endpoint_url: $("endpoint") ? $("endpoint").value : "",
          model: $("model") ? $("model").value : "",
          provider: $("provider") ? $("provider").value : undefined,
          ...(compatValue ? { compat_provider: compatValue } : {}),
          reasoning_effort: $("reasoningEffort")
            ? $("reasoningEffort").value
            : undefined,
          api_key: $("key") ? $("key").value : "",
          system_prompt: $("sys") ? $("sys").value : "",
          system_prompt_append: $("sysAppend") ? $("sysAppend").value : "",
          max_tokens: Number($("maxTokens") ? $("maxTokens").value : 0),
          max_steps: Number($("maxSteps") ? $("maxSteps").value : 0),
          tool_protocol: $("toolProtocol") ? $("toolProtocol").value : "openai",
          auto_compaction: $("autoCompaction") ? $("autoCompaction").checked : true,
          auto_memory: $("autoMemory") ? $("autoMemory").checked : true,
          telemetry: $("telemetryToggle") ? $("telemetryToggle").checked : true,
          compaction_threshold_tokens: Number(
            $("compactionThreshold") ? $("compactionThreshold").value : 0,
          ),
          apply_mode: $("applyMode") ? $("applyMode").value : currentApplyMode,
          bash_approval: $("bashApprovalSelect")
            ? $("bashApprovalSelect").value
            : "dangerous",
        }),
      });
      if (!r.ok) {
        if (settingsError) {
          settingsError.textContent = await readResponseError(r);
          settingsError.classList.remove("hidden");
        }
        return;
      }
      const keyEl = $("key");
      if (keyEl) keyEl.value = "";
      await loadSettings();
      closeSettingsModal();
      if (!running) setRunStatus("idle", "保存しました");
    } catch (err) {
      if (settingsError) {
        settingsError.textContent = String(err && err.message ? err.message : err);
        settingsError.classList.remove("hidden");
      } else {
        reportError(err, "設定の保存");
      }
    }
  }

  // =========================================================================
  // Session rendering (replay)
  // =========================================================================

  function buildHistoryPage(msgs, startIndex, endIndex) {
    const fragment = document.createDocumentFragment();
    let turn = null;
    function getTurn() {
      if (!turn) {
        turn = buildAgentTurn();
        fragment.appendChild(turn.el);
      }
      return turn;
    }
    for (let msgIndex = startIndex; msgIndex < endIndex; msgIndex++) {
      const m = msgs[msgIndex];
      if (m.role === "user") {
        const text = String(m.content || "");
        if (text.startsWith("[COMPACTED CONVERSATION SUMMARY]")) {
          const summaryBody = text
            .replace(/^\[COMPACTED CONVERSATION SUMMARY\][\s\S]*?\n\n/, "")
            .trim();
          getTurn().addCompaction({
            turn: 0,
            beforeTokens: 0,
            afterTokens: 0,
            summary: summaryBody || text,
          });
        } else if (text.startsWith("TOOL RESULT (")) {
          const firstNl = text.indexOf("\n");
          const headerLine = firstNl === -1 ? text : text.slice(0, firstNl);
          const toolName = headerLine.replace(/^TOOL RESULT \((.+)\)$/, "$1");
          const out = firstNl === -1 ? "" : text.slice(firstNl + 1);
          const turn = getTurn();
          turn.startTool(null, toolName, "");
          turn.completeTool({
            name: toolName,
            output: out,
            ok: !out.startsWith("ERROR:"),
          });
        } else {
          turn?.finish();
          turn = null;
          fragment.appendChild(buildUserBubble(text, undefined, m.images));
        }
      } else if (m.role === "assistant") {
        const turn = getTurn();
        const visible = stripToolUseTags(m.content || "");
        if (visible) turn.addTextBlock(visible);
      } else if (m.role === "tool") {
        const turn = getTurn();
        turn.startTool(null, m.name || "tool", "");
        turn.completeTool({
          name: m.name || "tool",
          output: m.output || "",
          ok: !String(m.output || "").startsWith("ERROR:"),
        });
      } else if (m.role === "system") {
        getTurn().appendAlert(m.content || "", false);
      }
    }
    turn?.finish();
    return fragment;
  }

  function renderHistory(msgs) {
    let startIndex = Math.max(0, msgs.length - REPLAY_PAGE_SIZE);
    if (startIndex > 0) {
      const olderBar = document.createElement("div");
      olderBar.className = "timeline-older";
      const olderBtn = document.createElement("button");
      olderBtn.type = "button";
      olderBtn.className = "btn btn-secondary timeline-older-btn";
      const updateLabel = () => {
        olderBtn.textContent = `以前の ${startIndex} 件のメッセージを表示`;
      };
      updateLabel();
      olderBtn.addEventListener("click", () => {
        const endIndex = startIndex;
        startIndex = Math.max(0, endIndex - REPLAY_PAGE_SIZE);
        const wasAutoScrolling = autoScroll;
        autoScroll = false;
        const page = buildHistoryPage(msgs, startIndex, endIndex);
        const oldHeight = logEl?.scrollHeight ?? 0;
        const oldTop = logEl?.scrollTop ?? 0;
        olderBar.after(page);
        if (startIndex > 0) updateLabel();
        else olderBar.remove();
        if (logEl) {
          const previous = logEl.style.scrollBehavior;
          logEl.style.scrollBehavior = "auto";
          logEl.scrollTop = Math.max(0, oldTop + logEl.scrollHeight - oldHeight);
          logEl.style.scrollBehavior = previous;
        }
        autoScroll = wasAutoScrolling;
      });
      olderBar.appendChild(olderBtn);
      timelineInner.appendChild(olderBar);
    }
    timelineInner.appendChild(buildHistoryPage(msgs, startIndex, msgs.length));
  }

  async function renderSession() {
    // A session render supersedes any in-flight run for the previous thread.
    abortActiveRun();
    const seq = ++sessionRenderSeq;
    let msgs = [];
    let inspector = null;
    try {
      const [sessionRes, inspectorRes] = await Promise.all([
        fetch("/api/session"),
        fetch("/api/inspector").catch(() => null),
      ]);
      if (!sessionRes.ok) {
        throw new Error(`セッションの取得に失敗しました (HTTP ${sessionRes.status})`);
      }
      msgs = await sessionRes.json();
      if (inspectorRes?.ok) {
        try {
          inspector = await inspectorRes.json();
        } catch {
          inspector = null; // inspector is optional; keep replay working
        }
      }
    } catch (err) {
      if (seq === sessionRenderSeq) reportError(err, "セッションの読み込み");
      return;
    }

    // A newer render started while we were fetching: drop this stale result.
    if (seq !== sessionRenderSeq) return;
    if (!timelineInner) return;

    // Stop timers before the turn DOM is discarded, otherwise the interval and
    // pending render callbacks leak onto a detached tree.
    sweepThinkingSpinners();
    if (currentTurn && currentTurn.renderTimer) {
      clearTimeout(currentTurn.renderTimer);
      currentTurn.renderTimer = null;
    }
    if (scrollRafId) {
      cancelAnimationFrame(scrollRafId);
      scrollRafId = 0;
    }
    pendingScrollForce = false;
    timelineInner.innerHTML = "";
    if (emptyStateEl) timelineInner.appendChild(emptyStateEl);
    currentTurn = null;
    // Replay must never show a spinner; settle any leftover state first.
    runState = "idle";
    lastRunHadError = false;
    // The previous thread's goal must not linger while this one loads.
    renderGoalState(null);
    setRunStatus("idle", "待機中");
    updateSidebarRunStatus();

    if (Array.isArray(msgs) && msgs.length > 0) {
      // Replay in one batch: suppress per-item scroll/layout reads while the
      // timeline is being rebuilt, then jump to the bottom once at the end.
      autoScroll = false;
      hideEmptyState();
      renderHistory(msgs);
    } else {
      showEmptyState();
    }

    if (inspector) {
      renderScratchpad(inspector.scratchpad, inspector.scratchpadUpdatedAt);
      updateTurnBadge(
        inspector.lastTurn || 0,
        inspector.maxSteps || 60,
        inspector.totalUsage,
        inspector.cost,
      );
      if (inspector.checkpoints) {
        renderCheckpoints(inspector.checkpoints);
      }
      updateCircuitBadge(inspector.circuitState);
      // Even a null goal is authoritative for this thread: clear stale fields.
      renderGoalState(inspector.goal || null);
      if (goalSaveBtn) goalSaveBtn.disabled = true;
    }
    autoScroll = true;
    scrollToBottom(true);
    void loadWorkspaceChanges();
    if (!inspector) void loadGoalPanel();
  }

  // =========================================================================
  // Run / stop
  // =========================================================================

  // Cancels an in-flight /api/run SSE stream (thread switch/new/reset). The
  // aborted stream's `finally` detects it is no longer the current run and does
  // not touch the replacement timeline or composer.
  function abortActiveRun() {
    clearBashApprovals();
    const controller = runAbortController;
    if (!controller) return;
    runAbortController = null;
    try {
      controller.abort();
    } catch {
      // ignore
    }
    // The aborted stream's `finally` is now stale (runAbortController no longer
    // matches), so settle the composer/timeline here. This also lets a new
    // thread start a fresh run immediately instead of looking "running".
    submitInFlight = false;
    if (currentTurn) finalizeCurrentTurn();
    transitionRunState(null, { streamEnd: true });
    const pill = $("statusPill");
    if (pill && pill.dataset.state === "running") {
      setRunStatus("idle", "待機中");
    }
    setComposerRunning(false);
  }

  async function runOrStop(overrideText) {
    if (running) {
      try {
        const res = await fetch("/api/stop", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
        });
        if (!res.ok) showToast(await res.text(), "error");
      } catch (err) {
        reportError(err, "停止リクエスト");
      }
      clearBashApprovals();
      return;
    }
    if (submitInFlight) return;
    const text = (
      overrideText !== undefined ? overrideText : inputEl ? inputEl.value : ""
    ).trim();
    const images = overrideText !== undefined ? [] : composerImages.slice();
    if (!text && images.length === 0) return;

    submitInFlight = true;
    if (inputEl) inputEl.value = "";
    if (images.length > 0) {
      composerImages.length = 0;
      renderComposerAttachments();
    }
    autoResizeInput();
    autoScroll = true;
    appendUserBubble(text || `画像 ${images.length} 枚`, undefined, images);
    createAgentTurnBlock();

    lastRunHadError = false;
    setComposerRunning(true);
    setRunStatus("running", "実行中");
    transitionRunState({ type: "run-start" });

    const controller = new AbortController();
    runAbortController = controller;
    let reader = null;
    let streamDrained = false;
    let runSettled = false;
    const settleRun = () => {
      if (runSettled) return;
      runSettled = true;
      submitInFlight = false;
      clearBashApprovals();
      finalizeCurrentTurn();
      transitionRunState(null, { streamEnd: true });
      const pill = $("statusPill");
      if (pill?.dataset.state === "running") setRunStatus("idle", "待機中");
      setComposerRunning(false);
      void loadWorkspaceChanges();
      void loadThreads();
    };

    try {
      const resp = await fetch("/api/run", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text,
          ...(images.length > 0
            ? {
                images: images.map(({ mediaType, base64, name }) => ({
                  mediaType,
                  base64,
                  label: name,
                })),
              }
            : {}),
        }),
        signal: controller.signal,
      });
      if (runAbortController !== controller) return;
      void loadThreads();

      if (!resp.ok || !resp.body) {
        let message = await resp.text();
        if (runAbortController !== controller) return;
        try {
          const parsed = JSON.parse(message);
          if (parsed && typeof parsed.error === "string") message = parsed.error;
        } catch {
          // not JSON; keep the raw text
        }
        ensureCurrentTurn().appendAlert(message, true);
        lastRunHadError = true;
        setRunStatus("error", "エラー");
        finalizeCurrentTurn();
        return;
      }

      reader = resp.body.getReader();
      const dec = new TextDecoder();
      let buf = "";

      const parseBlock = (block) =>
        block
          .split(/\r?\n/)
          .filter((l) => l.startsWith("data:"))
          .map((l) => l.slice(5).trim())
          .join("\n");
      const dispatch = (data) => {
        if (!data) return;
        try {
          const event = JSON.parse(data);
          handleEvent(event);
          // A title update can arrive after the agent finishes. Keep reading
          // the stream while letting the user submit the next message.
          if (event.type === "done") settleRun();
        } catch {
          // ignore malformed SSE chunk
        }
      };
      const drainBuffer = (flush) => {
        let match;
        while ((match = /\r?\n\r?\n/.exec(buf))) {
          const block = buf.slice(0, match.index);
          buf = buf.slice(match.index + match[0].length);
          dispatch(parseBlock(block));
        }
        // A final frame may lack the trailing blank line at EOF.
        if (flush && buf.trim()) {
          dispatch(parseBlock(buf));
          buf = "";
        }
      };

      for (;;) {
        const { done, value } = await reader.read();
        if (runAbortController !== controller) return;
        if (done) {
          // Flush any buffered partial multibyte sequence, then parse the tail.
          buf += dec.decode();
          drainBuffer(true);
          break;
        }
        buf += dec.decode(value, { stream: true });
        drainBuffer(false);
      }
      // The stream ended on its own: nothing left to cancel.
      streamDrained = true;
    } catch (e) {
      // Aborting is expected when the user switches/creates/resets a thread.
      if (!(e && e.name === "AbortError") && runAbortController === controller) {
        lastRunHadError = true;
        ensureCurrentTurn().appendAlert(String(e), true);
        setRunStatus("error", "エラー");
        finalizeCurrentTurn();
      }
    } finally {
      const isCurrentRun = runAbortController === controller;
      // Early exit (aborted/superseded run, mid-stream error): close the
      // underlying stream so the server connection does not linger open.
      if (!streamDrained && reader) {
        try {
          reader.cancel()?.catch(() => undefined);
        } catch {
          // reader already released/detached
        }
      }
      try {
        reader?.releaseLock();
      } catch {
        // reader already released/detached
      }
      // A stale run (aborted by a thread switch, or superseded by a newer run)
      // must not finalize the new timeline, clear submitInFlight, or reset the
      // composer/pill.
      if (isCurrentRun) {
        runAbortController = null;
        settleRun();
      }
    }
  }

  // =========================================================================
  // Modals, tabs, listeners
  // =========================================================================

  function openSettingsModal() {
    if (!settingsModal) return;
    if (!settingsModal.classList.contains("hidden")) {
      const endpoint = $("endpoint");
      if (endpoint) endpoint.focus();
      return;
    }
    settingsReturnFocus =
      document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (settingsError) settingsError.classList.add("hidden");
    settingsModal.classList.remove("hidden");
    void loadSettings();
    const endpoint = $("endpoint");
    if (endpoint) endpoint.focus();
  }

  function closeSettingsModal() {
    if (!settingsModal || settingsModal.classList.contains("hidden")) return;
    settingsModal.classList.add("hidden");
    const el = settingsReturnFocus;
    settingsReturnFocus = null;
    if (el && document.contains(el) && typeof el.focus === "function") el.focus();
  }

  function selectInspectorTab(tab) {
    const panels = {
      scratchpad: [panelScratchpad, tabScratchpad],
      files: [panelFiles, tabFiles],
      goal: [panelGoal, tabGoal],
      model: [panelModel, tabModel],
    };
    for (const [key, [panel, button]] of Object.entries(panels)) {
      if (!panel || !button) continue;
      const active = key === tab;
      panel.classList.toggle("hidden", !active);
      button.dataset.active = String(active);
    }
    if (tab === "model") renderModelTab();
  }

  function autoResizeInput() {
    if (!inputEl) return;
    inputEl.style.height = "auto";
    inputEl.style.height = `${Math.min(200, Math.max(44, inputEl.scrollHeight))}px`;
    syncSendButtonState();
  }

  function imageFilesFrom(dataTransfer) {
    const out = [];
    if (!dataTransfer) return out;
    for (const f of Array.from(dataTransfer.files || [])) {
      if (f && f.type.startsWith("image/")) out.push(f);
    }
    if (out.length) return out;
    for (const item of Array.from(dataTransfer.items || [])) {
      if (item && item.kind === "file" && item.type.startsWith("image/")) {
        const f = item.getAsFile();
        if (f) out.push(f);
      }
    }
    return out;
  }

  function readComposerImage(file) {
    return new Promise((resolve, reject) => {
      if (!file || !/^image\/(png|jpeg|webp|gif)$/.test(file.type)) {
        reject(new Error("PNG / JPG / WebP / GIF のみ添付できます"));
        return;
      }
      if (file.size > MAX_IMAGE_BYTES) {
        reject(new Error("画像は 1 枚 4MB までです"));
        return;
      }
      if (composerImages.length >= MAX_COMPOSER_IMAGES) {
        reject(new Error(`画像は ${MAX_COMPOSER_IMAGES} 枚までです`));
        return;
      }
      const reader = new FileReader();
      reader.onerror = () => reject(new Error("画像の読み込みに失敗しました"));
      reader.onload = () => {
        const dataUrl = String(reader.result || "");
        const comma = dataUrl.indexOf(",");
        if (comma < 0) {
          reject(new Error("画像の読み込みに失敗しました"));
          return;
        }
        resolve({
          id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
          name: file.name || "pasted-image",
          mediaType: file.type,
          base64: dataUrl.slice(comma + 1),
          dataUrl,
        });
      };
      reader.readAsDataURL(file);
    });
  }

  function renderComposerAttachments() {
    if (!composerAttachments) return;
    composerAttachments.textContent = "";
    for (const img of composerImages) {
      const cell = document.createElement("div");
      cell.className = "composer-attachment";
      cell.title = img.name;

      const thumb = document.createElement("img");
      thumb.src = img.dataUrl;
      thumb.alt = "";

      const remove = document.createElement("button");
      remove.type = "button";
      remove.className = "composer-attachment-remove";
      remove.textContent = "×";
      remove.title = "画像を削除";
      remove.setAttribute("aria-label", `${img.name} を削除`);
      remove.addEventListener("click", () => {
        const i = composerImages.findIndex((x) => x.id === img.id);
        if (i >= 0) composerImages.splice(i, 1);
        renderComposerAttachments();
      });

      cell.append(thumb, remove);
      composerAttachments.appendChild(cell);
    }
    composerAttachments.classList.toggle("hidden", composerImages.length === 0);
    syncSendButtonState();
  }

  async function addComposerFiles(files) {
    for (const file of Array.from(files || [])) {
      if (!file || !file.type.startsWith("image/")) continue;
      try {
        if (composerImages.length >= MAX_COMPOSER_IMAGES) {
          showToast(`画像は ${MAX_COMPOSER_IMAGES} 枚までです`, "error");
          break;
        }
        composerImages.push(await readComposerImage(file));
      } catch (err) {
        showToast(err && err.message ? err.message : String(err), "error");
      }
    }
    renderComposerAttachments();
  }

  function appendSteerQueuedBubble(text, images) {
    hideEmptyState();
    const row = document.createElement("div");
    row.className = "msg-user msg-user-steer";
    row.dataset.steer = "queued";

    const bubble = document.createElement("div");
    bubble.className = "msg-user-bubble";
    if (Array.isArray(images) && images.length > 0) {
      const strip = document.createElement("div");
      strip.className = "msg-user-images";
      for (const img of images) {
        if (!img.dataUrl) continue;
        const el = document.createElement("img");
        el.className = "msg-user-thumb";
        el.src = img.dataUrl;
        el.alt = img.name || "添付画像";
        strip.appendChild(el);
      }
      if (strip.childNodes.length > 0) bubble.appendChild(strip);
    }
    if (text) {
      const textEl = document.createElement("div");
      textEl.textContent = text;
      bubble.appendChild(textEl);
    }

    const meta = document.createElement("div");
    meta.className = "msg-user-meta";
    meta.textContent = `STEER · 割り込み待機 · ${formatTime(new Date().toISOString())}`;

    row.append(bubble, meta);
    timelineInner.appendChild(row);
    scrollToBottom();
  }

  async function sendSteering() {
    if (!running || steerInFlight || !hasComposerPayload()) return;
    // Capture the submitted payload and thread BEFORE awaiting: the user may
    // keep typing (or switch threads) while the steer request is in flight.
    const text = (inputEl ? inputEl.value : "").trim();
    const images = composerImages.slice();
    const threadId = activeThreadId;
    steerInFlight = true;
    try {
      const res = await fetch("/api/run/steer", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text,
          ...(images.length > 0
            ? {
                images: images.map(({ mediaType, base64, name }) => ({
                  mediaType,
                  base64,
                  label: name,
                })),
              }
            : {}),
        }),
      });
      if (!res.ok) {
        let msg = await res.text();
        try {
          const parsed = JSON.parse(msg);
          if (parsed && parsed.error) msg = parsed.error;
        } catch {
          // keep raw
        }
        showToast(msg, "error");
        return;
      }
      // The steer was accepted: clear the composer only of what was actually
      // submitted. Text typed while awaiting stays; images attached while
      // awaiting stay. If the user switched threads mid-flight, touch nothing.
      if (threadId !== activeThreadId) return;
      if (inputEl && inputEl.value.trim() === text) {
        inputEl.value = "";
      }
      if (images.length > 0) {
        for (const img of images) {
          const idx = composerImages.indexOf(img);
          if (idx !== -1) composerImages.splice(idx, 1);
        }
        renderComposerAttachments();
      }
      autoResizeInput();
      appendSteerQueuedBubble(text || `画像 ${images.length} 枚`, images);
    } catch (err) {
      reportError(err, "割り込み送信");
    } finally {
      steerInFlight = false;
    }
  }

  // Shared by the Enter key handler and the send/stop button so slash commands
  // behave identically no matter how the composer is submitted.
  function handleSubmit() {
    if (running) {
      if (hasComposerPayload()) void sendSteering();
      else void runOrStop();
      return;
    }
    const value = inputEl ? inputEl.value : "";
    if (value.trim().startsWith("/") && composerImages.length === 0) {
      closeSlashMenu();
      if (inputEl) inputEl.value = "";
      autoResizeInput();
      runSlashCommand(value).catch((err) => reportError(err, "コマンド実行"));
      return;
    }
    void runOrStop();
  }

  if (sendOrStopBtn) sendOrStopBtn.addEventListener("click", () => handleSubmit());
  if (inputEl) {
    inputEl.addEventListener("input", () => {
      autoResizeInput();
      void updateSlashMenu();
    });
    inputEl.addEventListener("paste", (e) => {
      const files = imageFilesFrom(e.clipboardData);
      if (!files.length) return;
      e.preventDefault();
      void addComposerFiles(files);
    });
    inputEl.addEventListener("blur", () => {
      // Let click-driven completion win over the blur.
      setTimeout(() => closeSlashMenu(), 120);
    });
    inputEl.addEventListener("keydown", (e) => {
      // IME composition: never treat Enter/arrows/Tab as command navigation.
      if (e.isComposing || e.keyCode === 229) return;
      if (handleSlashKeys(e)) return;
      if (e.key === "Enter" && !e.shiftKey) {
        e.preventDefault();
        if (running) {
          if (hasComposerPayload()) void sendSteering();
        } else {
          handleSubmit();
        }
      }
    });
  }

  if (composerAttachBtn && composerImageInput) {
    composerAttachBtn.addEventListener("click", () => {
      closeComposerToolsMenu();
      composerImageInput.value = "";
      composerImageInput.click();
    });
    composerImageInput.addEventListener("change", () => {
      void addComposerFiles(composerImageInput.files);
    });
  }

  if (composerBox) {
    composerBox.addEventListener("dragover", (e) => {
      if (!Array.from(e.dataTransfer?.types || []).includes("Files")) return;
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = "copy";
      composerBox.dataset.drag = "true";
    });
    composerBox.addEventListener("dragleave", (e) => {
      if (!(e.relatedTarget instanceof Node) || !composerBox.contains(e.relatedTarget)) {
        delete composerBox.dataset.drag;
      }
    });
    composerBox.addEventListener("drop", (e) => {
      delete composerBox.dataset.drag;
      const files = imageFilesFrom(e.dataTransfer);
      if (!files.length) return;
      e.preventDefault();
      void addComposerFiles(files);
    });
  }

  let workspaceMenuOpenSeq = 0;

  function closeComposerToolsMenu({ restoreFocus = false } = {}) {
    if (!composerToolsMenu || composerToolsMenu.classList.contains("hidden")) return;
    composerToolsMenu.classList.add("hidden");
    if (composerPlusBtn) {
      composerPlusBtn.setAttribute("aria-expanded", "false");
      if (restoreFocus) composerPlusBtn.focus();
    }
  }

  document.addEventListener("click", (e) => {
    const chip = e.target.closest("[data-quick-prompt]");
    if (chip && !running) {
      const prompt = chip.getAttribute("data-quick-prompt");
      if (prompt) void runOrStop(prompt);
      return;
    }
    if (
      composerToolsMenu &&
      composerPlusBtn &&
      !composerToolsMenu.classList.contains("hidden") &&
      !composerToolsMenu.contains(e.target) &&
      !composerPlusBtn.contains(e.target)
    ) {
      closeComposerToolsMenu();
    }
    if (
      workspaceMenu &&
      workspaceTriggerBtn &&
      !workspaceMenu.classList.contains("hidden") &&
      !workspaceMenu.contains(e.target) &&
      !workspaceTriggerBtn.contains(e.target)
    ) {
      workspaceMenuOpenSeq++;
      workspaceMenu.classList.add("hidden");
    }
  });

  if (composerPlusBtn && composerToolsMenu) {
    composerPlusBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      workspaceMenuOpenSeq++;
      const willOpen = composerToolsMenu.classList.contains("hidden");
      if (workspaceMenu) workspaceMenu.classList.add("hidden");
      if (composerModelMenu && !composerModelMenu.classList.contains("hidden")) {
        composerModelMenu.classList.add("hidden");
        if (composerModelTriggerBtn) {
          composerModelTriggerBtn.setAttribute("aria-expanded", "false");
        }
      }
      composerToolsMenu.classList.toggle("hidden", !willOpen);
      composerPlusBtn.setAttribute("aria-expanded", String(willOpen));
    });
  }

  if (composerSlashTriggerBtn && inputEl) {
    composerSlashTriggerBtn.addEventListener("click", () => {
      workspaceMenuOpenSeq++;
      closeComposerToolsMenu();
      if (!inputEl.value.trim()) {
        inputEl.value = "/";
      } else if (!inputEl.value.startsWith("/")) {
        inputEl.value = `/${inputEl.value}`;
      }
      inputEl.focus();
      inputEl.setSelectionRange(inputEl.value.length, inputEl.value.length);
      inputEl.dispatchEvent(new Event("input", { bubbles: true }));
    });
  }

  if (newThreadBtn) {
    newThreadBtn.addEventListener("click", async () => {
      const seq = beginThreadsUserOp();
      try {
        abortActiveRun();
        const res = await fetch("/api/threads", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
        });
        if (seq !== threadsLoadSeq) return;
        if (!res.ok) {
          reportError(new Error(`HTTP ${res.status}`), "新規スレッド作成");
          return;
        }
        if (!applyThreadList(seq, await res.json())) return;
        await renderSession();
        lastRunHadError = false;
        transitionRunState(null, { streamEnd: true });
        setRunStatus("idle", "待機中");
        if (inputEl) inputEl.focus();
      } catch (err) {
        if (seq === threadsLoadSeq) reportError(err, "新規スレッド作成");
      } finally {
        endThreadsUserOp();
      }
    });
  }

  if (resetBtn) {
    resetBtn.addEventListener("click", async () => {
      try {
        abortActiveRun();
        const res = await fetch("/api/reset", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
        });
        if (!res.ok) {
          reportError(new Error(`HTTP ${res.status}`), "スレッドのクリア");
          return;
        }
        await Promise.all([loadThreads(), renderSession()]);
        lastRunHadError = false;
        transitionRunState(null, { streamEnd: true });
        setRunStatus("idle", "クリアしました");
      } catch (err) {
        reportError(err, "スレッドのクリア");
      }
    });
  }

  if (headerStopBtn) {
    headerStopBtn.addEventListener("click", async () => {
      // Stopping an idle run is a no-op; never fake a "停止" status for it.
      if (!running) return;
      try {
        const res = await fetch("/api/stop", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
        });
        if (!res.ok) {
          showToast(await res.text(), "error");
          return;
        }
        transitionRunState({ type: "abort" });
        setRunStatus("idle", "停止");
      } catch (err) {
        reportError(err, "停止リクエスト");
      }
    });
  }

  if (workspaceCategoryToggle && workspaceCategory) {
    workspaceCategoryToggle.addEventListener("click", () => {
      const collapsed = workspaceCategory.dataset.collapsed === "true";
      workspaceCategory.dataset.collapsed = String(!collapsed);
      workspaceCategoryToggle.setAttribute(
        "aria-expanded",
        String(collapsed),
      );
    });
  }

  if (workspaceTriggerBtn && workspaceMenu) {
    workspaceTriggerBtn.addEventListener("click", async (e) => {
      e.stopPropagation();
      closeComposerToolsMenu();
      if (workspaceMenu.classList.contains("hidden")) {
        const seq = ++workspaceMenuOpenSeq;
        await loadWorkspaces();
        if (seq !== workspaceMenuOpenSeq) return;
        workspaceMenu.classList.remove("hidden");
      } else {
        workspaceMenuOpenSeq++;
        workspaceMenu.classList.add("hidden");
      }
    });
  }

  if (wsCreateBtn) wsCreateBtn.addEventListener("click", () => openWorkspaceModal("create"));
  if (wsSelectLocalBtn) wsSelectLocalBtn.addEventListener("click", () => openWorkspaceModal("select"));
  if (wsModalCloseBtn) wsModalCloseBtn.addEventListener("click", closeWorkspaceModal);
  if (wsModalCancelBtn) wsModalCancelBtn.addEventListener("click", closeWorkspaceModal);
  if (wsModalSubmitBtn) wsModalSubmitBtn.addEventListener("click", submitWorkspaceModal);
  if (wsModalInput) {
    wsModalInput.addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter") {
        e.preventDefault();
        void submitWorkspaceModal();
      }
    });
  }
  if (workspaceModal) {
    workspaceModal.addEventListener("click", (e) => {
      if (e.target === workspaceModal) closeWorkspaceModal();
    });
  }

  if (openSettingsBtn) openSettingsBtn.addEventListener("click", openSettingsModal);
  if (closeSettingsBtn) closeSettingsBtn.addEventListener("click", closeSettingsModal);
  if (cancelSettingsBtn) cancelSettingsBtn.addEventListener("click", closeSettingsModal);
  if (saveSettingsBtn) saveSettingsBtn.addEventListener("click", saveSettings);
  if ($("provider")) {
    $("provider").addEventListener("change", () => {
      const provider = catalogProvider($("provider").value);
      if (provider && provider.defaultEndpoint) {
        $("endpoint").value = provider.defaultEndpoint;
      }
      renderCatalogControls(
        $("provider").value,
        $("model").value,
        "none",
        $("compatProvider") ? $("compatProvider").value : undefined,
      );
    });
  }
  if ($("compatProvider")) {
    $("compatProvider").addEventListener("change", () => {
      renderCatalogControls(
        $("provider").value,
        $("model").value,
        $("reasoningEffort") ? $("reasoningEffort").value : "none",
        $("compatProvider").value,
      );
    });
  }
  if ($("model")) {
    $("model").addEventListener("input", () => {
      renderCatalogControls(
        $("provider").value,
        $("model").value,
        $("reasoningEffort") ? $("reasoningEffort").value : "none",
        $("compatProvider") ? $("compatProvider").value : undefined,
      );
    });
  }
  if (settingsModal) {
    settingsModal.addEventListener("click", (e) => {
      if (e.target === settingsModal) closeSettingsModal();
    });
  }
  if (bashApprovalModal) {
    bashApprovalModal.addEventListener("click", (e) => {
      if (e.target === bashApprovalModal) {
        void resolveBashApproval(false, "ユーザーにより拒否されました");
      }
    });
  }
  if (bashApprovalApprove) {
    bashApprovalApprove.addEventListener("click", () => void resolveBashApproval(true));
  }
  if (bashApprovalDeny) {
    bashApprovalDeny.addEventListener("click", () =>
      void resolveBashApproval(false, "ユーザーにより拒否されました"),
    );
  }

  function visibleModal() {
    if (bashApprovalModal && !bashApprovalModal.classList.contains("hidden")) {
      return bashApprovalModal;
    }
    if (settingsModal && !settingsModal.classList.contains("hidden")) {
      return settingsModal;
    }
    if (workspaceModal && !workspaceModal.classList.contains("hidden")) {
      return workspaceModal;
    }
    return null;
  }

  // Keep Tab focus inside an open dialog instead of leaking to the app behind.
  function trapModalTab(e) {
    const modal = visibleModal();
    if (!modal) return false;
    const focusables = Array.from(
      modal.querySelectorAll(
        'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
      ),
    ).filter((el) => el.getClientRects().length > 0);
    if (focusables.length === 0) return false;
    const first = focusables[0];
    const last = focusables[focusables.length - 1];
    const active = document.activeElement;
    if (!modal.contains(active)) {
      e.preventDefault();
      (e.shiftKey ? last : first).focus();
      return true;
    }
    if (e.shiftKey && active === first) {
      e.preventDefault();
      last.focus();
      return true;
    }
    if (!e.shiftKey && active === last) {
      e.preventDefault();
      first.focus();
      return true;
    }
    return false;
  }

  document.addEventListener("keydown", (e) => {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.key === "Tab" && trapModalTab(e)) return;
    if (e.key === "Escape") {
      if (bashApprovalModal && !bashApprovalModal.classList.contains("hidden")) {
        void resolveBashApproval(false, "ユーザーにより拒否されました");
        return;
      }
      if (settingsModal && !settingsModal.classList.contains("hidden")) {
        closeSettingsModal();
        return;
      }
      if (workspaceModal && !workspaceModal.classList.contains("hidden")) {
        closeWorkspaceModal();
        return;
      }
      if (composerToolsMenu && !composerToolsMenu.classList.contains("hidden")) {
        closeComposerToolsMenu({ restoreFocus: true });
        return;
      }
      if (composerModelMenu && !composerModelMenu.classList.contains("hidden")) {
        closeComposerModelMenu();
        if (composerModelTriggerBtn) composerModelTriggerBtn.focus();
        return;
      }
      if (workspaceMenu && !workspaceMenu.classList.contains("hidden")) {
        workspaceMenuOpenSeq++;
        workspaceMenu.classList.add("hidden");
        if (composerPlusBtn) composerPlusBtn.focus();
        return;
      }
      if (slashMenu && !slashMenu.classList.contains("hidden")) {
        closeSlashMenu();
        if (inputEl) inputEl.focus();
        return;
      }
      if (
        threadSidebar &&
        mobileSidebarMq.matches &&
        threadSidebar.classList.contains("open")
      ) {
        setSidebarOpen(false, { restoreFocus: true });
        return;
      }
      if (
        inspectorPane &&
        overlayInspectorMq.matches &&
        inspectorPane.classList.contains("open")
      ) {
        setInspectorOpen(false, { restoreFocus: true });
      }
    }
  });

  if (tabScratchpad) tabScratchpad.addEventListener("click", () => selectInspectorTab("scratchpad"));
  if (tabFiles) tabFiles.addEventListener("click", () => selectInspectorTab("files"));
  if (tabGoal) tabGoal.addEventListener("click", () => selectInspectorTab("goal"));
  if (tabModel) tabModel.addEventListener("click", () => selectInspectorTab("model"));

  if (modelSearch) {
    modelSearch.addEventListener("input", () => {
      modelDraft.query = modelSearch.value;
      renderModelTab();
    });
  }
  if (modelCustomInput) {
    modelCustomInput.addEventListener("input", () => {
      modelDraft.model = modelCustomInput.value.trim();
      renderModelTab();
    });
  }
  if (modelApplyBtn) {
    modelApplyBtn.addEventListener("click", () => void applyModelDraft());
  }
  if (reloadThemeBtn) {
    reloadThemeBtn.addEventListener("click", reloadThemeCss);
  }
  if (providerConnectBtn) {
    providerConnectBtn.addEventListener("click", () => void connectProvider());
  }
  if (refreshModelsBtn) {
    refreshModelsBtn.addEventListener("click", () => {
      void fetchModelsForProvider(modelDraft.provider, { force: true });
    });
  }
  if (localEndpointInput) {
    localEndpointInput.addEventListener("input", () => {
      const nextEndpoint = localEndpointInput.value.trim();
      if (modelDraft.endpoint !== nextEndpoint) {
        modelDraft.endpoint = nextEndpoint;
        delete liveModelsByProvider.custom;
        // Invalidate any in-flight fetch/apply bound to the OLD endpoint so a
        // late response cannot overwrite fresh state or repopulate the old
        // custom model list.
        modelFetchSeq += 1;
        modelApplySeq += 1;
      }
    });
  }
  if (localCompatSelect) {
    localCompatSelect.addEventListener("change", () => {
      modelDraft.compatProvider = localCompatSelect.value;
      coerceDraftEffort(stateHelpers());
      renderModelTab();
    });
  }
  let playwrightEnabled = true;

  function syncPlaywrightToggle(mcpServers) {
    if (Array.isArray(mcpServers)) {
      const pw = mcpServers.find((srv) => srv && srv.name === "playwright");
      playwrightEnabled = pw ? Boolean(pw.enabled) : false;
    }
    if (!playwrightToggleBtn) return;
    playwrightToggleBtn.dataset.enabled = String(playwrightEnabled);
    playwrightToggleBtn.setAttribute("aria-pressed", String(playwrightEnabled));
    if (playwrightStateLabel) {
      playwrightStateLabel.textContent = playwrightEnabled ? "ON" : "OFF";
    }
    playwrightToggleBtn.title = playwrightEnabled
      ? "Playwright MCP: ON（クリックで OFF — コードレビュー等のトークン節約）"
      : "Playwright MCP: OFF（クリックで ON — ブラウザ操作ツールを有効化）";
  }

  async function togglePlaywrightMcp() {
    if (!playwrightToggleBtn || playwrightToggleBtn.disabled) return;
    const nextEnabled = !playwrightEnabled;
    playwrightToggleBtn.disabled = true;
    try {
      const res = await fetch("/api/mcp/toggle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: "playwright", enabled: nextEnabled }),
      });
      if (!res.ok) {
        showToast(await readResponseError(res), "error");
        return;
      }
      const body = await res.json();
      syncPlaywrightToggle(body && body.mcp_servers);
      showToast(
        playwrightEnabled
          ? "Playwright MCP を ON にしました"
          : "Playwright MCP を OFF にしました（トークン節約）",
      );
    } catch (err) {
      reportError(err, "Playwright MCP の切替");
    } finally {
      playwrightToggleBtn.disabled = false;
    }
  }

  if (playwrightToggleBtn) {
    playwrightToggleBtn.addEventListener("click", () => void togglePlaywrightMcp());
  }

  // ---------------------------------------------------------------------
  // Composer quick model & effort selector
  // ---------------------------------------------------------------------
  const composerModelPicker = { provider: "", query: "" };

  function closeComposerModelMenu() {
    if (!composerModelMenu) return;
    composerModelMenu.classList.add("hidden");
    if (composerModelTriggerBtn) {
      composerModelTriggerBtn.setAttribute("aria-expanded", "false");
    }
  }

  function openComposerModelMenu() {
    if (!composerModelMenu) return;
    if (workspaceMenu) workspaceMenu.classList.add("hidden");
    closeSlashMenu();
    const cur = (modelCatalog && modelCatalog.current) || {};
    composerModelPicker.provider = cur.provider || modelDraft.provider || "openai-compatible";
    composerModelPicker.query = "";
    if (composerModelSearch) composerModelSearch.value = "";
    composerModelMenu.classList.remove("hidden");
    if (composerModelTriggerBtn) {
      composerModelTriggerBtn.setAttribute("aria-expanded", "true");
    }
    renderComposerModelMenu();
    // Auto-fetch live models if this provider is connected and not yet loaded.
    const api = stateHelpers();
    if (
      api &&
      modelCatalog &&
      !liveModelsFor(composerModelPicker.provider) &&
      api.isProviderConnected(modelCatalog, composerModelPicker.provider)
    ) {
      void fetchModelsForProvider(composerModelPicker.provider, { silent: true });
    }
    if (composerModelSearch) composerModelSearch.focus();
  }

  function toggleComposerModelMenu() {
    if (!composerModelMenu) return;
    if (composerModelMenu.classList.contains("hidden")) {
      openComposerModelMenu();
    } else {
      closeComposerModelMenu();
    }
  }

  function renderComposerModelTrigger() {
    if (!composerModelTriggerBtn || !composerModelName) return;
    const api = stateHelpers();
    const cur = (modelCatalog && modelCatalog.current) || {};
    const providerId = cur.provider || modelDraft.provider || "";
    const modelId = cur.model || modelDraft.model || "";
    const effort = cur.reasoning_effort || "none";
    const summary =
      api && modelCatalog
        ? api.selectionSummary(modelCatalog, {
            provider: providerId,
            model: modelId,
            effort,
            compat_provider: cur.compat_provider,
          })
        : null;
    const displayName = (summary && summary.modelLabel) || modelId || "model";
    composerModelName.textContent = displayName;
    const showEffort = Boolean(effort && effort !== "none");
    if (composerModelSep) composerModelSep.classList.toggle("hidden", !showEffort);
    if (composerModelEffort) {
      composerModelEffort.classList.toggle("hidden", !showEffort);
      composerModelEffort.textContent = showEffort
        ? api
          ? api.effortLabel(effort)
          : effort
        : "";
    }
    composerModelTriggerBtn.title = `${displayName}${showEffort ? ` · ${effort}` : ""}（クリックでモデル・Effort 切替）`;
  }

  async function applyQuickModelSelection(providerId, modelId, nextEffort, closeAfter) {
    const api = stateHelpers();
    const cur = (modelCatalog && modelCatalog.current) || {};
    const isCustom = providerId === "custom";
    const compat = isCustom
      ? cur.compat_provider || modelDraft.compatProvider || "openai-compatible"
      : undefined;
    const live = liveModelsFor(providerId);
    const supported =
      api && modelCatalog
        ? api.effortsFor(modelCatalog, providerId, modelId, compat, live)
        : [];
    const safeEffort =
      nextEffort && supported.includes(nextEffort) ? nextEffort : "none";

    const applySeq = ++modelApplySeq;
    try {
      const res = await fetch("/api/models/apply", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          provider: providerId,
          model: modelId,
          reasoning_effort: safeEffort,
          ...(isCustom
            ? {
                endpoint_url: cur.endpoint_url || modelDraft.endpoint,
                compat_provider: compat,
              }
            : {}),
        }),
      });
      if (applySeq !== modelApplySeq) return; // superseded by a newer apply/endpoint change
      if (!res.ok) {
        showToast(await readResponseError(res), "error");
        return;
      }
      const body = await res.json();
      if (applySeq !== modelApplySeq) return;
      if (body && body.catalog) modelCatalog = body.catalog;
      syncModelDraft();
      renderModelTab();
      const modelEl = $("badgeModelText");
      if (modelEl) modelEl.textContent = modelId || "-";
      const badgeEl = $("badgeModel");
      if (badgeEl) badgeEl.title = `モデル: ${modelId || "-"}`;
      if (body && body.has_key === false && !isCustom) {
        showToast("API キーが未設定です。MODEL パネルから接続してください", "error");
      } else {
        showToast(
          `モデル切替: ${modelId}${safeEffort !== "none" ? ` (${safeEffort})` : ""}`,
        );
      }
      if (closeAfter) closeComposerModelMenu();
    } catch (err) {
      if (applySeq === modelApplySeq) reportError(err, "モデル切替");
    }
  }

  function renderComposerModelMenu() {
    if (!composerModelMenu || composerModelMenu.classList.contains("hidden")) return;
    const api = stateHelpers();
    if (!api || !modelCatalog) return;
    const cur = modelCatalog.current || {};
    const viewedProvider =
      composerModelPicker.provider || cur.provider || "openai-compatible";

    if (composerModelProviders) {
      composerModelProviders.innerHTML = "";
      const providers = (modelCatalog.providers || []).slice().sort((a, b) => {
        const ac = api.isProviderConnected(modelCatalog, a.id) ? 0 : 1;
        const bc = api.isProviderConnected(modelCatalog, b.id) ? 0 : 1;
        return ac - bc;
      });
      for (const p of providers) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "cm-prov-pill";
        btn.dataset.active = String(p.id === viewedProvider);
        if (api.isProviderConnected(modelCatalog, p.id)) {
          const dot = document.createElement("span");
          dot.className = "cm-prov-dot";
          btn.appendChild(dot);
        }
        const label = document.createElement("span");
        label.textContent = p.label || p.id;
        btn.appendChild(label);
        btn.addEventListener("click", () => {
          composerModelPicker.provider = p.id;
          composerModelPicker.query = "";
          if (composerModelSearch) composerModelSearch.value = "";
          renderComposerModelMenu();
          if (!liveModelsFor(p.id) && api.isProviderConnected(modelCatalog, p.id)) {
            void fetchModelsForProvider(p.id, { silent: true });
          }
        });
        composerModelProviders.appendChild(btn);
      }
    }

    if (composerModelList) {
      composerModelList.innerHTML = "";
      const models = api.mergeModelsForProvider(
        modelCatalog,
        viewedProvider,
        liveModelsByProvider,
        composerModelPicker.query,
      );
      if (models.length === 0) {
        const empty = document.createElement("div");
        empty.className = "files-empty";
        empty.textContent =
          viewedProvider === "custom"
            ? "モデル未取得です。右上の「設定…」からローカル接続してください。"
            : "該当モデルがありません。";
        composerModelList.appendChild(empty);
      } else {
        for (const m of models) {
          const isCurrent =
            cur.provider === viewedProvider && cur.model === m.id;
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "cm-item";
          btn.dataset.active = String(isCurrent);
          const main = document.createElement("span");
          main.className = "cm-item-main";
          const lbl = document.createElement("span");
          lbl.className = "cm-item-label";
          lbl.textContent = m.label || m.id;
          main.appendChild(lbl);
          if (m.label && m.label !== m.id) {
            const sub = document.createElement("span");
            sub.className = "cm-item-id";
            sub.textContent = m.id;
            main.appendChild(sub);
          }
          const meta = document.createElement("span");
          meta.className = "cm-item-meta";
          const ctx = api.formatContextWindow(m.contextWindow);
          if (ctx && ctx !== "—") {
            const ctxEl = document.createElement("span");
            ctxEl.textContent = ctx;
            meta.appendChild(ctxEl);
          }
          if (isCurrent) {
            const chk = document.createElement("span");
            chk.className = "cm-item-check";
            chk.textContent = "✓";
            meta.appendChild(chk);
          }
          btn.append(main, meta);
          btn.addEventListener("click", () => {
            void applyQuickModelSelection(
              viewedProvider,
              m.id,
              cur.reasoning_effort || "none",
              true,
            );
          });
          composerModelList.appendChild(btn);
        }
      }
    }

    if (composerModelEffortBar && composerModelEfforts) {
      const targetProvider = cur.provider || viewedProvider;
      const targetModel = cur.model || "";
      const targetCompat =
        targetProvider === "custom"
          ? cur.compat_provider || modelDraft.compatProvider
          : undefined;
      const efforts = api.effortsFor(
        modelCatalog,
        targetProvider,
        targetModel,
        targetCompat,
        liveModelsFor(targetProvider),
      );
      if (efforts.length === 0 || !targetModel) {
        composerModelEffortBar.classList.add("hidden");
      } else {
        composerModelEffortBar.classList.remove("hidden");
        composerModelEfforts.innerHTML = "";
        for (const effort of efforts) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "cm-effort-btn";
          btn.dataset.active = String((cur.reasoning_effort || "none") === effort);
          btn.textContent = api.effortLabel(effort);
          btn.addEventListener("click", () => {
            void applyQuickModelSelection(targetProvider, targetModel, effort, false);
          });
          composerModelEfforts.appendChild(btn);
        }
      }
    }
  }

  function renderComposerModelUi() {
    renderComposerModelTrigger();
    renderComposerModelMenu();
  }

  if (composerModelTriggerBtn) {
    composerModelTriggerBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      workspaceMenuOpenSeq++;
      if (workspaceMenu) workspaceMenu.classList.add("hidden");
      closeComposerToolsMenu();
      toggleComposerModelMenu();
    });
  }
  if (composerModelSearch) {
    composerModelSearch.addEventListener("input", () => {
      composerModelPicker.query = composerModelSearch.value;
      renderComposerModelMenu();
    });
  }
  if (composerModelManageBtn) {
    composerModelManageBtn.addEventListener("click", () => {
      closeComposerModelMenu();
      setInspectorOpen(true);
      selectInspectorTab("model");
    });
  }
  document.addEventListener("click", (e) => {
    if (
      composerModelMenu &&
      !composerModelMenu.classList.contains("hidden") &&
      !composerModelMenu.contains(e.target) &&
      composerModelTriggerBtn &&
      !composerModelTriggerBtn.contains(e.target)
    ) {
      closeComposerModelMenu();
    }
  });

  if (composerTodoHead) {
    composerTodoHead.addEventListener("click", toggleComposerTodo);
    composerTodoHead.addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggleComposerTodo();
      }
    });
  }
  const mobileSidebarMq = window.matchMedia("(max-width: 900px)");
  const overlayInspectorMq = window.matchMedia("(max-width: 1024px)");

  function isSidebarOpen() {
    if (!threadSidebar) return false;
    return mobileSidebarMq.matches
      ? threadSidebar.classList.contains("open")
      : !threadSidebar.classList.contains("collapsed");
  }

  function syncDrawerScrim() {
    if (!drawerScrim) return;
    const mobileSidebarVisible = Boolean(
      mobileSidebarMq.matches && threadSidebar && threadSidebar.classList.contains("open"),
    );
    const overlayInspectorVisible = Boolean(
      overlayInspectorMq.matches && inspectorPane && inspectorPane.classList.contains("open"),
    );
    drawerScrim.classList.toggle("hidden", !(mobileSidebarVisible || overlayInspectorVisible));
  }

  function syncSidebarState() {
    if (!threadSidebar) return;
    const open = isSidebarOpen();
    if (toggleSidebarBtn) {
      toggleSidebarBtn.setAttribute("aria-expanded", String(open));
    }
    threadSidebar.toggleAttribute("inert", !open);
    syncDrawerScrim();
  }

  function setSidebarOpen(open, { restoreFocus = false } = {}) {
    if (!threadSidebar) return;
    if (mobileSidebarMq.matches) {
      if (open) threadSidebar.classList.remove("collapsed");
      threadSidebar.classList.toggle("open", open);
    } else {
      threadSidebar.classList.remove("open");
      threadSidebar.classList.toggle("collapsed", !open);
    }
    syncSidebarState();
    if (restoreFocus && toggleSidebarBtn) toggleSidebarBtn.focus();
  }

  function setInspectorOpen(open, { restoreFocus = false } = {}) {
    if (!inspectorPane) return;
    inspectorPane.classList.toggle("open", open);
    if (toggleInspectorBtn) {
      toggleInspectorBtn.setAttribute("aria-pressed", open ? "true" : "false");
      toggleInspectorBtn.setAttribute("aria-expanded", open ? "true" : "false");
    }
    syncDrawerScrim();
    if (restoreFocus && toggleInspectorBtn) toggleInspectorBtn.focus();
  }

  if (badgeModel) {
    const openModelInspector = () => {
      setInspectorOpen(true);
      selectInspectorTab("model");
    };
    badgeModel.addEventListener("click", openModelInspector);
    badgeModel.addEventListener("keydown", (e) => {
      if (e.isComposing || e.keyCode === 229) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openModelInspector();
      }
    });
  }

  if (toggleSidebarBtn && threadSidebar) {
    toggleSidebarBtn.addEventListener("click", () => {
      setSidebarOpen(!isSidebarOpen());
    });
  }

  if (toggleInspectorBtn && inspectorPane) {
    toggleInspectorBtn.addEventListener("click", () => {
      setInspectorOpen(!inspectorPane.classList.contains("open"));
    });
  }

  if (drawerScrim) {
    drawerScrim.addEventListener("click", () => {
      if (mobileSidebarMq.matches && threadSidebar && threadSidebar.classList.contains("open")) {
        setSidebarOpen(false, { restoreFocus: true });
      }
      if (overlayInspectorMq.matches && inspectorPane && inspectorPane.classList.contains("open")) {
        setInspectorOpen(false, { restoreFocus: true });
      }
    });
  }

  mobileSidebarMq.addEventListener("change", () => {
    if (threadSidebar) {
      threadSidebar.classList.remove("open");
      threadSidebar.classList.remove("collapsed");
    }
    syncSidebarState();
  });
  overlayInspectorMq.addEventListener("change", syncDrawerScrim);
  syncSidebarState();

  if (applyModeToggle) {
    applyModeToggle.addEventListener("click", () => {
      void setApplyMode(currentApplyMode === "auto" ? "approval" : "auto");
    });
  }
  if (acceptAllBtn) {
    acceptAllBtn.addEventListener("click", () => void actOnChange("accept", null));
  }
  if (rejectAllBtn) {
    rejectAllBtn.addEventListener("click", () => void actOnChange("reject", null));
  }

  // Safety net: a forgotten rejection should still surface as a toast rather
  // than silently break the UI.
  window.addEventListener("unhandledrejection", (event) => {
    const reason = event && event.reason;
    if (reason && reason.name === "AbortError") return;
    reportError(reason, "予期しないエラー");
  });

  // Boot
  window.addEventListener("DOMContentLoaded", () => {
    configureMarkdown();
    refreshIcons(document);
    // Re-apply the persisted theme so syntax highlighting matches on first paint
    // (the inline <head> script only sets data-theme, not the hljs stylesheet).
    applyTheme(currentTheme());
    autoResizeInput();
    // Memory belongs to the workspace, so switching chat threads leaves its
    // editor and any unsaved draft in place.
    Promise.all([
      loadSettings(),
      loadThreads(),
      loadWorkspaces(),
      renderSession(),
      loadMemory(),
    ]).catch((err) => reportError(err, "初期化"));
  });
})();
