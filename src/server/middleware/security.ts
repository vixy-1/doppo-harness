import type { Context, Hono } from "hono";
import type { SessionAuthManager } from "../auth.js";

const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);
const ALLOWED_FETCH_SITES = new Set(["same-origin", "none"]);
const AUTH_EXCHANGE_MAX_BYTES = 4_096;

export const CONTENT_SECURITY_POLICY = [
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

export function applySecurityHeaders(headers: Headers): void {
  headers.set("X-Frame-Options", "DENY");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Content-Security-Policy", CONTENT_SECURITY_POLICY);
}

/**
 * Renders the unauthenticated lock screen HTML for `GET /`.
 * Strictly contains ZERO secrets/tokens and zero inline scripts (CSP `script-src 'self'`).
 */
export function renderAuthGateHtml(): string {
  return [
    "<!doctype html>",
    '<html lang="ja">',
    "<head>",
    '  <meta charset="utf-8">',
    '  <meta name="viewport" content="width=device-width, initial-scale=1">',
    "  <title>doppo — 認証が必要です</title>",
    "  <style>",
    "    body { margin: 0; min-height: 100vh; display: grid; place-items: center; background: #0d1117; color: #e6edf3; font-family: system-ui, -apple-system, sans-serif; }",
    "    .card { width: min(440px, 92vw); padding: 28px; border-radius: 12px; background: #161b22; border: 1px solid #30363d; box-shadow: 0 12px 32px rgba(0,0,0,0.45); }",
    "    h1 { margin: 0 0 8px; font-size: 18px; }",
    "    p { margin: 0 0 18px; font-size: 13px; color: #8b949e; line-height: 1.6; }",
    "    label { display: block; font-size: 12px; color: #8b949e; margin-bottom: 6px; }",
    "    input { width: 100%; box-sizing: border-box; padding: 10px 12px; border-radius: 8px; border: 1px solid #30363d; background: #0d1117; color: #e6edf3; font-family: ui-monospace, SFMono-Regular, monospace; font-size: 13px; }",
    "    button { margin-top: 12px; width: 100%; padding: 10px 14px; border: 0; border-radius: 8px; background: #238636; color: #ffffff; font-weight: 600; font-size: 14px; cursor: pointer; }",
    "    button:disabled { opacity: 0.6; cursor: default; }",
    "    .status { margin-top: 12px; font-size: 12px; min-height: 18px; color: #f85149; }",
    "  </style>",
    "</head>",
    "<body>",
    '  <main class="card">',
    "    <h1>doppo ローカルセッション認証</h1>",
    "    <p>起動時にターミナルへ表示されたワンタイム起動コードを入力して、ローカルセッションを確立してください。</p>",
    '    <form id="authGateForm" autocomplete="off">',
    '      <label for="bootstrapCodeInput">ワンタイム起動コード</label>',
    '      <input id="bootstrapCodeInput" name="code" type="password" placeholder="ターミナルに表示されたコード" required autofocus>',
    '      <button id="authGateSubmit" type="submit">セッションを開始</button>',
    '      <div id="authGateStatus" class="status" role="alert"></div>',
    "    </form>",
    "  </main>",
    '  <script src="/auth-gate.js"></script>',
    "</body>",
    "</html>",
  ].join("\n");
}

interface AuthRequestMeta {
  principalId: string | null;
  expiresAt: number | null;
}

const requestAuthMeta = new WeakMap<Request, AuthRequestMeta>();

export function getRequestPrincipalId(c: Context): string | null {
  return requestAuthMeta.get(c.req.raw)?.principalId ?? null;
}

function getRequestAuthMeta(c: Context): AuthRequestMeta {
  return requestAuthMeta.get(c.req.raw) ?? { principalId: null, expiresAt: null };
}

function setRequestAuthMeta(c: Context, meta: AuthRequestMeta): void {
  requestAuthMeta.set(c.req.raw, meta);
}

interface ParsedHost {
  hostname: string;
  port: string; // "" when default/omitted
}

function isValidPortString(port: string): boolean {
  if (!/^\d{1,5}$/.test(port)) return false;
  const num = Number(port);
  return num >= 1 && num <= 65535;
}

/**
 * Parses an HTTP `Host` header (`hostname`, `hostname:port`, `[::1]`, `[::1]:port`)
 * and validates that the port (when present) is strictly numeric (1..65535).
 */
export function parseHostHeader(hostHeader: string): ParsedHost | null {
  const trimmed = hostHeader.trim().toLowerCase();
  if (!trimmed) return null;
  if (trimmed.startsWith("[")) {
    const end = trimmed.indexOf("]");
    if (end === -1) return null;
    const hostname = trimmed.slice(1, end);
    const rest = trimmed.slice(end + 1);
    if (rest === "") return { hostname, port: "" };
    if (!rest.startsWith(":")) return null;
    const port = rest.slice(1);
    return isValidPortString(port) ? { hostname, port } : null;
  }
  const firstColon = trimmed.indexOf(":");
  if (firstColon === -1) {
    return { hostname: trimmed, port: "" };
  }
  // Reject multiple colons outside brackets (unbracketed IPv6 or malformed Host).
  if (trimmed.indexOf(":", firstColon + 1) !== -1) return null;
  const hostname = trimmed.slice(0, firstColon);
  const port = trimmed.slice(firstColon + 1);
  if (!hostname || !isValidPortString(port)) return null;
  return { hostname, port };
}

function parseEffectiveRequestHost(
  hostHeader: string | undefined,
  rawUrl: string,
): ParsedHost | null {
  if (hostHeader !== undefined) {
    return parseHostHeader(hostHeader);
  }
  try {
    const u = new URL(rawUrl);
    const hostname = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    return { hostname, port: u.port };
  } catch {
    return null;
  }
}

export function isLoopbackHostname(hostname: string): boolean {
  const normalized = hostname.trim().replace(/^\[|\]$/g, "").toLowerCase();
  return LOOPBACK_HOSTS.has(normalized);
}

export function isLoopbackUrlOrigin(raw: string): boolean {
  if (!raw || raw === "null") return false;
  try {
    const u = new URL(raw);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    return isLoopbackHostname(u.hostname);
  } catch {
    return false;
  }
}

/**
 * Verifies that an `Origin` or `Referer` URL is an `http(s)` loopback origin
 * matching the exact target request host AND port (preventing cross-port
 * loopback requests from co-hosted local servers).
 */
export function isMatchingLoopbackOrigin(
  rawUrlHeader: string,
  expectedHost: ParsedHost | null,
): boolean {
  if (!rawUrlHeader || rawUrlHeader === "null" || !expectedHost) return false;
  try {
    const u = new URL(rawUrlHeader);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const headerHost = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    if (!LOOPBACK_HOSTS.has(headerHost)) return false;
    const headerPort = u.port || (u.protocol === "https:" ? "443" : "80");
    const targetPort = expectedHost.port || "80";
    return headerHost === expectedHost.hostname && headerPort === targetPort;
  } catch {
    return false;
  }
}

export function isLoopbackRequestHost(
  hostHeader: string | undefined,
  rawUrl: string,
): boolean {
  const parsed = parseEffectiveRequestHost(hostHeader, rawUrl);
  return Boolean(parsed && LOOPBACK_HOSTS.has(parsed.hostname));
}

/**
 * Loopback addresses accepted for the real TCP remote socket. `undefined`
 * means no socket exists (Hono in-memory `app.request()` unit tests).
 */
export function isLoopbackRemoteAddress(raw: string | undefined): boolean {
  return (
    raw === undefined ||
    raw === "127.0.0.1" ||
    raw === "::1" ||
    raw === "::ffff:127.0.0.1"
  );
}

interface NodeHttpBindings {
  incoming?: {
    socket?: {
      remoteAddress?: string;
    };
  };
}

function readRemoteAddress(c: Context): string | undefined {
  const env = c.env as NodeHttpBindings | undefined;
  return env?.incoming?.socket?.remoteAddress;
}

function secureJsonError(
  c: Context,
  body: Record<string, unknown>,
  status: 400 | 403 | 413 | 415 | 429,
): Response {
  const res = c.json(body, status, { "Cache-Control": "no-store" });
  applySecurityHeaders(res.headers);
  return res;
}

export interface RegisterSecurityMiddlewareOptions {
  auth: SessionAuthManager;
  requireAuth: boolean;
}

/**
 * Registers global loopback/Host/security-header guards, `/api/*` CSRF/Origin/
 * Cookie+token authentication middleware (covering HTTP and SSE endpoints),
 * and the `/api/auth/{exchange,session,logout}` endpoints.
 */
export function registerSecurityMiddlewareAndAuthRoutes(
  app: Hono,
  options: RegisterSecurityMiddlewareOptions,
): void {
  const { auth, requireAuth } = options;

  // Global DNS-rebinding Host guard + socket remoteAddress guard + browser security headers.
  app.use("*", async (c, next) => {
    const remoteAddress = readRemoteAddress(c);
    if (!isLoopbackRemoteAddress(remoteAddress)) {
      return secureJsonError(
        c,
        { error: "Forbidden: non-loopback client address" },
        403,
      );
    }
    if (!isLoopbackRequestHost(c.req.header("host"), c.req.url)) {
      return secureJsonError(c, { error: "Forbidden: non-loopback Host" }, 403);
    }

    await next();

    applySecurityHeaders(c.res.headers);
    return c.res;
  });

  // Strict /api/* guard (covers all JSON routes AND SSE /api/run):
  // - Rejects cross-site AND same-site (cross-port) Sec-Fetch-Site headers
  // - Requires exact-host+port loopback Origin/Referer when present
  // - Requires Content-Type: application/json on state-changing requests
  // - Enforces HttpOnly session Cookie + session-bound CSRF token on EVERY
  //   /api/* route (including GET /api/auth/session and POST /api/auth/logout),
  //   exempting only public theme CSS/assets and POST /api/auth/exchange.
  app.use("/api/*", async (c, next) => {
    const fetchSite = c.req.header("sec-fetch-site");
    if (fetchSite !== undefined) {
      const normalized = fetchSite.trim().toLowerCase();
      if (!ALLOWED_FETCH_SITES.has(normalized)) {
        return secureJsonError(
          c,
          { error: "Forbidden: cross-origin or cross-site request" },
          403,
        );
      }
    }

    const requestHost = parseEffectiveRequestHost(
      c.req.header("host"),
      c.req.url,
    );
    const origin = c.req.header("origin");
    if (origin !== undefined) {
      if (!isMatchingLoopbackOrigin(origin, requestHost)) {
        return secureJsonError(
          c,
          { error: "Forbidden: mismatched or non-loopback Origin" },
          403,
        );
      }
    } else {
      const referer = c.req.header("referer");
      if (
        referer !== undefined &&
        !isMatchingLoopbackOrigin(referer, requestHost)
      ) {
        return secureJsonError(
          c,
          { error: "Forbidden: mismatched or non-loopback Referer" },
          403,
        );
      }
    }

    const method = c.req.method.toUpperCase();
    if (STATE_CHANGING_METHODS.has(method)) {
      const ct = c.req.header("content-type") ?? "";
      const mediaType = ct.split(";")[0]?.trim().toLowerCase() ?? "";
      if (mediaType !== "application/json") {
        return secureJsonError(
          c,
          { error: "Unsupported Media Type: Content-Type must be application/json" },
          415,
        );
      }
    }

    const reqPath = c.req.path;
    const isPublicThemeAsset =
      method === "GET" &&
      (reqPath === "/api/theme/custom.css" ||
        reqPath.startsWith("/api/theme/assets/"));
    const isAuthBootstrapExchange =
      method === "POST" && reqPath === "/api/auth/exchange";

    if (requireAuth && !isPublicThemeAsset && !isAuthBootstrapExchange) {
      const csrfHeader =
        c.req.header("x-doppo-token") ?? c.req.header("x-doppo-csrf");
      const verdict = auth.verifyApiRequest({
        cookieHeader: c.req.header("cookie"),
        csrfHeader,
      });
      if (!verdict.ok) {
        return secureJsonError(c, { error: verdict.error }, verdict.status);
      }
      setRequestAuthMeta(c, {
        principalId: verdict.principalId,
        expiresAt: verdict.expiresAt,
      });
    } else {
      setRequestAuthMeta(c, { principalId: null, expiresAt: null });
    }

    return await next();
  });

  // Exchanges the one-time startup code for an HttpOnly SameSite=Strict cookie
  // and returns `csrfToken` ONCE in the JSON response (never re-exposed by any
  // cookie-only endpoint, eliminating cross-port loopback cookie-theft hijack).
  app.post("/api/auth/exchange", async (c) => {
    let rawText: string;
    try {
      rawText = await c.req.text();
    } catch {
      return secureJsonError(c, { error: "JSON が不正です" }, 400);
    }
    if (Buffer.byteLength(rawText, "utf8") > AUTH_EXCHANGE_MAX_BYTES) {
      return secureJsonError(c, { error: "リクエストボディが大きすぎます" }, 413);
    }
    let raw: unknown;
    try {
      raw = JSON.parse(rawText);
    } catch {
      return secureJsonError(c, { error: "JSON が不正です" }, 400);
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return secureJsonError(c, { error: "code は文字列で指定してください" }, 400);
    }
    const rawCode = (raw as Record<string, unknown>).code;
    if (typeof rawCode !== "string" || rawCode.trim().length === 0) {
      return secureJsonError(c, { error: "起動コードを入力してください" }, 400);
    }
    const result = auth.exchangeBootstrapCode(rawCode);
    if (!result.ok) {
      return secureJsonError(
        c,
        { error: result.error, code: result.code },
        result.status,
      );
    }
    return c.json(
      {
        ok: true,
        csrfToken: result.session.csrfToken,
        expiresAt: result.session.expiresAt,
      },
      200,
      {
        "Set-Cookie": result.setCookieHeader,
        "Cache-Control": "no-store",
      },
    );
  });

  // Session health check: already authenticated by Cookie + CSRF middleware.
  // NEVER returns `csrfToken` or session ID.
  app.get("/api/auth/session", (c) => {
    if (!requireAuth) {
      return c.json(
        { authenticated: true, authRequired: false },
        200,
        { "Cache-Control": "no-store" },
      );
    }
    const meta = getRequestAuthMeta(c);
    return c.json(
      {
        authenticated: true,
        expiresAt: meta.expiresAt,
        authRequired: true,
      },
      200,
      { "Cache-Control": "no-store" },
    );
  });

  // Explicit logout: authenticated by Cookie + CSRF middleware, revokes the
  // current session, and clears the HttpOnly cookie.
  app.post("/api/auth/logout", (c) => {
    const principalId = getRequestPrincipalId(c);
    if (principalId) {
      auth.revokeSession(principalId);
    } else {
      const session = auth.getSessionFromCookie(c.req.header("cookie"));
      if (session) {
        auth.revokeSession(session.id);
      }
    }
    return c.json(
      { ok: true },
      200,
      {
        "Set-Cookie": auth.buildClearCookieHeader(),
        "Cache-Control": "no-store",
      },
    );
  });
}
