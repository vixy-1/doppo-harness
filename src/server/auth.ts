import crypto from "node:crypto";

export const SESSION_COOKIE_NAME = "doppo_session";

/** Default lifetimes and brute-force limits for local browser authentication. */
export const DEFAULT_BOOTSTRAP_CODE_TTL_MS = 10 * 60 * 1_000; // 10 minutes
export const DEFAULT_BOOTSTRAP_MAX_ATTEMPTS = 5;
export const DEFAULT_SESSION_TTL_MS = 24 * 60 * 60 * 1_000; // 24 hours
export const DEFAULT_SESSION_IDLE_TTL_MS = 4 * 60 * 60 * 1_000; // 4 hours
const MAX_ACTIVE_SESSIONS = 32;

export interface SessionAuthOptions {
  /** Clock source for deterministic expiry tests. Defaults to `Date.now`. */
  now?: () => number;
  /** Optional explicit bootstrap code override (tests only). */
  bootstrapCode?: string;
  /** Bootstrap code lifetime in ms (default 10 minutes). */
  bootstrapCodeTtlMs?: number;
  /** Maximum failed bootstrap code guesses before lockout (default 5). */
  bootstrapMaxAttempts?: number;
  /** Absolute session lifetime in ms (default 24 hours). */
  sessionTtlMs?: number;
  /** Idle session timeout in ms (default 4 hours). */
  sessionIdleTtlMs?: number;
  /**
   * Optional explicit programmatic API token for non-browser callers/tests.
   * Never disclosed in HTML, URLs, logs, or error messages. When omitted
   * (production default), only browser session Cookie + CSRF is accepted.
   */
  explicitApiToken?: string;
}

export interface SessionRecord {
  readonly id: string;
  readonly csrfToken: string;
  readonly createdAt: number;
  readonly expiresAt: number;
  lastActiveAt: number;
}

export type BootstrapExchangeResult =
  | {
      ok: true;
      session: SessionRecord;
      setCookieHeader: string;
    }
  | {
      ok: false;
      status: 403 | 429;
      code:
        | "invalid_code"
        | "expired_code"
        | "already_used"
        | "too_many_attempts";
      error: string;
    };

export type ApiAuthResult =
  | {
      ok: true;
      principalId: string;
      method: "session" | "explicit-token";
      expiresAt: number | null;
    }
  | {
      ok: false;
      status: 403;
      error: string;
    };

/**
 * Constant-time string comparison via SHA-256 pre-hashing so variable-length
 * inputs never leak secret length via early length checks.
 */
function timingSafeStringEqual(a: string, b: string): boolean {
  if (a.length === 0 || b.length === 0) return false;
  const hashA = crypto.createHash("sha256").update(a, "utf8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

function generateSecretToken(bytes = 32): string {
  return crypto.randomBytes(bytes).toString("base64url");
}

/**
 * Extracts all values for a named cookie from an HTTP `Cookie` header without
 * decoding/throwing on malformed percent-escapes. Scanning all matching entries
 * prevents cross-port cookie tossing (`Path=/api` shadowing `Path=/`) from
 * locking out a legitimate session cookie.
 */
export function parseCookieValues(
  cookieHeader: string | undefined,
  name: string,
): string[] {
  if (!cookieHeader) return [];
  const results: string[] = [];
  const parts = cookieHeader.split(";");
  for (const part of parts) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    if (key === name) {
      const value = part.slice(eq + 1).trim();
      if (value.length > 0) results.push(value);
    }
  }
  return results;
}

/** Extracts the first named cookie value (convenience helper). */
export function parseCookieValue(
  cookieHeader: string | undefined,
  name: string,
): string | null {
  return parseCookieValues(cookieHeader, name)[0] ?? null;
}

/**
 * In-memory authentication and session manager for the localhost harness server.
 *
 * Security invariants:
 * - Sessions live strictly in process memory (never persisted to disk), so a
 *   server restart invalidates every prior session automatically.
 * - One-time bootstrap codes are cryptographically random (256-bit), expire
 *   after a short TTL, lock out after repeated failures, and are consumed on
 *   first successful exchange.
 * - `csrfToken` is issued ONCE inside the `POST /api/auth/exchange` response
 *   and stored in exact-origin `localStorage` on the browser — never re-exposed
 *   via any cookie-only endpoint (mitigating cross-port loopback cookie leakage).
 * - Authenticated API calls require BOTH the `HttpOnly; SameSite=Strict`
 *   session cookie AND the session-bound CSRF token (`X-Doppo-Token` or
 *   `X-Doppo-CSRF`). Neither secret is ever embedded in HTML, URLs, or logs.
 */
export class SessionAuthManager {
  private readonly now: () => number;
  private readonly bootstrapCodeTtlMs: number;
  private readonly bootstrapMaxAttempts: number;
  private readonly sessionTtlMs: number;
  private readonly sessionIdleTtlMs: number;
  private explicitApiToken: string | null;

  private bootstrapCode: string;
  private bootstrapCreatedAt: number;
  private bootstrapConsumed = false;
  private bootstrapFailedAttempts = 0;

  private readonly sessions = new Map<string, SessionRecord>();

  constructor(options: SessionAuthOptions = {}) {
    this.now = options.now ?? Date.now;
    this.bootstrapCodeTtlMs = Math.max(
      1_000,
      options.bootstrapCodeTtlMs ?? DEFAULT_BOOTSTRAP_CODE_TTL_MS,
    );
    this.bootstrapMaxAttempts = Math.max(
      1,
      options.bootstrapMaxAttempts ?? DEFAULT_BOOTSTRAP_MAX_ATTEMPTS,
    );
    this.sessionTtlMs = Math.max(
      1_000,
      options.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS,
    );
    this.sessionIdleTtlMs = Math.max(
      1_000,
      Math.min(
        this.sessionTtlMs,
        options.sessionIdleTtlMs ?? DEFAULT_SESSION_IDLE_TTL_MS,
      ),
    );
    const trimmedExplicit = options.explicitApiToken?.trim() ?? "";
    this.explicitApiToken = trimmedExplicit.length > 0 ? trimmedExplicit : null;

    const explicitCode = options.bootstrapCode?.trim();
    this.bootstrapCode =
      explicitCode && explicitCode.length > 0
        ? explicitCode
        : generateSecretToken(32);
    this.bootstrapCreatedAt = this.now();
  }

  /**
   * Returns the current one-time bootstrap code for terminal startup display.
   * Callers must never expose this in HTML responses, URLs, HTTP logs, or errors.
   */
  getBootstrapCode(): string {
    return this.bootstrapCode;
  }

  /** Generates a fresh one-time bootstrap code and resets failure counters. */
  rotateBootstrapCode(): string {
    this.bootstrapCode = generateSecretToken(32);
    this.bootstrapCreatedAt = this.now();
    this.bootstrapConsumed = false;
    this.bootstrapFailedAttempts = 0;
    return this.bootstrapCode;
  }

  /** Exchanges the one-time bootstrap code for an HttpOnly session cookie + CSRF token. */
  exchangeBootstrapCode(rawCode: unknown): BootstrapExchangeResult {
    const currentNow = this.now();
    if (this.bootstrapFailedAttempts >= this.bootstrapMaxAttempts) {
      return {
        ok: false,
        status: 429,
        code: "too_many_attempts",
        error: "起動コードの試行回数上限に達したため無効化されました。サーバーを再起動してください。",
      };
    }
    if (this.bootstrapConsumed) {
      return {
        ok: false,
        status: 403,
        code: "already_used",
        error: "この起動コードは既に使用済みです。",
      };
    }
    if (currentNow - this.bootstrapCreatedAt > this.bootstrapCodeTtlMs) {
      return {
        ok: false,
        status: 403,
        code: "expired_code",
        error: "起動コードの有効期限が切れています。サーバーを再起動してください。",
      };
    }
    const candidate = typeof rawCode === "string" ? rawCode.trim() : "";
    if (!timingSafeStringEqual(candidate, this.bootstrapCode)) {
      this.bootstrapFailedAttempts += 1;
      if (this.bootstrapFailedAttempts >= this.bootstrapMaxAttempts) {
        this.bootstrapConsumed = true;
        return {
          ok: false,
          status: 429,
          code: "too_many_attempts",
          error: "起動コードの試行回数上限に達したため無効化されました。サーバーを再起動してください。",
        };
      }
      return {
        ok: false,
        status: 403,
        code: "invalid_code",
        error: "起動コードが一致しません。",
      };
    }

    this.bootstrapConsumed = true;
    const session = this.createSession(currentNow);
    return {
      ok: true,
      session,
      setCookieHeader: this.buildSessionCookieHeader(session.id),
    };
  }

  private createSession(currentNow: number): SessionRecord {
    this.pruneExpiredSessions(currentNow);
    while (this.sessions.size >= MAX_ACTIVE_SESSIONS) {
      let lruKey: string | undefined;
      let lruTime = Infinity;
      for (const [sid, rec] of this.sessions.entries()) {
        if (rec.lastActiveAt < lruTime) {
          lruTime = rec.lastActiveAt;
          lruKey = sid;
        }
      }
      if (lruKey === undefined) break;
      this.sessions.delete(lruKey);
    }
    const record: SessionRecord = {
      id: generateSecretToken(32),
      csrfToken: generateSecretToken(32),
      createdAt: currentNow,
      expiresAt: currentNow + this.sessionTtlMs,
      lastActiveAt: currentNow,
    };
    this.sessions.set(record.id, record);
    return record;
  }

  private pruneExpiredSessions(currentNow: number): void {
    for (const [sid, session] of this.sessions.entries()) {
      if (this.isSessionExpired(session, currentNow)) {
        this.sessions.delete(sid);
      }
    }
  }

  private isSessionExpired(session: SessionRecord, currentNow: number): boolean {
    if (currentNow >= session.expiresAt) return true;
    if (currentNow - session.lastActiveAt >= this.sessionIdleTtlMs) return true;
    return false;
  }

  /**
   * Resolves a valid, unexpired session from the request's `Cookie` header.
   * By default does NOT refresh `lastActiveAt` (`touch: false`) so cookie-only
   * or failed-CSRF requests cannot indefinitely extend an idle session.
   */
  getSessionFromCookie(
    cookieHeader: string | undefined,
    options?: { touch?: boolean },
  ): SessionRecord | null {
    const candidates = parseCookieValues(cookieHeader, SESSION_COOKIE_NAME);
    if (candidates.length === 0) return null;
    const currentNow = this.now();
    for (const sid of candidates) {
      const record = this.sessions.get(sid);
      if (!record) continue;
      if (this.isSessionExpired(record, currentNow)) {
        this.sessions.delete(sid);
        continue;
      }
      if (options?.touch === true) {
        record.lastActiveAt = currentNow;
      }
      return record;
    }
    return null;
  }

  /**
   * Verifies an `/api/*` request using either:
   * 1. Browser session cookie + matching session-bound CSRF token header, or
   * 2. An explicitly configured programmatic API token (tests/automation only).
   *
   * Idle timestamps are refreshed ONLY after full Cookie + CSRF verification succeeds.
   */
  verifyApiRequest(params: {
    cookieHeader: string | undefined;
    csrfHeader: string | undefined;
  }): ApiAuthResult {
    const presentedToken = params.csrfHeader?.trim() ?? "";

    // 1. Primary path: HttpOnly session cookie + session-bound CSRF token.
    const candidates = parseCookieValues(params.cookieHeader, SESSION_COOKIE_NAME);
    const currentNow = this.now();
    let sawLiveSession = false;
    for (const sid of candidates) {
      const session = this.sessions.get(sid);
      if (!session) continue;
      if (this.isSessionExpired(session, currentNow)) {
        this.sessions.delete(sid);
        continue;
      }
      sawLiveSession = true;
      if (timingSafeStringEqual(presentedToken, session.csrfToken)) {
        session.lastActiveAt = currentNow;
        return {
          ok: true,
          principalId: session.id,
          method: "session",
          expiresAt: session.expiresAt,
        };
      }
    }
    if (sawLiveSession) {
      return {
        ok: false,
        status: 403,
        error: "Forbidden: missing or invalid CSRF token",
      };
    }

    // 2. Explicit programmatic API token (only when deliberately supplied).
    if (
      this.explicitApiToken !== null &&
      timingSafeStringEqual(presentedToken, this.explicitApiToken)
    ) {
      return {
        ok: true,
        principalId: "explicit-api-token",
        method: "explicit-token",
        expiresAt: null,
      };
    }

    return {
      ok: false,
      status: 403,
      error: "Forbidden: authentication required",
    };
  }

  revokeSession(sessionId: string): boolean {
    return this.sessions.delete(sessionId);
  }

  revokeAll(): void {
    this.sessions.clear();
    this.bootstrapConsumed = true;
    this.explicitApiToken = null;
  }

  activeSessionCount(): number {
    this.pruneExpiredSessions(this.now());
    return this.sessions.size;
  }

  buildSessionCookieHeader(sessionId: string): string {
    const maxAgeSec = Math.max(1, Math.floor(this.sessionTtlMs / 1_000));
    return `${SESSION_COOKIE_NAME}=${sessionId}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${maxAgeSec}`;
  }

  buildClearCookieHeader(): string {
    return `${SESSION_COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`;
  }
}
