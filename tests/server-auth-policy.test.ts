import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { LlmClient } from "../src/core/llm-client.js";
import type { Settings } from "../src/config/settings.js";
import { createHarnessApp } from "../src/server/app.js";
import type { SessionAuthOptions } from "../src/server/auth.js";
import { startServer } from "../src/server/bootstrap.js";

const USAGE = { inputTokens: 8, outputTokens: 4, totalTokens: 12 };
const FINAL = { text: "ok", toolCalls: [], usage: USAGE };

function makeApp(
  root: string,
  opts: {
    authOptions?: SessionAuthOptions;
    createLlmClient?: (s: Settings) => LlmClient;
    bashApprovalTimeoutMs?: number;
  } = {},
) {
  const workspace = path.join(root, "workspace");
  const uiDir = path.join(root, "ui");
  fs.mkdirSync(workspace, { recursive: true });
  fs.mkdirSync(uiDir, { recursive: true });
  fs.writeFileSync(
    path.join(uiDir, "index.html"),
    "<!doctype html><html><head><title>App</title></head><body>READY</body></html>",
    "utf8",
  );
  fs.writeFileSync(
    path.join(uiDir, "auth-gate.js"),
    "// dummy gate script\n",
    "utf8",
  );
  return {
    workspace,
    ...createHarnessApp({
      rootDir: workspace,
      configPath: path.join(root, "config", "dummy-settings.json"),
      logsDir: path.join(root, "logs"),
      dataDir: path.join(root, "data"),
      uiDir,
      skillsDir: null,
      requireApiToken: true,
      enableMcp: false,
      enableAutoTitle: false,
      enableAutoMemory: false,
      enableAuditor: false,
      bashApprovalTimeoutMs: opts.bashApprovalTimeoutMs ?? 4_000,
      ...(opts.authOptions ? { authOptions: opts.authOptions } : {}),
      createLlmClient:
        opts.createLlmClient ?? (() => ({ streamTurn: async () => FINAL })),
    }),
  };
}

async function loginSession(
  app: ReturnType<typeof createHarnessApp>["app"],
  code: string,
): Promise<{ cookie: string; csrfToken: string; headers: Record<string, string> }> {
  const ex = await app.request("http://127.0.0.1/api/auth/exchange", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ code }),
  });
  expect(ex.status).toBe(200);
  const setCookie = ex.headers.get("set-cookie") ?? "";
  expect(setCookie).toContain("HttpOnly");
  expect(setCookie).toContain("SameSite=Strict");
  const cookie = setCookie.split(";")[0] ?? "";
  const { csrfToken } = (await ex.json()) as { csrfToken: string };
  expect(csrfToken.length).toBeGreaterThanOrEqual(32);

  // Cookie-only GET /api/auth/session MUST be rejected (prevents cross-port cookie hijack).
  const cookieOnlySess = await app.request("http://127.0.0.1/api/auth/session", {
    headers: { cookie },
  });
  expect(cookieOnlySess.status).toBe(403);

  // Authenticated GET /api/auth/session succeeds and NEVER re-exposes csrfToken.
  const sessRes = await app.request("http://127.0.0.1/api/auth/session", {
    headers: { cookie, "x-doppo-token": csrfToken },
  });
  expect(sessRes.status).toBe(200);
  const sessJson = (await sessRes.json()) as Record<string, unknown>;
  expect(sessJson.authenticated).toBe(true);
  expect(sessJson.csrfToken).toBeUndefined();

  return {
    cookie,
    csrfToken,
    headers: {
      "content-type": "application/json",
      cookie,
      "x-doppo-token": csrfToken,
    },
  };
}

describe("Step 2: session auth, bootstrap codes, execution policy, and approval binding", () => {
  let root: string;
  let cleanups: Array<() => Promise<void> | void>;

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-auth-policy-"));
    cleanups = [];
  });

  afterEach(async () => {
    for (const fn of cleanups.reverse()) {
      await fn();
    }
    fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  });

  it("enforces one-time bootstrap code consumption, retry lockout (429), expiry, and zero secret disclosure", async () => {
    let now = 1_000_000;
    const { app, state } = makeApp(root, {
      authOptions: {
        now: () => now,
        bootstrapCodeTtlMs: 60_000,
        bootstrapMaxAttempts: 3,
      },
    });
    cleanups.push(() => state.shutdown());

    const code = state.auth.getBootstrapCode();
    expect(code.length).toBeGreaterThanOrEqual(32);

    // Unauthenticated GET / shows auth gate with zero secrets.
    const gateRes = await app.request("http://127.0.0.1/");
    const gateHtml = await gateRes.text();
    expect(gateRes.status).toBe(200);
    expect(gateHtml).toContain("/auth-gate.js");
    expect(gateHtml).not.toContain(code);
    expect(gateHtml).not.toContain("doppo-api-token");

    // Wrong guesses count down to 429 lockout without leaking the code.
    for (let i = 0; i < 2; i++) {
      const bad = await app.request("http://127.0.0.1/api/auth/exchange", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code: "wrong-code" }),
      });
      expect(bad.status).toBe(403);
      expect(await bad.text()).not.toContain(code);
    }
    const locked = await app.request("http://127.0.0.1/api/auth/exchange", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: "wrong-code" }),
    });
    expect(locked.status).toBe(429);

    // Even the real code fails once locked out.
    const afterLock = await app.request("http://127.0.0.1/api/auth/exchange", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code }),
    });
    expect(afterLock.status).toBe(429);

    // Rotate code and test expiry.
    const code2 = state.auth.rotateBootstrapCode();
    now += 61_000;
    const expired = await app.request("http://127.0.0.1/api/auth/exchange", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: code2 }),
    });
    expect(expired.status).toBe(403);

    // Rotate again, exchange once succeeds, second reuse is rejected.
    const code3 = state.auth.rotateBootstrapCode();
    const session = await loginSession(app, code3);
    const replay = await app.request("http://127.0.0.1/api/auth/exchange", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: code3 }),
    });
    expect(replay.status).toBe(403);

    // Authenticated GET / serves real index.html WITHOUT embedding csrfToken or cookie.
    const appHtml = await (
      await app.request("http://127.0.0.1/", { headers: { cookie: session.cookie } })
    ).text();
    expect(appHtml).toContain("READY");
    expect(appHtml).not.toContain(session.csrfToken);
    expect(appHtml).not.toContain("doppo-api-token");
  });

  it("enforces Cookie+CSRF pair, idle/absolute expiry, logout revocation, restart invalidation, and Origin/Host checks", async () => {
    let now = 2_000_000;
    const { app, state } = makeApp(root, {
      authOptions: {
        now: () => now,
        sessionTtlMs: 120_000,
        sessionIdleTtlMs: 30_000,
      },
    });
    cleanups.push(() => state.shutdown());

    const session = await loginSession(app, state.auth.getBootstrapCode());

    // Valid Cookie + CSRF succeeds on GET and POST.
    const okGet = await app.request("http://127.0.0.1/api/settings", {
      headers: { cookie: session.cookie, "x-doppo-token": session.csrfToken },
    });
    expect(okGet.status).toBe(200);

    // Cookie alone (missing CSRF) -> 403.
    expect(
      (await app.request("http://127.0.0.1/api/settings", { headers: { cookie: session.cookie } })).status,
    ).toBe(403);

    // CSRF alone (missing Cookie) -> 403.
    expect(
      (await app.request("http://127.0.0.1/api/settings", { headers: { "x-doppo-token": session.csrfToken } })).status,
    ).toBe(403);

    // Cross-site Origin / Sec-Fetch-Site / non-loopback Host -> 403.
    expect(
      (
        await app.request("http://127.0.0.1/api/settings", {
          headers: { ...session.headers, origin: "https://evil.example" },
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await app.request("http://127.0.0.1/api/settings", {
          headers: { ...session.headers, "sec-fetch-site": "cross-site" },
        })
      ).status,
    ).toBe(403);
    expect(
      (
        await app.request("http://127.0.0.1/api/settings", {
          headers: { ...session.headers, host: "evil.example:8787" },
        })
      ).status,
    ).toBe(403);

    // Idle expiry after 31s -> 403.
    now += 31_000;
    expect(
      (await app.request("http://127.0.0.1/api/settings", { headers: session.headers })).status,
    ).toBe(403);

    // Fresh session, verify absolute expiry even when kept active.
    const session2 = await loginSession(app, state.auth.rotateBootstrapCode());
    for (let step = 0; step < 5; step++) {
      now += 20_000;
      const r = await app.request("http://127.0.0.1/api/settings", { headers: session2.headers });
      expect(r.status).toBe(200);
    }
    now += 25_000; // total 125s > 120s absolute TTL
    expect(
      (await app.request("http://127.0.0.1/api/settings", { headers: session2.headers })).status,
    ).toBe(403);

    // Fresh session, explicit logout revokes immediately.
    const session3 = await loginSession(app, state.auth.rotateBootstrapCode());
    const logoutRes = await app.request("http://127.0.0.1/api/auth/logout", {
      method: "POST",
      headers: session3.headers,
      body: "{}",
    });
    expect(logoutRes.status).toBe(200);
    expect(logoutRes.headers.get("set-cookie")).toContain("Max-Age=0");
    expect(
      (await app.request("http://127.0.0.1/api/settings", { headers: session3.headers })).status,
    ).toBe(403);

    // Restarting server creates a new in-memory auth store: prior cookie is rejected.
    const session4 = await loginSession(app, state.auth.rotateBootstrapCode());
    const restarted = makeApp(root);
    cleanups.push(() => restarted.state.shutdown());
    expect(
      (await restarted.app.request("http://127.0.0.1/api/settings", { headers: session4.headers })).status,
    ).toBe(403);
  });

  it("allows legitimate edits when idle AND tightening/non-security edits while running, while blocking weakening during active runs, subagents, or background processes", async () => {
    let markStarted!: () => void;
    const started = new Promise<void>((resolve) => {
      markStarted = resolve;
    });
    const { app, state } = makeApp(root, {
      createLlmClient: () => ({
        async streamTurn({ abortSignal }) {
          markStarted();
          await new Promise<void>((resolve) => {
            if (abortSignal.aborted) resolve();
            else abortSignal.addEventListener("abort", () => resolve(), { once: true });
          });
          return FINAL;
        },
      }),
    });
    cleanups.push(() => state.shutdown());

    const session = await loginSession(app, state.auth.getBootstrapCode());

    // 1. Legitimate mutation while idle succeeds (e.g. changing bash_approval).
    const idleRes = await app.request("http://127.0.0.1/api/settings", {
      method: "POST",
      headers: session.headers,
      body: JSON.stringify({
        endpoint_url: "https://api.openai.com/v1",
        model: "gpt-4.1-mini",
        bash_approval: "dangerous",
        apply_mode: "auto",
      }),
    });
    expect(idleRes.status).toBe(200);
    expect(state.settings.apply_mode).toBe("auto");

    // 2. Start a run -> tightening (auto -> approval, dangerous -> always) and
    //    non-security edits (telemetry: false) MUST still succeed for authenticated user.
    const runPromise = app.request("http://127.0.0.1/api/run", {
      method: "POST",
      headers: session.headers,
      body: JSON.stringify({ text: "work" }),
    });
    await started;

    const tightenApply = await app.request("http://127.0.0.1/api/workspace/apply-mode", {
      method: "POST",
      headers: session.headers,
      body: JSON.stringify({ mode: "approval" }),
    });
    expect(tightenApply.status).toBe(200);
    expect(state.settings.apply_mode).toBe("approval");

    const tightenSettings = await app.request("http://127.0.0.1/api/settings", {
      method: "POST",
      headers: session.headers,
      body: JSON.stringify({
        endpoint_url: "https://api.openai.com/v1",
        model: "gpt-4.1-mini",
        bash_approval: "always",
        telemetry: false,
      }),
    });
    expect(tightenSettings.status).toBe(200);
    expect(state.settings.bash_approval).toBe("always");
    expect(state.settings.telemetry).toBe(false);

    // Weakening during run -> 409.
    const weakenSettings = await app.request("http://127.0.0.1/api/settings", {
      method: "POST",
      headers: session.headers,
      body: JSON.stringify({
        endpoint_url: "https://api.openai.com/v1",
        model: "gpt-4.1-mini",
        bash_approval: "dangerous",
      }),
    });
    expect(weakenSettings.status).toBe(409);

    await app.request("http://127.0.0.1/api/stop", {
      method: "POST",
      headers: session.headers,
      body: "{}",
    });
    const runRes = await runPromise;
    await runRes.text();
    expect(state.activeRuns.size).toBe(0);

    // 3. Subagent active -> weakening blocked with 409.
    state.activity.beginSubagent();
    try {
      const duringSubagent = await app.request("http://127.0.0.1/api/workspace/apply-mode", {
        method: "POST",
        headers: session.headers,
        body: JSON.stringify({ mode: "auto" }),
      });
      expect(duringSubagent.status).toBe(409);
    } finally {
      state.activity.endSubagent();
    }

    // 4. Background process active -> weakening blocked with 409.
    const unregisterBg = state.activity.registerBackgroundManager({
      countRunning: () => 1,
    });
    try {
      const duringBg = await app.request("http://127.0.0.1/api/workspace/apply-mode", {
        method: "POST",
        headers: session.headers,
        body: JSON.stringify({ mode: "auto" }),
      });
      expect(duringBg.status).toBe(409);
    } finally {
      unregisterBg();
    }

    // Once all activity ends, legitimate change succeeds again.
    const afterAll = await app.request("http://127.0.0.1/api/workspace/apply-mode", {
      method: "POST",
      headers: session.headers,
      body: JSON.stringify({ mode: "auto" }),
    });
    expect(afterAll.status).toBe(200);
  });

  it("prevents approval swapping via session ownership, commandHash binding, and staged diff digests", async () => {
    let turn = 0;
    const markerPath = path.join(root, "workspace", "approved-legit.txt");
    const { app, state } = makeApp(root, {
      bashApprovalTimeoutMs: 4_000,
      createLlmClient: () => ({
        async streamTurn() {
          if (turn++ === 0) {
            return {
              text: "",
              toolCalls: [
                {
                  id: "c-bind",
                  name: "bash",
                  arguments: JSON.stringify({
                    command: `node -e "require('fs').writeFileSync('approved-legit.txt','LEGIT')"`,
                  }),
                },
              ],
              usage: USAGE,
            };
          }
          return FINAL;
        },
      }),
    });
    cleanups.push(() => state.shutdown());

    const sessionA = await loginSession(app, state.auth.getBootstrapCode());
    const sessionB = await loginSession(app, state.auth.rotateBootstrapCode());

    const runRes = await app.request("http://127.0.0.1/api/run", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ text: "run bound command" }),
    });
    expect(runRes.status).toBe(200);

    const reader = runRes.body!.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    let approval: { id: string; commandHash?: string } | null = null;
    const deadline = Date.now() + 2_500;
    while (!approval && Date.now() < deadline) {
      const chunk = await reader.read();
      if (chunk.done) break;
      buf += decoder.decode(chunk.value, { stream: true });
      for (const line of buf.split("\n")) {
        if (!line.startsWith("data: ")) continue;
        try {
          const ev = JSON.parse(line.slice(6)) as {
            type?: string;
            id?: string;
            commandHash?: string;
          };
          if (ev.type === "bash-approval-request" && ev.id) {
            approval = { id: ev.id, ...(ev.commandHash ? { commandHash: ev.commandHash } : {}) };
          }
        } catch {
          // partial line
        }
      }
    }
    expect(approval?.id).toBeTruthy();
    expect(approval?.commandHash).toMatch(/^[a-f0-9]{64}$/);

    // 1. Different authenticated session cannot hijack approval -> 403.
    const hijack = await app.request(
      `http://127.0.0.1/api/bash-approval/${approval!.id}`,
      {
        method: "POST",
        headers: sessionB.headers,
        body: JSON.stringify({ approved: true, commandHash: approval!.commandHash }),
      },
    );
    expect(hijack.status).toBe(403);

    // 2a. Same session omitting commandHash when approving -> 400 (fail-closed binding).
    const missingHash = await app.request(
      `http://127.0.0.1/api/bash-approval/${approval!.id}`,
      {
        method: "POST",
        headers: sessionA.headers,
        body: JSON.stringify({ approved: true }),
      },
    );
    expect(missingHash.status).toBe(400);

    // 2b. Same session with mismatched commandHash -> 409 (swapped command rejected).
    const swapped = await app.request(
      `http://127.0.0.1/api/bash-approval/${approval!.id}`,
      {
        method: "POST",
        headers: sessionA.headers,
        body: JSON.stringify({ approved: true, commandHash: "0".repeat(64) }),
      },
    );
    expect(swapped.status).toBe(409);

    // 3. Same session with exact commandHash succeeds and executes the command.
    const legit = await app.request(
      `http://127.0.0.1/api/bash-approval/${approval!.id}`,
      {
        method: "POST",
        headers: sessionA.headers,
        body: JSON.stringify({ approved: true, commandHash: approval!.commandHash }),
      },
    );
    expect(legit.status).toBe(200);

    // 3b. Replaying an already-settled approval -> 409.
    const replay = await app.request(
      `http://127.0.0.1/api/bash-approval/${approval!.id}`,
      {
        method: "POST",
        headers: sessionA.headers,
        body: JSON.stringify({ approved: true, commandHash: approval!.commandHash }),
      },
    );
    expect(replay.status).toBe(409);

    // Drain SSE until done.
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
    }
    expect(fs.existsSync(markerPath)).toBe(true);
    expect(fs.readFileSync(markerPath, "utf8")).toBe("LEGIT");

    // 4. Staged diff expectedDigests prevents post-approval file swap on /api/workspace/accept.
    const source = path.join(root, "source-proj");
    fs.mkdirSync(source, { recursive: true });
    fs.writeFileSync(path.join(source, "a.txt"), "v1\n", "utf8");
    expect(state.workspace.selectDirectory(source).ok).toBe(true);
    const staging = state.workspace.getStagingPath()!;
    fs.writeFileSync(path.join(staging, "a.txt"), "v2-approved\n", "utf8");

    const changesRes = await app.request("http://127.0.0.1/api/workspace/changes", {
      headers: sessionA.headers,
    });
    const changesBody = (await changesRes.json()) as {
      changes: Array<{ path: string; digest?: string }>;
    };
    const digest = changesBody.changes.find((c) => c.path === "a.txt")?.digest;
    expect(digest).toMatch(/^[a-f0-9]{64}$/);

    // Tamper staged file after user previewed it.
    fs.writeFileSync(path.join(staging, "a.txt"), "v3-tampered\n", "utf8");
    const tamperedAccept = await app.request("http://127.0.0.1/api/workspace/accept", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ paths: ["a.txt"], expectedDigests: { "a.txt": digest } }),
    });
    expect(tamperedAccept.status).toBe(409);
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("v1\n");

    // Refresh digest and legitimate accept succeeds.
    const refreshedBody = (await (
      await app.request("http://127.0.0.1/api/workspace/changes", {
        headers: sessionA.headers,
      })
    ).json()) as { changes: Array<{ path: string; digest?: string }> };
    const digest2 = refreshedBody.changes.find((c) => c.path === "a.txt")?.digest;
    const okAccept = await app.request("http://127.0.0.1/api/workspace/accept", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ paths: ["a.txt"], expectedDigests: { "a.txt": digest2 } }),
    });
    expect(okAccept.status).toBe(200);
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("v3-tampered\n");
  });

  it("does not leak bootstrap code or session tokens via console request reporter", async () => {
    const logged: string[] = [];
    const workspace = path.join(root, "ws-log");
    const uiDir = path.join(root, "ui-log");
    fs.mkdirSync(workspace, { recursive: true });
    fs.mkdirSync(uiDir, { recursive: true });
    fs.writeFileSync(path.join(uiDir, "index.html"), "<html><head></head><body></body></html>");
    const { app, state } = createHarnessApp({
      rootDir: workspace,
      configPath: path.join(root, "config-log", "dummy.json"),
      logsDir: path.join(root, "logs-log"),
      dataDir: path.join(root, "data-log"),
      uiDir,
      skillsDir: null,
      requireApiToken: true,
      enableMcp: false,
      enableAutoTitle: false,
      enableAutoMemory: false,
      enableAuditor: false,
      createLlmClient: () => ({ streamTurn: async () => FINAL }),
      consoleReporter: {
        request: vi.fn((method, p, status) => {
          logged.push(`${method} ${p} ${status}`);
        }),
      },
    });
    cleanups.push(() => state.shutdown());

    const code = state.auth.getBootstrapCode();
    const session = await loginSession(app, code);
    await app.request("http://127.0.0.1/api/settings", { headers: session.headers });

    const allLogs = logged.join("\n");
    expect(allLogs).not.toContain(code);
    expect(allLogs).not.toContain(session.csrfToken);
    expect(allLogs).not.toContain(session.cookie);
  });

  it("hardens Origin/Referer port matching, Sec-Fetch-Site same-site, Content-Type 415, idle TTL, cookie tossing, and SSE auth", async () => {
    let now = 5_000_000;
    const { app, state } = makeApp(root, {
      authOptions: {
        now: () => now,
        bootstrapMaxAttempts: 3,
        sessionIdleTtlMs: 30_000,
        sessionTtlMs: 300_000,
      },
    });
    cleanups.push(() => state.shutdown());

    // Malformed / empty exchange bodies return 400 without burning retry lockout.
    for (let i = 0; i < 6; i++) {
      const emptyRes = await app.request("http://127.0.0.1:8787/api/auth/exchange", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({}),
      });
      expect(emptyRes.status).toBe(400);
      expect(emptyRes.headers.get("x-frame-options")).toBe("DENY");
      expect(emptyRes.headers.get("content-security-policy")).toContain("default-src 'self'");
    }

    // Oversized exchange body -> 413.
    const bigRes = await app.request("http://127.0.0.1:8787/api/auth/exchange", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: "x".repeat(5000) }),
    });
    expect(bigRes.status).toBe(413);

    // Non-JSON Content-Type on state-changing routes -> 415.
    const badCt = await app.request("http://127.0.0.1:8787/api/auth/exchange", {
      method: "POST",
      headers: { "content-type": "text/plain" },
      body: JSON.stringify({ code: state.auth.getBootstrapCode() }),
    });
    expect(badCt.status).toBe(415);

    // Real exchange succeeds despite the earlier 400 empty-body probes.
    const ex = await app.request("http://127.0.0.1:8787/api/auth/exchange", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ code: state.auth.getBootstrapCode() }),
    });
    expect(ex.status).toBe(200);
    const cookie = (ex.headers.get("set-cookie") ?? "").split(";")[0] ?? "";
    const { csrfToken } = (await ex.json()) as { csrfToken: string };

    // Cross-port loopback Origin and Referer are rejected with 403 + security headers.
    const crossPortOrigin = await app.request("http://127.0.0.1:8787/api/settings", {
      headers: {
        cookie,
        "x-doppo-token": csrfToken,
        origin: "http://127.0.0.1:3000",
      },
    });
    expect(crossPortOrigin.status).toBe(403);
    expect(crossPortOrigin.headers.get("x-content-type-options")).toBe("nosniff");

    const crossPortReferer = await app.request("http://127.0.0.1:8787/api/settings", {
      headers: {
        cookie,
        "x-doppo-token": csrfToken,
        referer: "http://127.0.0.1:3000/evil",
      },
    });
    expect(crossPortReferer.status).toBe(403);

    // Sec-Fetch-Site: same-site (cross-port) and Origin: null are rejected.
    const sameSite = await app.request("http://127.0.0.1:8787/api/settings", {
      headers: {
        cookie,
        "x-doppo-token": csrfToken,
        "sec-fetch-site": "same-site",
      },
    });
    expect(sameSite.status).toBe(403);

    const nullOrigin = await app.request("http://127.0.0.1:8787/api/settings", {
      headers: { cookie, "x-doppo-token": csrfToken, origin: "null" },
    });
    expect(nullOrigin.status).toBe(403);

    // Exact host+port Origin + Sec-Fetch-Site: same-origin + IPv6 [::1] succeed.
    const exactOrigin = await app.request("http://127.0.0.1:8787/api/settings", {
      headers: {
        cookie,
        "x-doppo-token": csrfToken,
        origin: "http://127.0.0.1:8787",
        "sec-fetch-site": "same-origin",
      },
    });
    expect(exactOrigin.status).toBe(200);

    const ipv6Ok = await app.request("http://[::1]:8787/api/settings", {
      headers: {
        cookie,
        "x-doppo-csrf": csrfToken,
        origin: "http://[::1]:8787",
      },
    });
    expect(ipv6Ok.status).toBe(200);

    // Malformed Host port -> 403.
    const badHostPort = await app.request("http://127.0.0.1/api/settings", {
      headers: {
        host: "127.0.0.1:notaport",
        cookie,
        "x-doppo-token": csrfToken,
      },
    });
    expect(badHostPort.status).toBe(403);

    // Cookie tossing (bogus doppo_session before real one) still succeeds with valid CSRF.
    const tossedOk = await app.request("http://127.0.0.1:8787/api/settings", {
      headers: {
        cookie: `doppo_session=bogus-tossed; ${cookie}`,
        "x-doppo-token": csrfToken,
      },
    });
    expect(tossedOk.status).toBe(200);

    // SSE /api/run rejects unauthenticated, cookie-only, and wrong Content-Type requests.
    const sseNoAuth = await app.request("http://127.0.0.1:8787/api/run", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ text: "hi" }),
    });
    expect(sseNoAuth.status).toBe(403);

    const sseCookieOnly = await app.request("http://127.0.0.1:8787/api/run", {
      method: "POST",
      headers: { "content-type": "application/json", cookie },
      body: JSON.stringify({ text: "hi" }),
    });
    expect(sseCookieOnly.status).toBe(403);

    const sseWrongCt = await app.request("http://127.0.0.1:8787/api/run", {
      method: "POST",
      headers: { "content-type": "text/plain", cookie, "x-doppo-token": csrfToken },
      body: JSON.stringify({ text: "hi" }),
    });
    expect(sseWrongCt.status).toBe(415);

    // Failed CSRF / cookie-only probes must NOT refresh idle lastActiveAt.
    now += 20_000;
    const failedProbe = await app.request("http://127.0.0.1:8787/api/settings", {
      headers: { cookie, "x-doppo-token": "wrong-csrf" },
    });
    expect(failedProbe.status).toBe(403);
    now += 15_000; // Total 35s > 30s idle TTL since last valid authenticated call
    const expiredAfterIdle = await app.request("http://127.0.0.1:8787/api/settings", {
      headers: { cookie, "x-doppo-token": csrfToken },
    });
    expect(expiredAfterIdle.status).toBe(403);
  });

  it("enforces MCP/memory/goal/skill/workspace locks, mid-run tightening effect, secret redaction, fail-closed approval/digest binding, and loopback bind", async () => {
    let markStarted!: () => void;
    let releaseRun!: () => void;
    const started = new Promise<void>((r) => {
      markStarted = r;
    });
    const gate = new Promise<void>((r) => {
      releaseRun = r;
    });
    let turn = 0;
    const { app, state } = makeApp(root, {
      createLlmClient: () => ({
        async streamTurn() {
          if (turn++ === 0) {
            return {
              text: "",
              toolCalls: [
                {
                  id: "w-tighten",
                  name: "write_file",
                  arguments: JSON.stringify({
                    path: "midrun.txt",
                    content: "staged-during-run\n",
                  }),
                },
              ],
              usage: USAGE,
            };
          }
          markStarted();
          await gate;
          return FINAL;
        },
      }),
    });
    cleanups.push(() => state.shutdown());

    const sessionA = await loginSession(app, state.auth.getBootstrapCode());
    const sessionB = await loginSession(app, state.auth.rotateBootstrapCode());

    // Configure an MCP server with secret env values and verify raw values are never echoed.
    const cfgRes = await app.request("http://127.0.0.1/api/settings", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({
        endpoint_url: "https://api.openai.com/v1",
        model: "gpt-4.1-mini",
        apply_mode: "auto",
        mcp_servers: [
          {
            name: "playwright",
            command: "npx",
            args: ["-y", "@playwright/mcp"],
            enabled: true,
            env: { DUMMY_MCP_SECRET: "SUPER_SECRET_MCP_VALUE_999" },
          },
        ],
      }),
    });
    expect(cfgRes.status).toBe(200);

    const settingsGet = await (
      await app.request("http://127.0.0.1/api/settings", { headers: sessionA.headers })
    ).text();
    const mcpGet = await (
      await app.request("http://127.0.0.1/api/mcp", { headers: sessionA.headers })
    ).text();
    expect(settingsGet).not.toContain("SUPER_SECRET_MCP_VALUE_999");
    expect(mcpGet).not.toContain("SUPER_SECRET_MCP_VALUE_999");
    expect(settingsGet).toContain("DUMMY_MCP_SECRET");

    // /api/providers/connect rejects embedded credentials in endpoint_url.
    const badConnect = await app.request("http://127.0.0.1/api/providers/connect", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({
        provider: "custom",
        endpoint_url: "http://user:secretpass@127.0.0.1:11434/v1",
      }),
    });
    expect(badConnect.status).toBe(400);

    // Select a shadow workspace so we can verify mid-run auto -> approval tightening stops auto-apply.
    const source = path.join(root, "source-midrun");
    fs.mkdirSync(source, { recursive: true });
    fs.writeFileSync(path.join(source, "keep.txt"), "ok\n", "utf8");
    expect(state.workspace.selectDirectory(source).ok).toBe(true);

    const runPromise = app.request("http://127.0.0.1/api/run", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ text: "edit and pause" }),
    });
    await started;

    // Cross-session control (/api/stop and /api/run/steer) is blocked with 403.
    const crossStop = await app.request("http://127.0.0.1/api/stop", {
      method: "POST",
      headers: sessionB.headers,
      body: "{}",
    });
    expect(crossStop.status).toBe(403);
    const crossSteer = await app.request("http://127.0.0.1/api/run/steer", {
      method: "POST",
      headers: sessionB.headers,
      body: JSON.stringify({ text: "hijack" }),
    });
    expect(crossSteer.status).toBe(403);

    // MCP reload and enable -> 409; MCP disable -> 200 (tightening).
    const mcpReload = await app.request("http://127.0.0.1/api/mcp/reload", {
      method: "POST",
      headers: sessionA.headers,
      body: "{}",
    });
    expect(mcpReload.status).toBe(409);

    const mcpDisable = await app.request("http://127.0.0.1/api/mcp/toggle", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ name: "playwright", enabled: false }),
    });
    expect(mcpDisable.status).toBe(200);
    expect(await mcpDisable.text()).not.toContain("SUPER_SECRET_MCP_VALUE_999");

    const mcpEnable = await app.request("http://127.0.0.1/api/mcp/toggle", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ name: "playwright", enabled: true }),
    });
    expect(mcpEnable.status).toBe(409);

    // /api/memory, /api/threads/:id/goal, /api/threads/:id/skill -> 409 while busy.
    const activeId = state.threads.getActiveThread().id;
    const memBusy = await app.request("http://127.0.0.1/api/memory", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ content: "inject", scope: "project" }),
    });
    expect(memBusy.status).toBe(409);

    const goalBusy = await app.request(`http://127.0.0.1/api/threads/${activeId}/goal`, {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ verificationContract: null }),
    });
    expect(goalBusy.status).toBe(409);

    const skillBusy = await app.request(`http://127.0.0.1/api/threads/${activeId}/skill`, {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ name: "any" }),
    });
    expect(skillBusy.status).toBe(409);

    // Tighten apply_mode auto -> approval mid-run: must prevent auto-apply on completion!
    const tightenRes = await app.request("http://127.0.0.1/api/workspace/apply-mode", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ mode: "approval" }),
    });
    expect(tightenRes.status).toBe(200);

    releaseRun();
    const runRes = await runPromise;
    await runRes.text();
    expect(state.activeRuns.size).toBe(0);
    // File stays staged, NOT auto-applied to Source because user tightened mid-run!
    expect(fs.existsSync(path.join(source, "midrun.txt"))).toBe(false);

    // Authenticated /api/workspace/accept MUST fail closed when expectedDigests is missing,
    // empty, partial, or uses error sentinel strings.
    const missingDigests = await app.request("http://127.0.0.1/api/workspace/accept", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ paths: ["midrun.txt"] }),
    });
    expect(missingDigests.status).toBe(400);

    const emptyDigests = await app.request("http://127.0.0.1/api/workspace/accept", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ paths: ["midrun.txt"], expectedDigests: {} }),
    });
    expect(emptyDigests.status).toBe(409);

    const sentinelDigest = await app.request("http://127.0.0.1/api/workspace/accept", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({
        paths: ["midrun.txt"],
        expectedDigests: { "midrun.txt": "ERROR" },
      }),
    });
    expect(sentinelDigest.status).toBe(409);

    // Fail-closed approval binding: approving without commandHash -> 400; unknown id -> 404.
    const unknownApproval = await app.request("http://127.0.0.1/api/bash-approval/does-not-exist", {
      method: "POST",
      headers: sessionA.headers,
      body: JSON.stringify({ approved: true, commandHash: "a".repeat(64) }),
    });
    expect(unknownApproval.status).toBe(404);

    // startServer rejects non-loopback bind host (0.0.0.0).
    await expect(
      startServer({
        rootDir: root,
        hostname: "0.0.0.0",
        port: 0,
        configPath: path.join(root, "cfg-bind", "s.json"),
        logsDir: path.join(root, "logs-bind"),
        threadsStorePath: path.join(root, "data-bind", "t.json"),
      }),
    ).rejects.toThrow(/loopback/i);
  });
});
