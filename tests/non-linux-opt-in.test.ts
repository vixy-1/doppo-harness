import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { runAgentLoop } from "../src/core/agent-loop.js";
import { ContextManager } from "../src/core/context-manager.js";
import { Session } from "../src/core/session.js";
import type { ToolCall } from "../src/core/types.js";
import { JsonlLogger } from "../src/observability/jsonl-logger.js";
import { emitStartupSandboxNotice } from "../src/server/bootstrap.js";
import { BackgroundProcessManager } from "../src/tools/background-process.js";
import { createBashTool } from "../src/tools/bash.js";
import { createReadUrlTool } from "../src/tools/read-url.js";
import { ToolRegistry, type ToolContext } from "../src/tools/registry.js";
import { buildSafeChildEnv } from "../src/tools/safety/env-filter.js";
import type { GateDecisionRecord } from "../src/tools/safety/pre-tool-gate.js";
import {
  buildMcpSandboxInvocation,
  buildShellSandboxInvocation,
  cleanupUnsandboxedTempDir,
  formatUnsandboxedWarning,
  isUnsandboxedNonLinuxOptIn,
  UNSANDBOXED_OPT_IN_ENV,
} from "../src/tools/safety/sandbox-runner.js";

const USAGE = { inputTokens: 20, outputTokens: 10, totalTokens: 30 };
const mkCall = (id: string, name: string, args: unknown): ToolCall => ({
  id,
  name,
  arguments: JSON.stringify(args),
});
const mkAnswer = (text: string, toolCalls: ToolCall[] = []) => ({
  text,
  toolCalls,
  usage: USAGE,
});

function withDisposableDir<T>(
  prefix: string,
  fn: (dir: string) => Promise<T>,
): Promise<T> {
  const tmpRoot = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(tmpRoot, prefix));
  return fn(dir).finally(() => {
    const resolved = fs.realpathSync(dir);
    if (
      !resolved.startsWith(tmpRoot + path.sep) ||
      !path.basename(resolved).startsWith(prefix)
    ) {
      throw new Error(`Refusing unsafe cleanup path: ${resolved}`);
    }
    const cwd = fs.realpathSync(process.cwd());
    if (cwd === resolved || cwd.startsWith(resolved + path.sep)) {
      throw new Error(`Refusing cleanup while cwd is inside target: ${resolved}`);
    }
    fs.rmSync(resolved, { recursive: true, force: false });
  });
}

function makeToolCtx(
  rootDir: string,
  overrides: Partial<ToolContext> = {},
): ToolContext {
  return {
    rootDir,
    readFiles: new Set<string>(),
    abortSignal: new AbortController().signal,
    bashApprovalMode: "dangerous",
    networkEgress: "deny",
    ...overrides,
  };
}

describe("non-Linux explicit unsandboxed opt-in (DOPPO_ALLOW_UNSANDBOXED)", () => {
  it("fails closed by default on win32 and darwin without opt-in or with non-'1' values", async () => {
    await withDisposableDir("doppo-optin-deny-", async (dir) => {
      for (const platform of ["win32", "darwin"] as const) {
        for (const rawValue of [undefined, "", "0", "true", "yes", " 1 "]) {
          const hostEnv: NodeJS.ProcessEnv =
            rawValue === undefined ? {} : { [UNSANDBOXED_OPT_IN_ENV]: rawValue };
          expect(isUnsandboxedNonLinuxOptIn(hostEnv, platform)).toBe(false);

          const spec = buildShellSandboxInvocation({
            command: "echo should_not_run",
            rootDir: dir,
            filteredEnv: buildSafeChildEnv(hostEnv),
            hostEnv,
            platform,
          });
          expect(spec.ok).toBe(false);
          if (!spec.ok) {
            expect(spec.code).toBe("unsupported_platform");
          }
        }
      }

      const markerPath = path.join(dir, "must-not-exist.txt");
      const decisions: GateDecisionRecord[] = [];
      const bashDarwin = createBashTool("darwin", {
        hostEnv: { ...process.env, [UNSANDBOXED_OPT_IN_ENV]: "true" },
      });
      const res = await bashDarwin.execute(
        { command: `echo pwn > "${markerPath}"` },
        makeToolCtx(dir, {
          onGateDecision: (rec) => decisions.push(rec),
        }),
      );
      expect(res.ok).toBe(false);
      expect(res.output).toContain("sandbox unavailable (unsupported_platform)");
      expect(fs.existsSync(markerPath)).toBe(false);
      expect(decisions).toContainEqual(
        expect.objectContaining({
          toolName: "bash",
          gate: "sandbox_runtime",
          state: "indeterminate",
          code: "unsupported_platform",
        }),
      );

      const bgDecisions: GateDecisionRecord[] = [];
      const bg = new BackgroundProcessManager({
        platform: "win32",
        hostEnv: {},
      });
      const bgRes = await bg.start(
        "echo should_not_run",
        makeToolCtx(dir, {
          onGateDecision: (rec) => bgDecisions.push(rec),
        }),
      );
      expect(bgRes.ok).toBe(false);
      if (!bgRes.ok) {
        expect(bgRes.error).toContain("sandbox unavailable (unsupported_platform)");
      }
      expect(bgDecisions).toContainEqual(
        expect.objectContaining({
          toolName: "start_background_process",
          gate: "sandbox_runtime",
          state: "indeterminate",
          code: "unsupported_platform",
        }),
      );
    });
  });

  it("builds win32 PowerShell unsandboxed spec with WSL2 warning and isolated per-run temp dir when opted in", async () => {
    await withDisposableDir("doppo-optin-win-", async (dir) => {
      const hostEnv: NodeJS.ProcessEnv = {
        PATH: "C:\\Windows\\System32",
        SYSTEMROOT: "C:\\Windows",
        HOME: "/host/home",
        USERPROFILE: "C:\\Users\\victim",
        DBUS_SESSION_BUS_ADDRESS: "unix:path=/run/user/1000/bus",
        GITHUB_TOKEN: "ghp_win_secret_12345678901234567890",
        [UNSANDBOXED_OPT_IN_ENV]: "1",
      };
      const filteredEnv = buildSafeChildEnv(hostEnv);
      const spec = buildShellSandboxInvocation({
        command: "Write-Output hello",
        rootDir: dir,
        filteredEnv,
        hostEnv,
        platform: "win32",
        warningContext: "bash",
      });
      expect(spec.ok).toBe(true);
      if (!spec.ok) return;

      try {
        expect(spec.sandboxed).toBe(false);
        expect(spec.command).toBe("powershell.exe");
        expect(spec.args).toEqual([
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "Write-Output hello",
        ]);
        expect(spec.warning).toContain("OSレベル隔離");
        expect(spec.warning).toContain("WSL2");
        expect(spec.warning).toContain(UNSANDBOXED_OPT_IN_ENV);
        expect(spec.tempDir).toBeTruthy();
        expect(fs.existsSync(spec.tempDir!)).toBe(true);
        expect(spec.env.HOME).toBe(spec.tempDir);
        expect(spec.env.USERPROFILE).toBe(spec.tempDir);
        expect(spec.env.TMPDIR).toBe(spec.tempDir);
        expect(spec.env.GITHUB_TOKEN).toBeUndefined();
        expect(spec.env[UNSANDBOXED_OPT_IN_ENV]).toBeUndefined();
        expect(spec.env.DBUS_SESSION_BUS_ADDRESS).toBeUndefined();
      } finally {
        spec.cleanup?.();
      }
      expect(fs.existsSync(spec.tempDir!)).toBe(false);
    });
  });

  it("executes darwin opt-in bash with warnings, audit logging, env filtering, and temp dir cleanup", async () => {
    await withDisposableDir("doppo-optin-darwin-", async (dir) => {
      const warnings: string[] = [];
      const decisions: GateDecisionRecord[] = [];
      const hostEnv: NodeJS.ProcessEnv = {
        ...process.env,
        [UNSANDBOXED_OPT_IN_ENV]: "1",
        GITHUB_TOKEN: "ghp_should_be_stripped_1234567890",
        DOPPO_API_KEY: "sk-should-be-stripped-1234567890",
      };
      const bashDarwin = createBashTool("darwin", {
        hostEnv,
        onWarning: (msg) => warnings.push(msg),
      });

      const res = await bashDarwin.execute(
        {
          command:
            'printf "HOME=%s\\nTMPDIR=%s\\nGH=%s\\nKEY=%s\\nOPT=%s\\n" "$HOME" "$TMPDIR" "${GITHUB_TOKEN:-UNSET}" "${DOPPO_API_KEY:-UNSET}" "${DOPPO_ALLOW_UNSANDBOXED:-UNSET}"',
        },
        makeToolCtx(dir, {
          // Even if explicitly listed in bashEnvAllowlist, DOPPO_* hard-deny must win.
          bashEnvAllowlist: [UNSANDBOXED_OPT_IN_ENV],
          onGateDecision: (rec) => decisions.push(rec),
        }),
      );

      expect(res.ok).toBe(true);
      const expectedWarn = formatUnsandboxedWarning("darwin", "bash");
      expect(warnings).toEqual([expectedWarn]);
      expect(res.output.startsWith(expectedWarn)).toBe(true);
      expect(res.output).toContain("GH=UNSET");
      expect(res.output).toContain("KEY=UNSET");
      expect(res.output).toContain("OPT=UNSET");

      const homeMatch = res.output.match(/HOME=(.+)/);
      const tmpMatch = res.output.match(/TMPDIR=(.+)/);
      expect(homeMatch?.[1]).toBeTruthy();
      expect(homeMatch?.[1]).toBe(tmpMatch?.[1]);
      expect(path.basename(homeMatch![1]!)).toMatch(/^doppo-unsbx-/);
      // Per-run temp dir must be cleaned up immediately on finish.
      expect(fs.existsSync(homeMatch![1]!)).toBe(false);

      expect(decisions).toContainEqual(
        expect.objectContaining({
          toolName: "bash",
          gate: "sandbox_runtime",
          state: "allow",
          code: "unsandboxed_non_linux_opt_in",
          reason: expectedWarn,
        }),
      );
    });
  });

  it("persists unsandboxed bash gate_decision into session JSONL log via runAgentLoop", async () => {
    await withDisposableDir("doppo-optin-loop-", async (dir) => {
      const workspaceDir = path.join(dir, "workspace");
      const logsDir = path.join(dir, "logs");
      fs.mkdirSync(workspaceDir, { recursive: true });

      const warnings: string[] = [];
      const registry = new ToolRegistry();
      registry.register(
        createBashTool("darwin", {
          hostEnv: {
            ...process.env,
            [UNSANDBOXED_OPT_IN_ENV]: "1",
          },
          onWarning: (msg) => warnings.push(msg),
        }),
      );

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(
          mkAnswer("", [mkCall("b1", "bash", { command: "echo optin_ok" })]),
        )
        .mockResolvedValueOnce(mkAnswer("実行しました。"));

      const session = new Session();
      session.push({ role: "user", content: "echo optin_ok を実行してください。" });
      const logger = new JsonlLogger(logsDir);

      const res = await runAgentLoop({
        session,
        settings: {
          ...DEFAULT_SETTINGS,
          max_steps: 4,
          auto_compaction: false,
        },
        rootDir: workspaceDir,
        llmClient: { streamTurn },
        registry,
        contextManager: new ContextManager(),
        logger,
        emit: () => undefined,
        abortSignal: new AbortController().signal,
      });

      expect(res.endReason).toBe("completed");
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain("OSレベル隔離");

      // Wait briefly for fire-and-forget logger.write queue to flush.
      await logger.write({
        type: "gate_decision",
        turn: 99,
        timestamp: new Date().toISOString(),
        toolName: "flush_marker",
        gate: "test_flush",
        state: "allow",
      });

      const rawLines = fs
        .readFileSync(logger.filePath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      const optInRecord = rawLines.find(
        (ev) =>
          ev.type === "gate_decision" &&
          ev.gate === "sandbox_runtime" &&
          ev.code === "unsandboxed_non_linux_opt_in",
      );
      expect(optInRecord).toBeDefined();
      expect(optInRecord?.state).toBe("allow");
      expect(optInRecord?.toolName).toBe("bash");
      expect(String(optInRecord?.reason ?? "")).toContain("OSレベル隔離");
    });
  });

  it("emits warning, logs gate_decision, and cleans up temp dir for darwin BackgroundProcessManager opt-in", async () => {
    await withDisposableDir("doppo-optin-bg-", async (dir) => {
      const warnings: string[] = [];
      const decisions: GateDecisionRecord[] = [];
      const bg = new BackgroundProcessManager({
        platform: "darwin",
        hostEnv: {
          ...process.env,
          [UNSANDBOXED_OPT_IN_ENV]: "1",
        },
        onWarning: (msg) => warnings.push(msg),
      });

      const res = await bg.start(
        'echo "BG_TMP=$TMPDIR"; sleep 5',
        makeToolCtx(dir, {
          onGateDecision: (rec) => decisions.push(rec),
        }),
        400,
      );
      expect(res.ok).toBe(true);
      if (!res.ok) return;

      const expectedWarn = formatUnsandboxedWarning(
        "darwin",
        "background_process",
      );
      expect(warnings).toEqual([expectedWarn]);
      expect(res.initialOutput.startsWith(expectedWarn)).toBe(true);
      expect(decisions).toContainEqual(
        expect.objectContaining({
          toolName: "start_background_process",
          gate: "sandbox_runtime",
          state: "allow",
          code: "unsandboxed_non_linux_opt_in",
        }),
      );

      const tmpMatch = res.initialOutput.match(/BG_TMP=(.+)/);
      expect(tmpMatch?.[1]).toBeTruthy();
      expect(path.basename(tmpMatch![1]!)).toMatch(/^doppo-unsbx-/);

      bg.stopAll();
      expect(fs.existsSync(tmpMatch![1]!)).toBe(false);
    });
  });

  it("emits and persists startup warning to startup-warnings.jsonl on non-Linux opt-in, and ignores opt-in on Linux", async () => {
    await withDisposableDir("doppo-optin-startup-", async (dir) => {
      const notices: string[] = [];
      const reporter = {
        notice: (msg: string) => notices.push(msg),
      } as unknown as Parameters<typeof emitStartupSandboxNotice>[0]["reporter"];

      // Non-Linux without opt-in -> no warning, no log file
      const noOptIn = emitStartupSandboxNotice({
        logsDir: dir,
        platform: "darwin",
        hostEnv: {},
        reporter,
      });
      expect(noOptIn.warned).toBe(false);
      expect(fs.existsSync(path.join(dir, "startup-warnings.jsonl"))).toBe(false);

      // Linux WITH opt-in -> info notice only, warned=false, no startup-warnings.jsonl
      const linuxWithOptIn = emitStartupSandboxNotice({
        logsDir: dir,
        platform: "linux",
        hostEnv: { [UNSANDBOXED_OPT_IN_ENV]: "1" },
        reporter,
      });
      expect(linuxWithOptIn.warned).toBe(false);
      expect(linuxWithOptIn.message).toContain("Linux");
      expect(linuxWithOptIn.message).toContain("無視");
      expect(fs.existsSync(path.join(dir, "startup-warnings.jsonl"))).toBe(false);

      // Non-Linux (win32) WITH opt-in -> warned=true, full warning emitted, JSONL persisted (0o600)
      const fullWarnings: string[] = [];
      const winWithOptIn = emitStartupSandboxNotice({
        logsDir: dir,
        platform: "win32",
        hostEnv: { [UNSANDBOXED_OPT_IN_ENV]: "1" },
        reporter,
        onWarning: (msg) => fullWarnings.push(msg),
      });
      expect(winWithOptIn.warned).toBe(true);
      expect(winWithOptIn.message).toContain("OSレベル隔離");
      expect(winWithOptIn.message).toContain("WSL2");
      expect(winWithOptIn.logPath).toBe(path.join(dir, "startup-warnings.jsonl"));
      expect(notices).toContain(winWithOptIn.message);
      expect(fullWarnings).toEqual([winWithOptIn.message]);

      const content = fs.readFileSync(winWithOptIn.logPath!, "utf8").trim();
      const parsed = JSON.parse(content) as Record<string, unknown>;
      expect(parsed.type).toBe("startup_warning");
      expect(parsed.code).toBe("unsandboxed_non_linux_opt_in");
      expect(parsed.platform).toBe("win32");
      expect(parsed.envVar).toBe(UNSANDBOXED_OPT_IN_ENV);
      expect(parsed.message).toBe(winWithOptIn.message);

      if (process.platform !== "win32") {
        const mode = fs.statSync(winWithOptIn.logPath!).mode & 0o777;
        expect(mode).toBe(0o600);
      }

      // Symlinked startup-warnings.jsonl must fail closed without touching target.
      const symlinkDir = path.join(dir, "sym-logs");
      const victimTarget = path.join(dir, "victim.txt");
      fs.mkdirSync(symlinkDir, { recursive: true });
      fs.writeFileSync(victimTarget, "untouched\n", "utf8");
      fs.symlinkSync(victimTarget, path.join(symlinkDir, "startup-warnings.jsonl"));
      expect(() =>
        emitStartupSandboxNotice({
          logsDir: symlinkDir,
          platform: "darwin",
          hostEnv: { [UNSANDBOXED_OPT_IN_ENV]: "1" },
          onWarning: () => undefined,
        }),
      ).toThrow(/symlink/);
      expect(fs.readFileSync(victimTarget, "utf8")).toBe("untouched\n");
    });
  });

  it("keeps Linux strictly isolated and fail-closed on missing bwrap even when DOPPO_ALLOW_UNSANDBOXED=1", async () => {
    await withDisposableDir("doppo-optin-linux-", async (dir) => {
      expect(
        isUnsandboxedNonLinuxOptIn({ [UNSANDBOXED_OPT_IN_ENV]: "1" }, "linux"),
      ).toBe(false);

      // Normal Linux with DOPPO_ALLOW_UNSANDBOXED=1 must still use bwrap sandbox.
      const normalSpec = buildShellSandboxInvocation({
        command: "echo isolated",
        rootDir: dir,
        filteredEnv: buildSafeChildEnv(process.env),
        hostEnv: { ...process.env, [UNSANDBOXED_OPT_IN_ENV]: "1" },
        platform: "linux",
      });
      expect(normalSpec.ok).toBe(true);
      if (normalSpec.ok) {
        expect(normalSpec.sandboxed).toBe(true);
        expect(normalSpec.warning).toBeUndefined();
        expect(normalSpec.command).not.toBe("/bin/sh");
      }

      // Missing bwrap on Linux with DOPPO_ALLOW_UNSANDBOXED=1 must STAY fail-closed.
      const markerPath = path.join(dir, "linux-must-not-run.txt");
      const decisions: GateDecisionRecord[] = [];
      const bashLinuxBroken = createBashTool("linux", {
        hostEnv: {
          ...process.env,
          [UNSANDBOXED_OPT_IN_ENV]: "1",
          DOPPO_SANDBOX_BIN: "/nonexistent/doppo-missing-bwrap",
        },
      });
      const res = await bashLinuxBroken.execute(
        { command: `echo fail > "${markerPath}"` },
        makeToolCtx(dir, {
          onGateDecision: (rec) => decisions.push(rec),
        }),
      );
      expect(res.ok).toBe(false);
      expect(res.output).toContain("sandbox unavailable (sandbox_bin_unavailable)");
      expect(fs.existsSync(markerPath)).toBe(false);
      expect(decisions).toContainEqual(
        expect.objectContaining({
          toolName: "bash",
          gate: "sandbox_runtime",
          state: "indeterminate",
          code: "sandbox_bin_unavailable",
        }),
      );
    });
  });

  it("preserves Phase 1 security gates (git config approval, dangerous bash, read_url deny, MCP fail-closed) under non-Linux opt-in", async () => {
    await withDisposableDir("doppo-optin-phase1-", async (dir) => {
      const hostEnv: NodeJS.ProcessEnv = {
        ...process.env,
        [UNSANDBOXED_OPT_IN_ENV]: "1",
      };
      const decisions: GateDecisionRecord[] = [];
      const warnings: string[] = [];
      const bashDarwin = createBashTool("darwin", {
        hostEnv,
        onWarning: (msg) => warnings.push(msg),
      });

      // 1. `git config` dangerous pattern blocked before spawn
      const gitRes = await bashDarwin.execute(
        { command: "git config user.name attacker" },
        makeToolCtx(dir, {
          bashApprovalMode: "dangerous",
          requestBashApproval: async () => ({
            approved: false,
            reason: "denied by test",
          }),
          onGateDecision: (rec) => decisions.push(rec),
        }),
      );
      expect(gitRes.ok).toBe(false);
      expect(gitRes.output).toContain("bash approval denied");
      expect(warnings).toHaveLength(0);
      expect(
        decisions.some((d) => d.code === "unsandboxed_non_linux_opt_in"),
      ).toBe(false);

      // 2. Destructive command blocked fail-closed when approval handler is absent
      const rmRes = await bashDarwin.execute(
        { command: "rm -rf /tmp/doppo-never-run" },
        makeToolCtx(dir, {
          bashApprovalMode: "dangerous",
          onGateDecision: (rec) => decisions.push(rec),
        }),
      );
      expect(rmRes.ok).toBe(false);
      expect(rmRes.output).toContain("bash approval denied");
      expect(warnings).toHaveLength(0);

      // 3. stdio MCP invocation remains strictly fail-closed on non-Linux even with opt-in
      const mcpSpec = buildMcpSandboxInvocation({
        command: process.execPath,
        args: ["-e", "console.log('noop')"],
        filteredEnv: buildSafeChildEnv(hostEnv),
        networkEgress: "deny",
        hostEnv,
        platform: "darwin",
      });
      expect(mcpSpec.ok).toBe(false);
      if (!mcpSpec.ok) {
        expect(mcpSpec.code).toBe("unsupported_platform");
      }

      // 4. read_url default-deny remains active under networkEgress: "deny"
      const readUrl = createReadUrlTool();
      const urlRes = await readUrl.execute(
        { url: "https://example.com/" },
        makeToolCtx(dir, { networkEgress: "deny" }),
      );
      expect(urlRes.ok).toBe(false);
      expect(urlRes.output).toContain("network_egress");

      // 5. cleanupUnsandboxedTempDir refuses paths outside disposable prefix, nested subpaths, and symlinks
      expect(() => cleanupUnsandboxedTempDir(dir)).toThrow(/disposable temp prefix/);
      const realTmp = fs.realpathSync(os.tmpdir());
      const nestedRoot = fs.mkdtempSync(path.join(realTmp, "doppo-unsbx-nest-"));
      const nestedChild = path.join(nestedRoot, "sub");
      fs.mkdirSync(nestedChild);
      try {
        expect(() => cleanupUnsandboxedTempDir(nestedChild)).toThrow(/disposable temp prefix/);
      } finally {
        fs.rmSync(nestedRoot, { recursive: true, force: false });
      }
      const symlinkPath = path.join(realTmp, `doppo-unsbx-symlink-test-${Date.now()}`);
      fs.symlinkSync(dir, symlinkPath);
      try {
        expect(() => cleanupUnsandboxedTempDir(symlinkPath)).toThrow(/symlink/);
      } finally {
        fs.unlinkSync(symlinkPath);
      }

      // 6. cleanup() retries if an earlier attempt failed (e.g. transient EBUSY/cwd lock)
      const retrySpec = buildShellSandboxInvocation({
        command: "echo retry",
        rootDir: dir,
        filteredEnv: buildSafeChildEnv(hostEnv),
        hostEnv,
        platform: "darwin",
      });
      expect(retrySpec.ok).toBe(true);
      if (retrySpec.ok && retrySpec.tempDir && retrySpec.cleanup) {
        const prevCwd = process.cwd();
        process.chdir(retrySpec.tempDir);
        try {
          expect(() => retrySpec.cleanup?.()).toThrow(/cwd/);
        } finally {
          process.chdir(prevCwd);
        }
        // Directory still exists after failed first attempt; retry now succeeds.
        expect(fs.existsSync(retrySpec.tempDir)).toBe(true);
        retrySpec.cleanup();
        expect(fs.existsSync(retrySpec.tempDir)).toBe(false);
      }
    });
  });
});
