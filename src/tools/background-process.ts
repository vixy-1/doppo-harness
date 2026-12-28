import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import { StringDecoder } from "node:string_decoder";
import { z } from "zod";
import { buildChildEnv, capOutput } from "./bash.js";
import type { HarnessTool, ToolContext } from "./registry.js";
import { needsBashApproval } from "./safety/bash-approval.js";
import {
  evaluateBashApprovalDecision,
  formatGateError,
  recordGateDecision,
} from "./safety/pre-tool-gate.js";
import {
  buildShellSandboxInvocation,
  formatCgroupOomMessage,
  formatSandboxProfileTag,
  inspectCgroupOomKill,
  type SandboxResourceLimits,
  type SandboxResourceProfile,
} from "./safety/sandbox-runner.js";

const MAX_CONCURRENT_PROCESSES = 5;
const MAX_BUFFER_CHARS = 32_000;

interface ManagedProcess {
  id: string;
  command: string;
  pid: number | undefined;
  child: ChildProcess;
  output: string;
  running: boolean;
  exitCode: number | null;
  startedAt: number;
  sandboxProfileTag: string;
  cgroupScopeUnit?: string;
  appliedMemoryMax?: string;
  resourceProfile?: string;
  hostRuntimeEnv?: NodeJS.ProcessEnv;
  cleanup?: () => void;
}

export interface BackgroundProcessManagerOptions {
  platform?: NodeJS.Platform;
  hostEnv?: NodeJS.ProcessEnv;
  onWarning?: (warning: string) => void;
  resourceProfile?: SandboxResourceProfile;
  resourceLimits?: SandboxResourceLimits | false;
}

function killTree(pid: number | undefined, child?: ChildProcess): void {
  if (!pid) {
    try {
      child?.kill();
    } catch {
      // ignore
    }
    return;
  }
  if (process.platform === "win32") {
    try {
      const killer = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.on("error", () => {
        try {
          child?.kill();
        } catch {
          // ignore
        }
      });
      // `taskkill` may also FAIL with a non-zero exit (missing binary flags,
      // access denied, PID already reaped): without this the tree leaks.
      killer.on("exit", (code) => {
        if (code !== 0) {
          try {
            child?.kill();
          } catch {
            // ignore
          }
        }
      });
      killer.unref();
    } catch {
      try {
        child?.kill();
      } catch {
        // ignore
      }
    }
  } else {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // already exited
      }
    }
    try {
      child?.kill();
    } catch {
      // ignore
    }
  }
}

/**
 * Per-run manager for background shell processes (e.g. dev servers, watchers).
 * Automatically kills every tracked process tree on `stopAll()` so a stopped
 * or completed run never leaves orphan servers running.
 */
export class BackgroundProcessManager {
  private readonly procs = new Map<string, ManagedProcess>();
  private pendingStarts = 0;
  private readonly platform: NodeJS.Platform;
  private readonly hostEnv?: NodeJS.ProcessEnv;
  private readonly onWarning?: (warning: string) => void;
  private readonly resourceProfile?: SandboxResourceProfile;
  private readonly resourceLimits?: SandboxResourceLimits | false;

  constructor(options: BackgroundProcessManagerOptions = {}) {
    this.platform = options.platform ?? process.platform;
    if (options.hostEnv !== undefined) this.hostEnv = options.hostEnv;
    if (options.onWarning !== undefined) this.onWarning = options.onWarning;
    if (options.resourceProfile !== undefined) {
      this.resourceProfile = options.resourceProfile;
    }
    if (options.resourceLimits !== undefined) {
      this.resourceLimits = options.resourceLimits;
    }
  }

  countRunning(): number {
    let n = 0;
    for (const p of this.procs.values()) {
      if (p.running) n += 1;
    }
    return n;
  }

  async start(
    command: string,
    ctx: ToolContext,
    waitMs = 1500,
  ): Promise<
    | { ok: true; processId: string; pid: number | undefined; running: boolean; exitCode: number | null; initialOutput: string }
    | { ok: false; error: string }
  > {
    if (ctx.abortSignal.aborted) {
      return { ok: false, error: "ERROR: background process: aborted by stop signal" };
    }
    if (this.countRunning() + this.pendingStarts >= MAX_CONCURRENT_PROCESSES) {
      return {
        ok: false,
        error: `ERROR: too many background processes running (max ${MAX_CONCURRENT_PROCESSES}). Stop one with stop_background_process first.`,
      };
    }

    // Reserve a slot before any await so concurrent start() calls cannot exceed MAX_CONCURRENT_PROCESSES.
    this.pendingStarts += 1;
    let slotReserved = true;
    const releaseSlot = () => {
      if (slotReserved) {
        slotReserved = false;
        this.pendingStarts = Math.max(0, this.pendingStarts - 1);
      }
    };

    try {
      // Fail-closed: when the context omits an approval mode, classify the
      // command and require approval for anything dangerous.
      const approvalMode = ctx.bashApprovalMode ?? "dangerous";
      const approvalCheck = needsBashApproval(approvalMode, command, ctx.rootDir, {
        ...(ctx.extraDirs ? { extraDirs: [...ctx.extraDirs] } : {}),
        ...(ctx.doppoHome !== undefined ? { doppoHome: ctx.doppoHome } : {}),
      });
      if (approvalCheck.indeterminate) {
        const indDecision = {
          state: "indeterminate" as const,
          gate: "bash_approval",
          code: approvalCheck.indeterminate.code,
          reason: approvalCheck.indeterminate.reason,
          ...(approvalCheck.indeterminate.error !== undefined
            ? { error: approvalCheck.indeterminate.error }
            : {}),
        };
        recordGateDecision(ctx.onGateDecision, "start_background_process", indDecision);
        return {
          ok: false,
          error: `${formatGateError(indDecision)} (bash approval denied: ${approvalCheck.reasons.join(" / ")})`,
        };
      }
      if (approvalCheck.required) {
        const decision = await evaluateBashApprovalDecision(
          ctx,
          "start_background_process",
          command,
          approvalCheck.reasons,
        );
        if (decision.state !== "allow") {
          if (decision.state === "deny" && decision.code === "aborted") {
            return { ok: false, error: "ERROR: background process: aborted by stop signal" };
          }
          const header =
            decision.state === "indeterminate"
              ? `${formatGateError(decision)} (bash approval denied)`
              : `ERROR: bash approval denied: ${decision.reason}`;
          return {
            ok: false,
            error: `${header} (${approvalCheck.reasons.join(" / ")})`,
          };
        }
      }

      const hostEnv = this.hostEnv ?? process.env;
      const filteredEnv = buildChildEnv(hostEnv, ctx.bashEnvAllowlist);
      const sandboxSpec = buildShellSandboxInvocation({
        command,
        rootDir: ctx.rootDir,
        filteredEnv,
        networkEgress: ctx.networkEgress ?? "deny",
        hostEnv,
        platform: this.platform,
        warningContext: "background_process",
        ...(this.resourceProfile !== undefined
          ? { resourceProfile: this.resourceProfile }
          : {}),
        ...(this.resourceLimits !== undefined
          ? { resourceLimits: this.resourceLimits }
          : {}),
      });
      if (!sandboxSpec.ok) {
        recordGateDecision(ctx.onGateDecision, "start_background_process", {
          state: "indeterminate",
          gate: "sandbox_runtime",
          code: sandboxSpec.code,
          reason: sandboxSpec.reason,
        });
        return {
          ok: false,
          error: `ERROR: background process: sandbox unavailable (${sandboxSpec.code}): ${sandboxSpec.reason}`,
        };
      }

      const unsandboxedWarning = !sandboxSpec.sandboxed
        ? sandboxSpec.warning
        : undefined;
      if (unsandboxedWarning) {
        recordGateDecision(ctx.onGateDecision, "start_background_process", {
          state: "allow",
          gate: "sandbox_runtime",
          code: "unsandboxed_non_linux_opt_in",
          reason: unsandboxedWarning,
        });
        (this.onWarning ?? console.warn)(unsandboxedWarning);
      }

      const isWindows = process.platform === "win32";
      let child: ChildProcess;
      try {
        child = spawn(sandboxSpec.command, sandboxSpec.args, {
          cwd: sandboxSpec.cwd,
          windowsHide: true,
          detached: !isWindows,
          env: sandboxSpec.env,
        });
      } catch (spawnErr) {
        try {
          sandboxSpec.cleanup?.();
        } catch (cleanupErr) {
          const cleanupMsg =
            cleanupErr instanceof Error
              ? cleanupErr.message
              : String(cleanupErr);
          (this.onWarning ?? console.warn)(
            `[WARNING] background process temp cleanup failed: ${cleanupMsg}`,
          );
        }
        return {
          ok: false,
          error: `ERROR: background process: ${spawnErr instanceof Error ? spawnErr.message : String(spawnErr)}`,
        };
      }

      const profileTag = formatSandboxProfileTag(sandboxSpec);
      const id = `bg_${crypto.randomBytes(4).toString("hex")}`;
      const entry: ManagedProcess = {
        id,
        command,
        pid: child.pid,
        child,
        output: "",
        running: true,
        exitCode: null,
        startedAt: Date.now(),
        sandboxProfileTag: profileTag,
        ...(sandboxSpec.cgroupScopeUnit !== undefined
          ? { cgroupScopeUnit: sandboxSpec.cgroupScopeUnit }
          : {}),
        ...(sandboxSpec.appliedLimits !== undefined
          ? { appliedMemoryMax: sandboxSpec.appliedLimits.memoryMax }
          : {}),
        ...(sandboxSpec.resourceProfile !== undefined
          ? { resourceProfile: sandboxSpec.resourceProfile }
          : {}),
        hostRuntimeEnv: sandboxSpec.env,
        ...(sandboxSpec.cleanup ? { cleanup: sandboxSpec.cleanup } : {}),
      };
      this.procs.set(id, entry);
      releaseSlot();

      const stdoutDecoder = new StringDecoder("utf8");
      const stderrDecoder = new StringDecoder("utf8");
      const appendText = (text: string) => {
        if (!text) return;
        const next = entry.output + text;
        entry.output =
          next.length > MAX_BUFFER_CHARS ? next.slice(next.length - MAX_BUFFER_CHARS) : next;
      };
      const safeCleanup = () => {
        try {
          entry.cleanup?.();
        } catch (cleanupErr) {
          const msg =
            cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr);
          (this.onWarning ?? console.warn)(
            `[WARNING] background process temp cleanup failed: ${msg}`,
          );
        }
      };
      child.stdout?.on("data", (chunk: Buffer) => appendText(stdoutDecoder.write(chunk)));
      child.stderr?.on("data", (chunk: Buffer) => appendText(stderrDecoder.write(chunk)));
      let spawnError: string | null = null;
      child.on("error", (err) => {
        spawnError = err.message;
        appendText(`\n[process error: ${err.message}]`);
        entry.running = false;
        safeCleanup();
      });
      child.on("close", (code, signal) => {
        appendText(stdoutDecoder.end());
        appendText(stderrDecoder.end());
        if (entry.cgroupScopeUnit && (code !== 0 || signal !== null)) {
          const oom = inspectCgroupOomKill(
            entry.cgroupScopeUnit,
            entry.hostRuntimeEnv,
          );
          if (oom.oomKilled) {
            const banner = formatCgroupOomMessage({
              memoryMax: entry.appliedMemoryMax ?? "unknown",
              profile: entry.resourceProfile ?? "default",
              exitCode: code,
              signal,
              ...(oom.oomKills !== undefined ? { oomKills: oom.oomKills } : {}),
              ...(oom.memoryPeakBytes !== undefined
                ? { memoryPeakBytes: oom.memoryPeakBytes }
                : {}),
            });
            appendText(`\n${banner}`);
          }
        }
        entry.running = false;
        entry.exitCode = code;
        safeCleanup();
      });

      // Wait briefly so fast failures or startup banners (e.g. listening URL) appear immediately.
      const clampedWait = Math.max(100, Math.min(10_000, waitMs));
      let abortedDuringWait = false;
      await new Promise<void>((resolve) => {
        let settled = false;
        const done = () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          child.off("close", onClose);
          child.off("error", onError);
          ctx.abortSignal.removeEventListener("abort", onAbort);
          resolve();
        };
        const onClose = () => done();
        const onError = () => done();
        const onAbort = () => {
          abortedDuringWait = true;
          this.stop(id);
          done();
        };
        const timer = setTimeout(done, clampedWait);
        timer.unref?.();
        if (ctx.abortSignal.aborted) {
          onAbort();
          return;
        }
        child.once("close", onClose);
        child.once("error", onError);
        ctx.abortSignal.addEventListener("abort", onAbort, { once: true });
      });

      if (abortedDuringWait || ctx.abortSignal.aborted) {
        this.stop(id);
        return { ok: false, error: "ERROR: background process: aborted by stop signal" };
      }
      if (spawnError) {
        return { ok: false, error: `ERROR: background process: ${spawnError}` };
      }

      const baseInitial =
        capOutput(entry.output.trim(), 4000).text || "(no output yet)";
      const withWarning = unsandboxedWarning
        ? `${unsandboxedWarning}\n${baseInitial}`
        : baseInitial;
      return {
        ok: true,
        processId: id,
        pid: entry.pid,
        running: entry.running,
        exitCode: entry.exitCode,
        initialOutput: `${withWarning}\n${entry.sandboxProfileTag}`,
      };
    } finally {
      releaseSlot();
    }
  }

  readOutput(processId: string, tailChars = 4000): { ok: true; text: string } | { ok: false; error: string } {
    const entry = this.procs.get(processId);
    if (!entry) {
      return { ok: false, error: `ERROR: unknown background process_id: ${processId}` };
    }
    const status = entry.running
      ? `running (pid=${entry.pid ?? "unknown"}, uptime=${Math.round((Date.now() - entry.startedAt) / 1000)}s)`
      : `exited (code=${entry.exitCode ?? "unknown"})`;
    const body = entry.output.trim();
    const capped = body ? capOutput(body, Math.max(200, Math.min(16_000, tailChars))).text : "(no output)";
    return {
      ok: true,
      text: `[${entry.id}] ${status} ${entry.sandboxProfileTag}\n${capped}`,
    };
  }

  stop(processId: string): { ok: true; text: string } | { ok: false; error: string } {
    const entry = this.procs.get(processId);
    if (!entry) {
      return { ok: false, error: `ERROR: unknown background process_id: ${processId}` };
    }
    if (entry.running) {
      killTree(entry.pid, entry.child);
      entry.running = false;
    }
    try {
      entry.cleanup?.();
    } catch (cleanupErr) {
      const msg =
        cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr);
      (this.onWarning ?? console.warn)(
        `[WARNING] background process temp cleanup failed: ${msg}`,
      );
    }
    return {
      ok: true,
      text: `stopped background process ${entry.id} (pid=${entry.pid ?? "unknown"})`,
    };
  }

  stopAll(): void {
    for (const id of Array.from(this.procs.keys())) {
      this.stop(id);
    }
    this.procs.clear();
  }
}

const StartBgSchema = z.object({
  command: z.string().trim().min(1).max(20_000),
  wait_ms: z.number().int().min(100).max(10_000).optional(),
});

const ReadBgSchema = z.object({
  process_id: z.string().trim().min(1).max(64),
  tail_chars: z.number().int().min(200).max(16_000).optional(),
});

const StopBgSchema = z.object({
  process_id: z.string().trim().min(1).max(64),
});

export function createStartBackgroundProcessTool(): HarnessTool<z.infer<typeof StartBgSchema>> {
  return {
    name: "start_background_process",
    description:
      "開発サーバ等の長時間コマンドをバックグラウンドで起動し、process_id と初期出力を返す。確認後は必ず stop_background_process で停止すること。",
    inputSchema: StartBgSchema,
    async execute(args, ctx) {
      if (!ctx.backgroundProcesses) {
        return {
          ok: false,
          output: "ERROR: background process manager is not available in this context.",
        };
      }
      const res = await ctx.backgroundProcesses.start(args.command, ctx, args.wait_ms);
      if (!res.ok) return { ok: false, output: res.error };
      return {
        ok: true,
        output: [
          `process_id: ${res.processId} (pid=${res.pid ?? "unknown"}, status=${res.running ? "running" : `exited:${res.exitCode}`})`,
          "--- initial output ---",
          res.initialOutput,
        ].join("\n"),
      };
    },
  };
}

export function createReadProcessOutputTool(): HarnessTool<z.infer<typeof ReadBgSchema>> {
  return {
    name: "read_process_output",
    description:
      "start_background_process で起動したバックグラウンドプロセスの稼働状態と最新ログ出力を取得する。",
    inputSchema: ReadBgSchema,
    async execute(args, ctx) {
      if (!ctx.backgroundProcesses) {
        return {
          ok: false,
          output: "ERROR: background process manager is not available in this context.",
        };
      }
      const res = ctx.backgroundProcesses.readOutput(args.process_id, args.tail_chars);
      return res.ok ? { ok: true, output: res.text } : { ok: false, output: res.error };
    },
  };
}

export function createStopBackgroundProcessTool(): HarnessTool<z.infer<typeof StopBgSchema>> {
  return {
    name: "stop_background_process",
    description:
      "start_background_process で起動したバックグラウンドプロセスとその子プロセスツリーを停止する。",
    inputSchema: StopBgSchema,
    async execute(args, ctx) {
      if (!ctx.backgroundProcesses) {
        return {
          ok: false,
          output: "ERROR: background process manager is not available in this context.",
        };
      }
      const res = ctx.backgroundProcesses.stop(args.process_id);
      return res.ok ? { ok: true, output: res.text } : { ok: false, output: res.error };
    },
  };
}
