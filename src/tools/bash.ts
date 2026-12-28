import { spawn, type ChildProcess } from "node:child_process";
import { StringDecoder } from "node:string_decoder";
import { z } from "zod";
import type { HarnessTool } from "./registry.js";
import { needsBashApproval } from "./safety/bash-approval.js";
import { buildSafeChildEnv } from "./safety/env-filter.js";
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

/** Hard default guards so a noisy command cannot explode the context window. */
export const BASH_DEFAULT_TIMEOUT_MS = 120_000;
export const BASH_MAX_TIMEOUT_MS = 600_000;
export const BASH_MAX_OUTPUT_CHARS = 16_000;
/** Per-stream buffer ceiling; well above the cap so head AND tail survive. */
const BASH_BUFFER_CAP = BASH_MAX_OUTPUT_CHARS * 4;

/**
 * Appends `text` to `current` while keeping memory bounded. Once the buffer
 * exceeds the cap it is collapsed to its first half plus its last half, so the
 * head and the (still-growing) tail both survive and a later `capOutput` can
 * show `head … tail` even for a runaway stream.
 */
function appendBounded(
  current: string,
  text: string,
): { text: string; trimmed: boolean } {
  const next = current + text;
  if (next.length <= BASH_BUFFER_CAP) return { text: next, trimmed: false };
  const half = Math.floor(BASH_BUFFER_CAP / 2);
  return { text: next.slice(0, half) + next.slice(next.length - half), trimmed: true };
}

const BashInputSchema = z.object({
  command: z.string().trim().min(1).max(20_000),
  timeout_ms: z.number().int().min(1_000).max(BASH_MAX_TIMEOUT_MS).optional(),
});

type BashInput = z.infer<typeof BashInputSchema>;

/** Counts Unicode code points without allocating an intermediate array. */
export function countCodePoints(text: string): number {
  let count = 0;
  for (let i = 0; i < text.length; i++) {
    count += 1;
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff && i + 1 < text.length) {
      const next = text.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) i += 1;
    }
  }
  return count;
}

/**
 * Caps a combined stdout/stderr payload, keeping the head and tail (where errors
 * and summaries live) and eliding the middle.
 *
 * Works on Unicode code points (not UTF-16 units) so the reported omitted count
 * matches the number of characters actually dropped and surrogate pairs are
 * never split across a boundary. `totalChars` lets a caller report the true size
 * of the stream when `text` is itself a bounded buffer that already dropped data:
 * the marker then counts everything not shown, not just the buffer overflow.
 */
export function capOutput(
  text: string,
  maxChars = BASH_MAX_OUTPUT_CHARS,
  totalChars?: number,
): { text: string; truncated: boolean } {
  const chars = Array.from(text);
  const total = Math.max(chars.length, totalChars ?? chars.length);
  const limit = Number.isFinite(maxChars) ? Math.max(0, Math.floor(maxChars)) : 0;
  if (total <= limit) return { text, truncated: false };

  // Reserve space using the largest possible omission count.
  const budget = limit - countCodePoints("\n…(" + total + " 文字省略)…\n");
  if (budget <= 1) return { text: chars.slice(0, limit).join(""), truncated: true };

  const kept = Math.min(chars.length, budget);
  const headLen = Math.floor(kept * 0.6);
  const tailLen = kept - headLen;

  const omitted = total - headLen - tailLen;
  const head = chars.slice(0, headLen).join("");
  const tail = tailLen > 0 ? chars.slice(chars.length - tailLen).join("") : "";
  return {
    text: `${head}\n…(${Math.max(0, omitted)} 文字省略)…\n${tail}`,
    truncated: true,
  };
}

function combineOutput(
  stdout: string,
  stderr: string,
  exitCode: number | null,
): { ok: boolean; output: string } {
  let text = stdout.trimEnd();
  const err = stderr.trimEnd();
  if (err) {
    text += `\n--- stderr ---\n${err}`;
  }
  const ok = exitCode === 0;
  if (!ok) {
    text += `\n(exit code: ${exitCode ?? "unknown"})`;
  }
  if (!text.trim()) {
    text = "(no output)";
  }
  return { ok, output: text };
}

/**
 * Builds a sanitized allowlist-based environment for a bash child process so
 * tokens/secrets (`GITHUB_TOKEN`, `NPM_TOKEN`, `AWS_*`, `DOPPO_*`, `*_API_KEY`,
 * etc.) are never exposed while preserving OS & developer runtime variables.
 */
export function buildChildEnv(
  source: NodeJS.ProcessEnv = process.env,
  extraAllowlist?: string[],
): NodeJS.ProcessEnv {
  return buildSafeChildEnv(source, {
    ...(extraAllowlist !== undefined ? { extraAllowlist } : {}),
  });
}

function killProcessTree(pid: number | undefined, child?: ChildProcess): void {
  // Direct-kill fallback: on Windows `taskkill` may be unavailable (missing binary,
  // non-zero exit, sandbox restrictions); without this the whole tree leaks.
  const fallbackKill = (): void => {
    try {
      child?.kill();
    } catch {
      // already exited
    }
  };
  if (!pid || !Number.isFinite(pid)) {
    fallbackKill();
    return;
  }
  if (process.platform === "win32") {
    let killed = false;
    try {
      const killer = spawn("taskkill", ["/pid", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killed = true;
      killer.on("error", () => fallbackKill());
      killer.on("exit", (code) => {
        if (code !== 0) fallbackKill();
      });
      killer.unref();
    } catch {
      killed = false;
    }
    if (!killed) fallbackKill();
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
  }
}

export function bashDescriptionForPlatform(
  platform: NodeJS.Platform = process.platform,
): string {
  const shellLabel = platform === "win32" ? "PowerShell" : "シェル (sh)";
  return `${shellLabel}でビルド・テスト・git等のコマンドを1つ実行する（既定120秒、最大600秒、出力16000文字上限）。ファイルの読み取り・編集・検索には使わない（専用ツールを使う）。`;
}

export interface BashToolOptions {
  /** Injectable host environment for platform/opt-in testing. Defaults to `process.env`. */
  hostEnv?: NodeJS.ProcessEnv;
  /** Optional warning sink when running unsandboxed via non-Linux opt-in (defaults to `console.warn`). */
  onWarning?: (warning: string) => void;
  /** Optional explicit sandbox resource profile override (defaults to fail-closed classifier). */
  resourceProfile?: SandboxResourceProfile;
  /** Optional explicit cgroup resource limits override (for testing/specialized callers). */
  resourceLimits?: SandboxResourceLimits | false;
}

export function createBashTool(
  platform: NodeJS.Platform = process.platform,
  options: BashToolOptions = {},
): HarnessTool<BashInput> {
  return {
    name: "bash",
    description: bashDescriptionForPlatform(platform),
    inputSchema: BashInputSchema,
    async execute(args, ctx) {
      // Already-stopped runs must never request approval or launch a process.
      if (ctx.abortSignal.aborted) {
        return { ok: false, output: "ERROR: bash: aborted by stop signal" };
      }

      // Fail-closed: when the context omits an approval mode, classify the
      // command and require approval for anything dangerous rather than
      // silently running unclassified.
      const approvalMode = ctx.bashApprovalMode ?? "dangerous";
      const approvalCheck = needsBashApproval(
        approvalMode,
        args.command,
        ctx.rootDir,
        {
          ...(ctx.extraDirs ? { extraDirs: [...ctx.extraDirs] } : {}),
          ...(ctx.doppoHome !== undefined ? { doppoHome: ctx.doppoHome } : {}),
        },
      );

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
        recordGateDecision(ctx.onGateDecision, "bash", indDecision);
        return {
          ok: false,
          output: [
            `${formatGateError(indDecision)} (bash approval denied)`,
            `対象理由: ${approvalCheck.reasons.join(" / ")}`,
            "同じ操作を言い換えて回避せず、ユーザーに方針を確認するか安全な代替手段を使用してください。",
          ].join("\n"),
        };
      }

      if (approvalCheck.required) {
        const decision = await evaluateBashApprovalDecision(
          ctx,
          "bash",
          args.command,
          approvalCheck.reasons,
        );
        if (decision.state !== "allow") {
          if (decision.state === "deny" && decision.code === "aborted") {
            return { ok: false, output: "ERROR: bash: aborted by stop signal" };
          }
          const header =
            decision.state === "indeterminate"
              ? `${formatGateError(decision)} (bash approval denied)`
              : `ERROR: bash approval denied: ${decision.reason}`;
          return {
            ok: false,
            output: [
              header,
              `対象理由: ${approvalCheck.reasons.join(" / ")}`,
              "同じ操作を言い換えて回避せず、ユーザーに方針を確認するか安全な代替手段を使用してください。",
            ].join("\n"),
          };
        }
      }

      // Build fail-closed OS sandbox invocation before launching any process.
      const hostEnv = options.hostEnv ?? process.env;
      const filteredEnv = buildChildEnv(hostEnv, ctx.bashEnvAllowlist);
      const sandboxSpec = buildShellSandboxInvocation({
        command: args.command,
        rootDir: ctx.rootDir,
        filteredEnv,
        networkEgress: ctx.networkEgress ?? "deny",
        hostEnv,
        platform,
        warningContext: "bash",
        ...(options.resourceProfile !== undefined
          ? { resourceProfile: options.resourceProfile }
          : {}),
        ...(options.resourceLimits !== undefined
          ? { resourceLimits: options.resourceLimits }
          : {}),
      });
      if (!sandboxSpec.ok) {
        recordGateDecision(ctx.onGateDecision, "bash", {
          state: "indeterminate",
          gate: "sandbox_runtime",
          code: sandboxSpec.code,
          reason: sandboxSpec.reason,
        });
        return {
          ok: false,
          output: `ERROR: bash: sandbox unavailable (${sandboxSpec.code}): ${sandboxSpec.reason}`,
        };
      }

      const unsandboxedWarning = !sandboxSpec.sandboxed
        ? sandboxSpec.warning
        : undefined;
      if (unsandboxedWarning) {
        recordGateDecision(ctx.onGateDecision, "bash", {
          state: "allow",
          gate: "sandbox_runtime",
          code: "unsandboxed_non_linux_opt_in",
          reason: unsandboxedWarning,
        });
        (options.onWarning ?? console.warn)(unsandboxedWarning);
      }

      const profileTag = formatSandboxProfileTag(sandboxSpec);
      const formatOutput = (output: string): string => {
        const withWarning = unsandboxedWarning
          ? `${unsandboxedWarning}\n${output}`
          : output;
        return `${withWarning}\n${profileTag}`;
      };
      const runCleanup = (): void => {
        try {
          sandboxSpec.cleanup?.();
        } catch (cleanupErr) {
          const cleanupMsg =
            cleanupErr instanceof Error
              ? cleanupErr.message
              : String(cleanupErr);
          (options.onWarning ?? console.warn)(
            `[WARNING] bash temp cleanup failed: ${cleanupMsg}`,
          );
        }
      };

      // Execution timeout starts AFTER approval succeeds so thinking/reviewing
      // the prompt never eats into the command's own timeout_ms budget.
      return new Promise((resolve) => {
        if (ctx.abortSignal.aborted) {
          runCleanup();
          resolve({
            ok: false,
            output: formatOutput("ERROR: bash: aborted by stop signal"),
          });
          return;
        }
        const timeoutMs = args.timeout_ms ?? BASH_DEFAULT_TIMEOUT_MS;

        // Once the cap is exceeded we keep reading but stop buffering, so a
        // runaway command cannot grow memory or the returned string.
        let stdout = "";
        let stderr = "";
        let stdoutTruncated = false;
        let stderrTruncated = false;
        // True stream sizes (code points), counted even after the buffer starts
        // collapsing, so the omission marker reports the real amount dropped.
        let stdoutTotal = 0;
        let stderrTotal = 0;
        let finished = false;
        let settledReason: { ok: boolean; output: string } | null = null;
        let timer: NodeJS.Timeout | undefined;
        let forceTimer: NodeJS.Timeout | undefined;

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
          runCleanup();
          resolve({
            ok: false,
            output: formatOutput(
              `ERROR: bash: ${spawnErr instanceof Error ? spawnErr.message : String(spawnErr)}`,
            ),
          });
          return;
        }

        const finish = (result: { ok: boolean; output: string }) => {
          if (finished) return;
          finished = true;
          if (timer) clearTimeout(timer);
          if (forceTimer) clearTimeout(forceTimer);
          ctx.abortSignal.removeEventListener("abort", onAbort);
          runCleanup();
          resolve({
            ok: result.ok,
            output: formatOutput(result.output),
          });
        };

        // Kill the tree, then let `close` resolve so the process (and its cwd
        // handle) is fully released before the caller proceeds. A short force
        // timer guards against a taskkill that never closes.
        const terminate = (result: { ok: boolean; output: string }) => {
          // Guard against abort/timeout racing a second signal: without this a
          // double call leaks a second forceTimer and kills the tree twice.
          if (settledReason || finished) return;
          settledReason = result;
          if (timer) {
            clearTimeout(timer);
            timer = undefined;
          }
          killProcessTree(child.pid, child);
          forceTimer = setTimeout(() => finish(result), 2_000);
        };

        const onAbort = () => {
          terminate({ ok: false, output: "ERROR: bash: aborted by stop signal" });
        };

        if (ctx.abortSignal.aborted) {
          onAbort();
          return;
        }
        ctx.abortSignal.addEventListener("abort", onAbort, { once: true });

        timer = setTimeout(() => {
          terminate({
            ok: false,
            output: `ERROR: bash: ${Math.round(timeoutMs / 1000)}秒でタイムアウトしました`,
          });
        }, timeoutMs);

        const stdoutDecoder = new StringDecoder("utf8");
        const stderrDecoder = new StringDecoder("utf8");
        const appendStdout = (text: string) => {
          if (!text) return;
          stdoutTotal += countCodePoints(text);
          const buffered = appendBounded(stdout, text);
          stdout = buffered.text;
          if (buffered.trimmed) stdoutTruncated = true;
        };
        const appendStderr = (text: string) => {
          if (!text) return;
          stderrTotal += countCodePoints(text);
          const buffered = appendBounded(stderr, text);
          stderr = buffered.text;
          if (buffered.trimmed) stderrTruncated = true;
        };

        child.stdout?.on("data", (chunk: Buffer) => {
          appendStdout(stdoutDecoder.write(chunk));
        });
        child.stderr?.on("data", (chunk: Buffer) => {
          appendStderr(stderrDecoder.write(chunk));
        });
        child.on("error", (err) => {
          finish({ ok: false, output: `ERROR: bash: ${err.message}` });
        });
        child.on("close", (code, signal) => {
          appendStdout(stdoutDecoder.end());
          appendStderr(stderrDecoder.end());
          if (finished) {
            // Retry cleanup once child handles actually close if forceTimer won the race.
            runCleanup();
            return;
          }
          if (settledReason) {
            finish(settledReason);
            return;
          }

          let oomBanner: string | undefined;
          if (sandboxSpec.cgroupScopeUnit && (code !== 0 || signal !== null)) {
            const oom = inspectCgroupOomKill(
              sandboxSpec.cgroupScopeUnit,
              sandboxSpec.env,
            );
            if (oom.oomKilled) {
              oomBanner = formatCgroupOomMessage({
                memoryMax: sandboxSpec.appliedLimits?.memoryMax ?? "unknown",
                profile: sandboxSpec.resourceProfile ?? "default",
                exitCode: code,
                signal,
                ...(oom.oomKills !== undefined ? { oomKills: oom.oomKills } : {}),
                ...(oom.memoryPeakBytes !== undefined
                  ? { memoryPeakBytes: oom.memoryPeakBytes }
                  : {}),
              });
            }
          }

          const combined = combineOutput(stdout, stderr, code);
          const streamTruncated = stdoutTruncated || stderrTruncated;
          let capped: { text: string; truncated: boolean };
          if (streamTruncated) {
            // The buffer dropped data, so report the true stream size. Any
            // formatting the combiner added (headers, exit line) is included too.
            const bufferCp = countCodePoints(combined.output);
            const payloadCp =
              countCodePoints(stdout.trimEnd()) +
              countCodePoints(stderr.trimEnd());
            const formattingCp = Math.max(0, bufferCp - payloadCp);
            capped = capOutput(
              combined.output,
              BASH_MAX_OUTPUT_CHARS,
              stdoutTotal + stderrTotal + formattingCp,
            );
          } else {
            capped = capOutput(combined.output);
          }
          const baseOutput =
            capped.truncated || streamTruncated ? capped.text : combined.output;
          finish({
            ok: oomBanner ? false : combined.ok,
            output: oomBanner ? `${oomBanner}\n${baseOutput}` : baseOutput,
          });
        });
      });
    },
  };
}
