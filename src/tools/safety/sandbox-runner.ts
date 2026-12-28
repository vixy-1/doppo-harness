import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { NetworkEgressMode } from "../../config/settings.js";
import { computeProjectId, STAGING_MARKER } from "../../core/workspace-sync.js";
import { isWithinRoot } from "./path-utils.js";

/**
 * Single explicit host-only opt-in environment variable allowing unsandboxed
 * `bash` / `start_background_process` execution on non-Linux platforms
 * (Windows / macOS) where Linux `bwrap` + `cgroup v2` isolation is unavailable.
 *
 * Security invariants:
 * - Default OFF; requires exact value `"1"`.
 * - Ignored completely on Linux (Linux always requires OS sandbox isolation,
 *   staying fail-closed even if `bwrap` is missing).
 * - Never inherited by child processes (`env-filter.ts` hard-denies `DOPPO_*`).
 * - Never unlocks stdio MCP servers (MCP remains fail-closed on non-Linux).
 */
export const UNSANDBOXED_OPT_IN_ENV = "DOPPO_ALLOW_UNSANDBOXED";
const UNSANDBOXED_TMP_PREFIX = "doppo-unsbx-";

/**
 * Returns true ONLY on non-Linux platforms when the operator explicitly set
 * `DOPPO_ALLOW_UNSANDBOXED=1` (exact string `"1"`). Always returns `false` on
 * Linux so Linux can never degrade to unsandboxed execution.
 */
export function isUnsandboxedNonLinuxOptIn(
  hostEnv: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (platform === "linux") return false;
  return hostEnv[UNSANDBOXED_OPT_IN_ENV] === "1";
}

export function formatUnsandboxedWarning(
  platform: NodeJS.Platform,
  context: "startup" | "bash" | "background_process",
): string {
  const scope =
    context === "startup"
      ? "起動時警告"
      : context === "background_process"
        ? "start_background_process 実行警告"
        : "bash 実行警告";
  const wslNote =
    platform === "win32"
      ? " Windows では OS 隔離が有効な WSL2 上での実行を推奨します。"
      : "";
  return `[WARNING][${scope}] OSレベル隔離（Linux bwrap + cgroup v2）なしで実行しています (platform=${platform}, ${UNSANDBOXED_OPT_IN_ENV}=1)。ファイルシステム・ネットワーク・プロセスツリーのOS強制隔離は無効です（envフィルタ・承認ゲート等のアプリ層保護のみ有効）。${wslNote}`;
}

/**
 * Safely deletes a per-run disposable temp directory created for non-Linux
 * unsandboxed execution. Verifies cwd is outside target and resolved path is
 * strictly under `os.tmpdir()/doppo-unsbx-*`; throws loudly on violation.
 */
export function cleanupUnsandboxedTempDir(tempDir: string): void {
  let lst: fs.Stats;
  try {
    lst = fs.lstatSync(tempDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === "ENOENT") return;
    throw err;
  }
  if (lst.isSymbolicLink() || !lst.isDirectory()) {
    throw new Error(
      `Refusing to clean up non-directory or symlink unsandboxed temp path: ${tempDir}`,
    );
  }
  const resolvedTarget = fs.realpathSync(tempDir);
  const resolvedTmp = fs.realpathSync(os.tmpdir());
  const cwd = fs.realpathSync(process.cwd());
  const norm = (p: string): string =>
    process.platform === "win32" ? p.toLowerCase() : p;
  const normTarget = norm(resolvedTarget);
  const normCwd = norm(cwd);
  if (
    normCwd === normTarget ||
    normCwd.startsWith(`${normTarget}${path.sep}`)
  ) {
    throw new Error(
      `Refusing to clean up unsandboxed temp dir while cwd (${cwd}) is inside target (${resolvedTarget})`,
    );
  }
  const parentDir = path.dirname(resolvedTarget);
  const baseName = path.basename(resolvedTarget);
  if (
    norm(parentDir) !== norm(resolvedTmp) ||
    !baseName.startsWith(UNSANDBOXED_TMP_PREFIX) ||
    baseName.length <= UNSANDBOXED_TMP_PREFIX.length
  ) {
    throw new Error(
      `Refusing to clean up path outside direct disposable temp prefix (${path.join(resolvedTmp, UNSANDBOXED_TMP_PREFIX)}*): ${resolvedTarget}`,
    );
  }
  fs.rmSync(resolvedTarget, { recursive: true, force: false });
}

/**
 * Per-command OS resource limit profiles enforced via systemd user scopes
 * (cgroup v2 `pids.max` + `memory.max` + `memory.swap.max`) around Linux
 * bubblewrap sandboxes.
 *
 * Security isolation is anchored on filesystem (mount ns, RO `.git` /
 * `.doppo-staging` / verified `node_modules`, private `/tmp`) and network
 * (`--unshare-net` default-deny) identically across all profiles. Only the
 * cgroup resource ceilings differ so legitimate build/typecheck/test/archive
 * commands can complete while unbounded ad-hoc fanout remains strictly bounded.
 */
export type SandboxResourceProfile = "default" | "verification";

export interface SandboxResourceLimits {
  tasksMax?: number;
  memoryMax?: string;
  memorySwapMax?: string;
}

export const DEFAULT_SANDBOX_TASKS_MAX = 256;
export const DEFAULT_SANDBOX_MEMORY_MAX = "2G";
export const DEFAULT_SANDBOX_MEMORY_SWAP_MAX = "0";

export const VERIFICATION_SANDBOX_TASKS_MAX = 512;
export const VERIFICATION_SANDBOX_MEMORY_MAX = "2G";
export const VERIFICATION_SANDBOX_MEMORY_SWAP_MAX = "0";

export const SANDBOX_RESOURCE_PROFILES: Readonly<
  Record<SandboxResourceProfile, Readonly<Required<SandboxResourceLimits>>>
> = Object.freeze({
  default: Object.freeze({
    tasksMax: DEFAULT_SANDBOX_TASKS_MAX,
    memoryMax: DEFAULT_SANDBOX_MEMORY_MAX,
    memorySwapMax: DEFAULT_SANDBOX_MEMORY_SWAP_MAX,
  }),
  verification: Object.freeze({
    tasksMax: VERIFICATION_SANDBOX_TASKS_MAX,
    memoryMax: VERIFICATION_SANDBOX_MEMORY_MAX,
    memorySwapMax: VERIFICATION_SANDBOX_MEMORY_SWAP_MAX,
  }),
});

const VERIFICATION_TOOLCHAIN_BINS = new Set<string>([
  "npm",
  "npx",
  "pnpm",
  "yarn",
  "bun",
  "tsc",
  "vitest",
  "jest",
  "mocha",
  "ava",
  "tap",
  "tsx",
  "ts-node",
  "vite",
  "esbuild",
  "rollup",
  "webpack",
  "biome",
  "eslint",
  "prettier",
  "cargo",
  "rustc",
  "go",
  "pytest",
  "make",
  "cmake",
  "ninja",
  "ctest",
  "gradle",
  "mvn",
  "dotnet",
  "tar",
  "gzip",
  "gunzip",
  "bzip2",
  "xz",
  "zstd",
  "zip",
  "unzip",
]);

const VERIFICATION_HELPER_BINS = new Set<string>([
  "cd",
  "ls",
  "echo",
  "printf",
  "pwd",
  "mkdir",
  "test",
  "[",
  "true",
  "wc",
  "head",
  "tail",
  "cat",
  "grep",
  "sort",
  "uniq",
  "tee",
  "date",
  "stat",
  "du",
  "df",
  "sha256sum",
  "md5sum",
]);

function splitCommandSegments(
  command: string,
): { segments: string[]; unclosedQuote: boolean } {
  const segments: string[] = [];
  let current = "";
  let inQuote: "'" | '"' | null = null;
  const flush = () => {
    const trimmed = current.trim();
    if (trimmed.length > 0) segments.push(trimmed);
    current = "";
  };

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (inQuote !== null) {
      if (inQuote === '"' && ch === "\\" && i + 1 < command.length) {
        current += ch + command[i + 1]!;
        i += 1;
        continue;
      }
      if (ch === inQuote) inQuote = null;
      current += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      inQuote = ch;
      current += ch;
      continue;
    }
    if (ch === "\\" && i + 1 < command.length) {
      current += ch + command[i + 1]!;
      i += 1;
      continue;
    }
    if (ch === "\n" || ch === "\r" || ch === ";" || ch === "(" || ch === ")") {
      flush();
      continue;
    }
    if (
      (ch === "&" && command[i + 1] === "&") ||
      (ch === "|" && command[i + 1] === "|")
    ) {
      flush();
      i += 1;
      continue;
    }
    if (ch === "|" || ch === "&") {
      flush();
      continue;
    }
    current += ch;
  }
  flush();
  return { segments, unclosedQuote: inQuote !== null };
}

function tokenizeSegment(
  segment: string,
): { tokens: string[]; unclosedQuote: boolean } {
  const tokens: string[] = [];
  let current = "";
  let inToken = false;
  let inQuote: "'" | '"' | null = null;

  const flush = () => {
    if (inToken) {
      tokens.push(current);
      current = "";
      inToken = false;
    }
  };

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]!;
    if (inQuote !== null) {
      if (inQuote === '"' && ch === "\\" && i + 1 < segment.length) {
        current += segment[i + 1]!;
        i += 1;
        continue;
      }
      if (ch === inQuote) {
        inQuote = null;
        continue;
      }
      current += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      inQuote = ch;
      inToken = true;
      continue;
    }
    if (ch === "\\" && i + 1 < segment.length) {
      current += segment[i + 1]!;
      inToken = true;
      i += 1;
      continue;
    }
    if (/\s/.test(ch)) {
      flush();
      continue;
    }
    current += ch;
    inToken = true;
  }
  flush();
  return { tokens, unclosedQuote: inQuote !== null };
}

function extractSegmentBinary(segment: string): string | null {
  const { tokens, unclosedQuote } = tokenizeSegment(segment);
  if (unclosedQuote) return null;

  let i = 0;
  while (i < tokens.length) {
    const rawTok = tokens[i]!;
    if (!rawTok) {
      i += 1;
      continue;
    }
    // Skip leading POSIX env assignments like `NODE_ENV=test` or `A="x tsc "`.
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(rawTok)) {
      i += 1;
      continue;
    }
    const base = path.posix.basename(rawTok.replace(/\\/g, "/")).toLowerCase();
    // Unwrap `env` and `time` (including path-qualified `/usr/bin/env`, `/usr/bin/time`)
    // so they cannot mask an arbitrary trailing interpreter. Fail closed on flags
    // whose argument structure could hide the real executable.
    if (base === "env" || base === "time") {
      i += 1;
      while (i < tokens.length) {
        const next = tokens[i]!;
        if (next === "--") {
          i += 1;
          break;
        }
        if (base === "env" && /^[A-Za-z_][A-Za-z0-9_]*=/.test(next)) {
          i += 1;
          continue;
        }
        if (next.startsWith("-")) {
          // Reject wrapper flags (e.g. `env -S`, `time -o file`) fail-closed.
          return null;
        }
        break;
      }
      continue;
    }
    return base;
  }
  return null;
}

/**
 * Classifies a shell command into the `"verification"` or `"default"` cgroup
 * resource profile. Fails closed to `"default"` on unclosed quotes, command
 * substitution, or any unrecognized/arbitrary interpreter segment so ad-hoc
 * scripts cannot escalate resource ceilings by chaining onto a toolchain call.
 */
export function classifySandboxResourceProfile(
  command: string,
): SandboxResourceProfile {
  if (/\$\(|`/.test(command)) return "default";
  const { segments, unclosedQuote } = splitCommandSegments(command);
  if (unclosedQuote || segments.length === 0) return "default";

  let sawVerificationToolchain = false;
  for (const segment of segments) {
    const bin = extractSegmentBinary(segment);
    if (!bin) return "default";
    if (VERIFICATION_TOOLCHAIN_BINS.has(bin)) {
      sawVerificationToolchain = true;
      continue;
    }
    if (VERIFICATION_HELPER_BINS.has(bin)) {
      continue;
    }
    return "default";
  }
  return sawVerificationToolchain ? "verification" : "default";
}

export interface SandboxRuntimeInfo {
  ok: true;
  bwrapPath: string;
  systemdRunPath: string | null;
  hostRuntimeEnv: NodeJS.ProcessEnv;
}

export interface SandboxRuntimeError {
  ok: false;
  code:
    | "unsupported_platform"
    | "sandbox_bin_unavailable"
    | "sandbox_distro_unavailable"
    | "workspace_invalid";
  reason: string;
}

export type SandboxRuntimeResolution = SandboxRuntimeInfo | SandboxRuntimeError;

export interface SandboxSpawnSpec {
  ok: true;
  /** True when wrapped in Linux OS sandbox (`bwrap` + optional cgroup v2); false ONLY for explicit non-Linux opt-in. */
  sandboxed: boolean;
  /** Resource profile applied to this execution (`default`, `verification`, or `unsandboxed`). */
  resourceProfile?: SandboxResourceProfile | "unsandboxed";
  /** Effective cgroup v2 resource limits applied via `systemd-run`, when active. */
  appliedLimits?: Readonly<Required<SandboxResourceLimits>>;
  /** Unique transient systemd user scope unit name (`doppo-sbx-*.scope`) for post-exit OOM inspection. */
  cgroupScopeUnit?: string;
  /** Non-empty warning string emitted whenever `sandboxed === false`. */
  warning?: string;
  /** Per-run isolated temp directory created for non-Linux opt-in runs. */
  tempDir?: string;
  /** Idempotent cleanup callback for `tempDir` (safe no-op once cleaned). */
  cleanup?: () => void;
  command: string;
  args: string[];
  cwd: string;
  env: NodeJS.ProcessEnv;
}

export interface CgroupOomInspection {
  readonly inspected: boolean;
  readonly oomKilled: boolean;
  readonly result?: string;
  readonly oomKills?: string;
  readonly memoryPeakBytes?: string;
  readonly error?: string;
  readonly resetError?: string;
}

/** systemd uses UINT64_MAX (`2^64 - 1`) as sentinel for `[not set]` on unloaded scopes. */
const SYSTEMD_UINT64_UNSET = 18446744073709551615n;

/**
 * Inspects a finished transient `systemd-run --user --scope` unit to
 * deterministically detect kernel cgroup v2 OOM kills (`Result=oom-kill` or
 * non-sentinel `OOMKills > 0`) and immediately clears any failed unit state.
 */
export function inspectCgroupOomKill(
  scopeUnit: string,
  hostRuntimeEnv: NodeJS.ProcessEnv = process.env,
): CgroupOomInspection {
  if (process.platform !== "linux" || !/^doppo-sbx-[0-9a-f]+\.scope$/.test(scopeUnit)) {
    return { inspected: false, oomKilled: false };
  }

  let raw = "";
  try {
    raw = execFileSync(
      "systemctl",
      [
        "--user",
        "show",
        scopeUnit,
        "-p",
        "Result",
        "-p",
        "OOMKills",
        "-p",
        "MemoryPeak",
      ],
      {
        encoding: "utf8",
        timeout: 2_000,
        env: hostRuntimeEnv,
        stdio: ["ignore", "pipe", "pipe"],
      },
    );
  } catch (err: unknown) {
    return {
      inspected: false,
      oomKilled: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }

  const kv = new Map<string, string>();
  for (const line of raw.split(/\r?\n/)) {
    const eq = line.indexOf("=");
    if (eq > 0) {
      kv.set(line.slice(0, eq).trim(), line.slice(eq + 1).trim());
    }
  }

  const result = kv.get("Result");
  const rawOomKills = kv.get("OOMKills");
  const rawMemoryPeak = kv.get("MemoryPeak");

  let parsedOomKills: bigint | null = null;
  if (rawOomKills && /^\d+$/.test(rawOomKills)) {
    const n = BigInt(rawOomKills);
    if (n > 0n && n < SYSTEMD_UINT64_UNSET) {
      parsedOomKills = n;
    }
  }

  let validMemoryPeak: string | undefined;
  if (rawMemoryPeak && /^\d+$/.test(rawMemoryPeak)) {
    const peak = BigInt(rawMemoryPeak);
    if (peak > 0n && peak < SYSTEMD_UINT64_UNSET) {
      validMemoryPeak = rawMemoryPeak;
    }
  }

  const oomKilled = result === "oom-kill" || parsedOomKills !== null;

  // Clean up transient failed unit so repeated OOMs/failures never leak systemd state.
  let resetError: string | undefined;
  if (oomKilled || (result !== undefined && result !== "success")) {
    try {
      execFileSync("systemctl", ["--user", "reset-failed", scopeUnit], {
        timeout: 1_500,
        env: hostRuntimeEnv,
        stdio: ["ignore", "ignore", "ignore"],
      });
    } catch (resetErr: unknown) {
      resetError =
        resetErr instanceof Error ? resetErr.message : String(resetErr);
    }
  }

  return {
    inspected: true,
    oomKilled,
    ...(result !== undefined ? { result } : {}),
    ...(parsedOomKills !== null ? { oomKills: parsedOomKills.toString() } : {}),
    ...(validMemoryPeak !== undefined ? { memoryPeakBytes: validMemoryPeak } : {}),
    ...(resetError !== undefined ? { resetError } : {}),
  };
}

export function formatSandboxProfileTag(spec: SandboxSpawnSpec): string {
  if (!spec.sandboxed) {
    return "[sandbox: profile=unsandboxed]";
  }
  const profile = spec.resourceProfile ?? "default";
  if (spec.appliedLimits) {
    return `[sandbox: profile=${profile}, memory_max=${spec.appliedLimits.memoryMax}, tasks_max=${spec.appliedLimits.tasksMax}]`;
  }
  return `[sandbox: profile=${profile}, cgroup=none]`;
}

export function formatCgroupOomMessage(params: {
  memoryMax: string;
  profile: string;
  exitCode: number | null;
  signal: NodeJS.Signals | null;
  oomKills?: string;
  memoryPeakBytes?: string;
}): string {
  const peakSuffix = params.memoryPeakBytes
    ? `, memory_peak=${Math.round(Number(params.memoryPeakBytes) / (1024 * 1024))}M`
    : "";
  const killsSuffix = params.oomKills ? `, oom_kills=${params.oomKills}` : "";
  const signalSuffix = params.signal ? `, signal=${params.signal}` : "";
  return `[OOM_KILLED] cgroup MemoryMax (${params.memoryMax}, profile=${params.profile}) 超過により強制終了されました (exit=${params.exitCode ?? "unknown"}${signalSuffix}${killsSuffix}${peakSuffix})`;
}

export type SandboxInvocationResult = SandboxSpawnSpec | SandboxRuntimeError;

function isExecutableFile(candidate: string): boolean {
  try {
    const stat = fs.statSync(candidate);
    if (!stat.isFile()) return false;
    fs.accessSync(candidate, fs.constants.X_OK);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code === "ENOENT" || code === "ENOTDIR" || code === "EACCES" || code === "EPERM") {
      return false;
    }
    return false;
  }
}

function findExecutableOnPath(
  name: string,
  pathEnv: string | undefined,
  fallbacks: readonly string[],
): string | null {
  if (name.includes("/") || name.includes("\\")) {
    return isExecutableFile(name) ? path.resolve(name) : null;
  }
  const seen = new Set<string>();
  const dirs = [
    ...fallbacks,
    ...(pathEnv ? pathEnv.split(path.delimiter).filter(Boolean) : []),
  ];
  for (const dir of dirs) {
    if (seen.has(dir)) continue;
    seen.add(dir);
    const full = path.join(dir, name);
    if (isExecutableFile(full)) return full;
  }
  return null;
}

function detectSystemdUserRuntime(
  hostEnv: NodeJS.ProcessEnv,
): { systemdRunPath: string; hostRuntimeEnv: NodeJS.ProcessEnv } | null {
  const systemdRunPath = findExecutableOnPath("systemd-run", hostEnv.PATH, [
    "/usr/bin",
    "/bin",
  ]);
  if (!systemdRunPath) return null;

  const uid = typeof process.getuid === "function" ? process.getuid() : null;
  const xdgRuntimeDir =
    hostEnv.XDG_RUNTIME_DIR?.trim() ||
    (uid !== null ? `/run/user/${uid}` : "");
  if (!xdgRuntimeDir) return null;

  const privateSock = path.join(xdgRuntimeDir, "systemd", "private");
  const dbusSock = path.join(xdgRuntimeDir, "bus");
  let hasRuntimeSocket = false;
  try {
    hasRuntimeSocket = fs.existsSync(privateSock) || fs.existsSync(dbusSock);
  } catch {
    hasRuntimeSocket = false;
  }
  if (!hasRuntimeSocket) return null;

  const hostRuntimeEnv: NodeJS.ProcessEnv = {
    PATH: "/usr/bin:/bin",
    XDG_RUNTIME_DIR: xdgRuntimeDir,
  };
  if (hostEnv.DBUS_SESSION_BUS_ADDRESS?.trim()) {
    hostRuntimeEnv.DBUS_SESSION_BUS_ADDRESS = hostEnv.DBUS_SESSION_BUS_ADDRESS.trim();
  }
  return { systemdRunPath, hostRuntimeEnv };
}

/**
 * Resolves the OS isolation runtime fail-closed.
 *
 * - Honors `DOPPO_SANDBOX_BIN` strictly: if set to a missing or non-executable
 *   path, returns an error instead of falling back to unsandboxed execution.
 * - Rejects non-Linux platforms fail-closed until native Win32/macOS backends
 *   are implemented.
 * - Rejects an explicit `DOPPO_SANDBOX_DISTRO` on Linux when no valid
 *   `DOPPO_SANDBOX_BIN` override is provided.
 */
export function resolveSandboxRuntime(
  hostEnv: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
): SandboxRuntimeResolution {
  const explicitBin = hostEnv.DOPPO_SANDBOX_BIN?.trim();
  const explicitDistro = hostEnv.DOPPO_SANDBOX_DISTRO?.trim();

  if (explicitBin) {
    const found = findExecutableOnPath(explicitBin, hostEnv.PATH, []);
    if (!found) {
      return {
        ok: false,
        code: "sandbox_bin_unavailable",
        reason: `Configured DOPPO_SANDBOX_BIN is unavailable or not executable: ${explicitBin}`,
      };
    }
    if (platform !== "linux") {
      return {
        ok: false,
        code: "unsupported_platform",
        reason: `OS isolation sandbox is not implemented for platform "${platform}"; refusing unsandboxed execution`,
      };
    }
    const systemd = detectSystemdUserRuntime(hostEnv);
    return {
      ok: true,
      bwrapPath: found,
      systemdRunPath: systemd?.systemdRunPath ?? null,
      hostRuntimeEnv: systemd?.hostRuntimeEnv ?? { PATH: "/usr/bin:/bin" },
    };
  }

  if (platform !== "linux") {
    return {
      ok: false,
      code: "unsupported_platform",
      reason: `OS isolation sandbox is not implemented for platform "${platform}"; refusing unsandboxed execution`,
    };
  }

  if (explicitDistro) {
    return {
      ok: false,
      code: "sandbox_distro_unavailable",
      reason: `Configured DOPPO_SANDBOX_DISTRO "${explicitDistro}" is not available on native Linux; refusing unsandboxed execution`,
    };
  }

  const bwrapPath = findExecutableOnPath("bwrap", hostEnv.PATH, [
    "/usr/bin",
    "/bin",
    "/usr/local/bin",
  ]);
  if (!bwrapPath) {
    return {
      ok: false,
      code: "sandbox_bin_unavailable",
      reason:
        "bubblewrap (bwrap) runtime was not found; refusing unsandboxed execution (fail-closed)",
    };
  }

  const systemd = detectSystemdUserRuntime(hostEnv);
  return {
    ok: true,
    bwrapPath,
    systemdRunPath: systemd?.systemdRunPath ?? null,
    hostRuntimeEnv: systemd?.hostRuntimeEnv ?? { PATH: "/usr/bin:/bin" },
  };
}

function appendSystemRuntimeMounts(
  bwrapArgs: string[],
  allowNetwork: boolean,
  execPath: string,
): void {
  bwrapArgs.push("--ro-bind", "/usr", "/usr");

  // Preserve merged-usr symlinks (/bin -> usr/bin, etc.) or bind real dirs on
  // non-merged-usr distributions.
  for (const sysPath of ["/bin", "/lib", "/lib64", "/sbin"]) {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(sysPath);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) {
      try {
        const target = fs.readlinkSync(sysPath);
        bwrapArgs.push("--symlink", target, sysPath);
      } catch {
        continue;
      }
    } else if (stat.isDirectory()) {
      bwrapArgs.push("--ro-bind", sysPath, sysPath);
    }
  }

  // Mount only minimal non-secret /etc runtime files required by glibc/node/git.
  const etcPaths = [
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    "/etc/gitconfig",
    ...(allowNetwork
      ? ["/etc/resolv.conf", "/etc/hosts", "/etc/protocols", "/etc/services"]
      : []),
  ];
  for (const etcPath of etcPaths) {
    try {
      fs.lstatSync(etcPath);
      bwrapArgs.push("--ro-bind", etcPath, etcPath);
    } catch {
      // Optional system file absent on this distro.
    }
  }

  // If Node itself lives outside /usr (e.g. nvm/fnm/custom install), expose its
  // installation prefix read-only ONLY if it is a dedicated toolchain directory
  // (never `/`, `/tmp`, `/home`, `/root`, or a top-level `/home/<user>`).
  try {
    const realExec = fs.realpathSync(execPath);
    if (!isWithinRoot("/usr", realExec)) {
      const binDir = path.dirname(realExec);
      const prefixDir =
        path.basename(binDir) === "bin" ? path.dirname(binDir) : binDir;
      const isTopLevelUserHome = /^\/home\/[^/]+$/.test(prefixDir);
      const unsafePrefix =
        prefixDir === "/" ||
        prefixDir === "/tmp" ||
        prefixDir === "/home" ||
        prefixDir === "/root" ||
        isTopLevelUserHome;
      if (unsafePrefix) {
        bwrapArgs.push("--ro-bind", realExec, realExec);
      } else {
        bwrapArgs.push("--ro-bind", prefixDir, prefixDir);
      }
    }
  } catch {
    // Non-fatal: standard /usr/bin/node still resolves.
  }
}

/**
 * Discovers verified `node_modules` symlinks inside a doppo shadow staging
 * workspace so they can be bind-mounted read-only at their real target path.
 * Only targets strictly inside the verified `sourcePath` from `.doppo-staging`
 * whose basename is `node_modules` are admitted.
 */
function collectVerifiedStagingNodeModules(realRootDir: string): string[] {
  const markerPath = path.join(realRootDir, STAGING_MARKER);
  let markerStat: fs.Stats;
  try {
    markerStat = fs.lstatSync(markerPath);
  } catch {
    return [];
  }
  if (!markerStat.isFile() || markerStat.size > 64 * 1024) return [];

  let sourcePathRaw: unknown;
  let markerProjectId: unknown;
  try {
    const parsed = JSON.parse(fs.readFileSync(markerPath, "utf8")) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return [];
    }
    const obj = parsed as Record<string, unknown>;
    sourcePathRaw = obj.sourcePath;
    markerProjectId = obj.projectId;
  } catch {
    return [];
  }
  if (typeof sourcePathRaw !== "string" || !sourcePathRaw.trim()) return [];

  let realSource: string;
  try {
    realSource = fs.realpathSync(sourcePathRaw);
    if (!fs.statSync(realSource).isDirectory()) return [];
  } catch {
    return [];
  }
  // Verify the workspace directory basename matches the deterministic staging
  // projectId for `sourcePath` so a forged `.doppo-staging` inside an ordinary
  // repository cannot trick the sandbox into mounting host `node_modules`.
  const expectedProjectId = computeProjectId(sourcePathRaw);
  const expectedRealProjectId = computeProjectId(realSource);
  const rootBase = path.basename(realRootDir);
  if (
    (rootBase !== expectedProjectId && rootBase !== expectedRealProjectId) ||
    (typeof markerProjectId === "string" && markerProjectId !== rootBase)
  ) {
    return [];
  }

  const verifiedTargets = new Set<string>();
  const scanDir = (dir: string, depth: number): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      if (entry.name.toLowerCase() === "node_modules" && entry.isSymbolicLink()) {
        try {
          const realTarget = fs.realpathSync(full);
          if (
            path.basename(realTarget).toLowerCase() === "node_modules" &&
            isWithinRoot(realSource, realTarget) &&
            fs.lstatSync(realTarget).isDirectory()
          ) {
            verifiedTargets.add(realTarget);
          }
        } catch {
          // Ignore broken/unreadable symlink; stays unreachable inside sandbox.
        }
        continue;
      }
      if (
        depth < 2 &&
        entry.isDirectory() &&
        !entry.isSymbolicLink() &&
        entry.name !== ".git" &&
        entry.name.toLowerCase() !== "node_modules"
      ) {
        scanDir(full, depth + 1);
      }
    }
  };
  scanDir(realRootDir, 0);
  return Array.from(verifiedTargets).sort();
}

function buildSandboxedPath(execPath: string): string {
  const dirs = ["/usr/local/bin", "/usr/bin", "/bin"];
  try {
    const realExecDir = path.dirname(fs.realpathSync(execPath));
    if (!dirs.includes(realExecDir)) {
      dirs.unshift(realExecDir);
    }
  } catch {
    // Keep default system dirs.
  }
  return dirs.join(":");
}

function buildSandboxedChildEnv(
  filteredEnv: NodeJS.ProcessEnv,
  execPath: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(filteredEnv)) {
    if (v === undefined) continue;
    // Never forward host home/temp/XDG/runtime roots into sandboxed env.
    const upper = k.toUpperCase();
    if (
      upper === "HOME" ||
      upper === "USERPROFILE" ||
      upper === "TMP" ||
      upper === "TMPDIR" ||
      upper === "TEMP" ||
      upper.startsWith("XDG_") ||
      upper === "DBUS_SESSION_BUS_ADDRESS"
    ) {
      continue;
    }
    out[k] = v;
  }
  out.HOME = "/tmp";
  out.TMPDIR = "/tmp";
  out.TMP = "/tmp";
  out.TEMP = "/tmp";
  out.XDG_CONFIG_HOME = "/tmp/.config";
  out.XDG_CACHE_HOME = "/tmp/.cache";
  out.XDG_DATA_HOME = "/tmp/.local/share";
  out.PATH = buildSandboxedPath(execPath);
  return out;
}

function appendEnvArgs(
  bwrapArgs: string[],
  sandboxEnv: Record<string, string>,
): void {
  bwrapArgs.push("--clearenv");
  for (const [key, value] of Object.entries(sandboxEnv)) {
    bwrapArgs.push("--setenv", key, value);
  }
}

function buildUnsandboxedChildEnv(
  filteredEnv: NodeJS.ProcessEnv,
  tempDir: string,
): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(filteredEnv)) {
    if (v === undefined) continue;
    const upper = k.toUpperCase();
    // Isolate host home/temp/XDG/DBUS roots into the per-run temp dir even
    // when running unsandboxed on non-Linux platforms, while keeping host PATH
    // and OS runtime vars (`SYSTEMROOT`, `COMSPEC`, etc.) from `filteredEnv`.
    if (
      upper === "HOME" ||
      upper === "USERPROFILE" ||
      upper === "TMP" ||
      upper === "TMPDIR" ||
      upper === "TEMP" ||
      upper.startsWith("XDG_") ||
      upper === "DBUS_SESSION_BUS_ADDRESS"
    ) {
      continue;
    }
    out[k] = v;
  }
  out.HOME = tempDir;
  out.USERPROFILE = tempDir;
  out.TMPDIR = tempDir;
  out.TMP = tempDir;
  out.TEMP = tempDir;
  out.XDG_CONFIG_HOME = path.join(tempDir, ".config");
  out.XDG_CACHE_HOME = path.join(tempDir, ".cache");
  out.XDG_DATA_HOME = path.join(tempDir, ".local", "share");
  return out;
}

export interface ShellSandboxOptions {
  command: string;
  rootDir: string;
  filteredEnv: NodeJS.ProcessEnv;
  networkEgress?: NetworkEgressMode;
  resourceProfile?: SandboxResourceProfile;
  resourceLimits?: SandboxResourceLimits | false;
  hostEnv?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  execPath?: string;
  /** Context label for unsandboxed warning text (`bash` or `background_process`). */
  warningContext?: "bash" | "background_process";
}

/**
 * Builds a fail-closed Linux bubblewrap (+ optional cgroup v2 `systemd-run`)
 * spawn specification for executing a workspace shell command (`bash` or
 * `BackgroundProcessManager`).
 *
 * Security guarantees enforced by the Linux kernel:
 * - Mount namespace: only `/workspace` (`rootDir`) is writable; host home,
 *   parent dirs, `/mnt/c`, and sibling sockets do not exist in the sandbox.
 * - `.git` protection: if `<rootDir>/.git` exists (directory or worktree
 *   pointer file), it is overlay-mounted read-only (`EROFS` on tamper).
 * - Staging `node_modules` protection: verified staging symlinks are mounted
 *   read-only so `source/node_modules` can be read by Node but never mutated.
 * - PID + IPC + UTS + Cgroup namespaces + `--die-with-parent`: exiting or
 *   killing the sandbox atomically terminates all descendants including
 *   double-forked detached grandchildren.
 * - Per-run private `--tmpfs /tmp`: concurrent runs never share temp files.
 * - Network namespace (`--unshare-net` unless `networkEgress === "allow"`):
 *   blocks host loopback and external egress by default.
 * - Resource limits (`systemd-run --user --scope -p TasksMax=... -p MemoryMax=...`):
 *   bounds process fanout and memory usage per command.
 */
export function buildShellSandboxInvocation(
  options: ShellSandboxOptions,
): SandboxInvocationResult {
  const hostEnv = options.hostEnv ?? process.env;
  const platform = options.platform ?? process.platform;
  const execPath = options.execPath ?? process.execPath;

  const runtime = resolveSandboxRuntime(hostEnv, platform);
  if (!runtime.ok) {
    // Non-Linux explicit opt-in (`DOPPO_ALLOW_UNSANDBOXED=1` ONLY, never on Linux):
    // allow direct host shell execution with isolated per-run temp dir, sanitized
    // `filteredEnv`, and an explicit warning. Linux stays strictly fail-closed
    // even if `bwrap` or `DOPPO_SANDBOX_BIN` is unavailable.
    if (
      runtime.code === "unsupported_platform" &&
      isUnsandboxedNonLinuxOptIn(hostEnv, platform)
    ) {
      let realRootDir: string;
      try {
        realRootDir = fs.realpathSync(options.rootDir);
        if (!fs.statSync(realRootDir).isDirectory()) {
          return {
            ok: false,
            code: "workspace_invalid",
            reason: `Workspace path is not a directory: ${options.rootDir}`,
          };
        }
      } catch (err) {
        return {
          ok: false,
          code: "workspace_invalid",
          reason: `Workspace directory is unavailable: ${err instanceof Error ? err.message : String(err)}`,
        };
      }

      const tempDir = fs.mkdtempSync(
        path.join(os.tmpdir(), UNSANDBOXED_TMP_PREFIX),
      );
      let cleaned = false;
      const cleanup = (): void => {
        if (cleaned) return;
        cleanupUnsandboxedTempDir(tempDir);
        cleaned = true;
      };
      const warning = formatUnsandboxedWarning(
        platform,
        options.warningContext ?? "bash",
      );
      const env = buildUnsandboxedChildEnv(options.filteredEnv, tempDir);
      const isWin = platform === "win32";
      return {
        ok: true,
        sandboxed: false,
        resourceProfile: "unsandboxed",
        warning,
        tempDir,
        cleanup,
        command: isWin ? "powershell.exe" : "/bin/sh",
        args: isWin
          ? ["-NoProfile", "-NonInteractive", "-Command", options.command]
          : ["-c", options.command],
        cwd: realRootDir,
        env,
      };
    }
    return runtime;
  }

  let realRootDir: string;
  try {
    realRootDir = fs.realpathSync(options.rootDir);
    if (!fs.statSync(realRootDir).isDirectory()) {
      return {
        ok: false,
        code: "workspace_invalid",
        reason: `Workspace path is not a directory: ${options.rootDir}`,
      };
    }
  } catch (err) {
    return {
      ok: false,
      code: "workspace_invalid",
      reason: `Workspace directory is unavailable: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const allowNetwork = options.networkEgress === "allow";
  const bwrapArgs: string[] = [
    "--unshare-user",
    "--unshare-ipc",
    "--unshare-pid",
    "--unshare-uts",
    "--unshare-cgroup",
    ...(allowNetwork ? [] : ["--unshare-net"]),
    "--die-with-parent",
    "--new-session",
  ];

  appendSystemRuntimeMounts(bwrapArgs, allowNetwork, execPath);
  bwrapArgs.push("--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp");

  // Bind ONLY the active workspace at /workspace.
  bwrapArgs.push("--bind", realRootDir, "/workspace", "--chdir", "/workspace");

  // Protect .git (both repository directory and worktree pointer file) read-only.
  // Fail closed if .git is a symlink so it cannot bypass read-only protection.
  const gitEntry = path.join(realRootDir, ".git");
  try {
    const gitStat = fs.lstatSync(gitEntry);
    if (gitStat.isSymbolicLink()) {
      return {
        ok: false,
        code: "workspace_invalid",
        reason: "Workspace .git entry is a symbolic link; refusing unsandboxed or writable .git access (fail-closed)",
      };
    }
    if (gitStat.isDirectory() || gitStat.isFile()) {
      bwrapArgs.push("--ro-bind", gitEntry, "/workspace/.git");
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code !== "ENOENT") {
      return {
        ok: false,
        code: "workspace_invalid",
        reason: `Failed to inspect .git entry in workspace (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  // Protect .doppo-staging marker read-only when present so sandboxed commands
  // cannot forge `sourcePath` or tamper with WorkspaceSync verification.
  const stagingMarkerEntry = path.join(realRootDir, STAGING_MARKER);
  try {
    const markerStat = fs.lstatSync(stagingMarkerEntry);
    if (markerStat.isSymbolicLink()) {
      return {
        ok: false,
        code: "workspace_invalid",
        reason: "Workspace .doppo-staging marker is a symbolic link (fail-closed)",
      };
    }
    if (markerStat.isFile()) {
      bwrapArgs.push("--ro-bind", stagingMarkerEntry, `/workspace/${STAGING_MARKER}`);
    }
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | undefined)?.code;
    if (code !== "ENOENT") {
      return {
        ok: false,
        code: "workspace_invalid",
        reason: `Failed to inspect ${STAGING_MARKER} in workspace (fail-closed): ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  // Expose verified shadow-staging node_modules targets strictly read-only.
  for (const nmTarget of collectVerifiedStagingNodeModules(realRootDir)) {
    bwrapArgs.push("--ro-bind", nmTarget, nmTarget);
  }

  const sandboxEnv = buildSandboxedChildEnv(options.filteredEnv, execPath);
  appendEnvArgs(bwrapArgs, sandboxEnv);

  bwrapArgs.push("--", "/bin/sh", "-c", options.command);

  const profile =
    options.resourceProfile ?? classifySandboxResourceProfile(options.command);
  const limits = options.resourceLimits;
  if (limits !== false && runtime.systemdRunPath) {
    const profileDefaults = SANDBOX_RESOURCE_PROFILES[profile];
    const tasksMax = limits?.tasksMax ?? profileDefaults.tasksMax;
    const memoryMax = limits?.memoryMax ?? profileDefaults.memoryMax;
    const memorySwapMax =
      limits?.memorySwapMax ?? profileDefaults.memorySwapMax;
    const unitBase = `doppo-sbx-${crypto.randomBytes(6).toString("hex")}`;
    return {
      ok: true,
      sandboxed: true,
      resourceProfile: profile,
      appliedLimits: { tasksMax, memoryMax, memorySwapMax },
      cgroupScopeUnit: `${unitBase}.scope`,
      command: runtime.systemdRunPath,
      args: [
        "--user",
        "--scope",
        `--unit=${unitBase}`,
        "-p",
        `TasksMax=${tasksMax}`,
        "-p",
        `MemoryMax=${memoryMax}`,
        "-p",
        `MemorySwapMax=${memorySwapMax}`,
        "--quiet",
        "--",
        runtime.bwrapPath,
        ...bwrapArgs,
      ],
      cwd: realRootDir,
      env: runtime.hostRuntimeEnv,
    };
  }

  return {
    ok: true,
    sandboxed: true,
    resourceProfile: profile,
    command: runtime.bwrapPath,
    args: bwrapArgs,
    cwd: realRootDir,
    env: runtime.hostRuntimeEnv,
  };
}

export interface McpSandboxOptions {
  command: string;
  args: string[];
  filteredEnv: NodeJS.ProcessEnv;
  networkEgress?: NetworkEgressMode;
  hostEnv?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  execPath?: string;
}

/**
 * Builds a network-isolated Linux bubblewrap invocation for stdio MCP servers
 * when `networkEgress !== "allow"`. Keeps stdio JSON-RPC pipes intact while
 * denying host loopback/network egress and confining readable files to OS
 * runtime plus explicitly referenced executable/script files.
 */
export function buildMcpSandboxInvocation(
  options: McpSandboxOptions,
): SandboxInvocationResult {
  const hostEnv = options.hostEnv ?? process.env;
  const platform = options.platform ?? process.platform;
  const execPath = options.execPath ?? process.execPath;

  const runtime = resolveSandboxRuntime(hostEnv, platform);
  if (!runtime.ok) {
    return runtime;
  }

  const allowNetwork = options.networkEgress === "allow";
  const bwrapArgs: string[] = [
    "--unshare-user",
    "--unshare-ipc",
    "--unshare-pid",
    "--unshare-uts",
    "--unshare-cgroup",
    ...(allowNetwork ? [] : ["--unshare-net"]),
    "--die-with-parent",
  ];

  appendSystemRuntimeMounts(bwrapArgs, allowNetwork, execPath);
  bwrapArgs.push("--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--chdir", "/tmp");

  // Bind read-only only the specific script/binary files referenced in command/args
  // (never their parent directories) so stdio MCP scripts can load without seeing
  // host home directories or sibling secrets.
  const roFiles = new Set<string>();
  const maybeAddRoPath = (raw: string): void => {
    if (!raw || raw.startsWith("-") || !path.isAbsolute(raw)) return;
    try {
      const real = fs.realpathSync(raw);
      if (isWithinRoot("/usr", real)) return;
      const st = fs.statSync(real);
      if (st.isFile()) {
        roFiles.add(real);
      }
    } catch {
      // Non-path argument (e.g. URL or literal string).
    }
  };
  maybeAddRoPath(options.command);
  for (const arg of options.args) {
    maybeAddRoPath(arg);
  }
  for (const filePath of Array.from(roFiles).sort()) {
    bwrapArgs.push("--ro-bind", filePath, filePath);
  }

  const sandboxEnv = buildSandboxedChildEnv(options.filteredEnv, execPath);
  appendEnvArgs(bwrapArgs, sandboxEnv);

  bwrapArgs.push("--", options.command, ...options.args);

  return {
    ok: true,
    sandboxed: true,
    command: runtime.bwrapPath,
    args: bwrapArgs,
    cwd: process.cwd(),
    env: runtime.hostRuntimeEnv,
  };
}
