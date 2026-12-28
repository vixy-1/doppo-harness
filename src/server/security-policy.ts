import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Settings } from "../config/settings.js";
import type { BashApprovalDecision } from "../tools/registry.js";

/** Minimal interface for tracking live background shell processes per run. */
export interface RunningProcessCounter {
  countRunning(): number;
}

export interface ExecutionActivitySnapshot {
  activeRuns: number;
  activeSubagents: number;
  activeBackgroundProcesses: number;
  runStartsInProgress: number;
  threadTransitionsInProgress: number;
  isBusy: boolean;
}

/**
 * Centralized tracker for all live agent execution activity (main runs,
 * subagents/workers/side-Q&A, and spawned background processes) plus lightweight
 * synchronous locks serializing security-setting mutations and thread lifecycle
 * transitions against run launches.
 */
export class ExecutionActivityTracker {
  private readonly activeRuns: ReadonlyMap<string, AbortController>;
  private activeSubagents = 0;
  private runStartsInProgress = 0;
  private threadTransitionsInProgress = 0;
  private settingsMutationInFlight = false;
  private readonly bgManagers = new Set<RunningProcessCounter>();

  constructor(activeRuns: ReadonlyMap<string, AbortController>) {
    this.activeRuns = activeRuns;
  }

  /** Marks a run launch critical section (prevents run-start vs settings/thread races). */
  beginRunStart(): boolean {
    if (this.settingsMutationInFlight || this.threadTransitionsInProgress > 0) {
      return false;
    }
    this.runStartsInProgress += 1;
    return true;
  }

  endRunStart(): void {
    this.runStartsInProgress = Math.max(0, this.runStartsInProgress - 1);
  }

  /** Marks an awaited thread lifecycle transition (select/create/fork/delete/clear/reset). */
  beginThreadTransition(): () => void {
    this.threadTransitionsInProgress += 1;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.threadTransitionsInProgress = Math.max(
        0,
        this.threadTransitionsInProgress - 1,
      );
    };
  }

  beginSubagent(): void {
    this.activeSubagents += 1;
  }

  endSubagent(): void {
    this.activeSubagents = Math.max(0, this.activeSubagents - 1);
  }

  registerBackgroundManager(manager: RunningProcessCounter): () => void {
    this.bgManagers.add(manager);
    return () => {
      this.bgManagers.delete(manager);
    };
  }

  snapshot(): ExecutionActivitySnapshot {
    let activeBackgroundProcesses = 0;
    for (const mgr of this.bgManagers) {
      activeBackgroundProcesses += Math.max(0, mgr.countRunning());
    }
    const activeRuns = this.activeRuns.size;
    return {
      activeRuns,
      activeSubagents: this.activeSubagents,
      activeBackgroundProcesses,
      runStartsInProgress: this.runStartsInProgress,
      threadTransitionsInProgress: this.threadTransitionsInProgress,
      isBusy:
        activeRuns > 0 ||
        this.activeSubagents > 0 ||
        activeBackgroundProcesses > 0 ||
        this.runStartsInProgress > 0 ||
        this.threadTransitionsInProgress > 0,
    };
  }

  /**
   * Acquires an exclusive mutation lock for security-sensitive settings writes
   * so concurrent settings updates or overlapping run launches cannot race.
   */
  acquireSettingsMutation(): (() => void) | null {
    if (this.settingsMutationInFlight || this.runStartsInProgress > 0) {
      return null;
    }
    this.settingsMutationInFlight = true;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.settingsMutationInFlight = false;
    };
  }
}

const BASH_APPROVAL_STRICTNESS: Record<Settings["bash_approval"], number> = {
  never: 0,
  dangerous: 1,
  always: 2,
};

const APPLY_MODE_STRICTNESS: Record<Settings["apply_mode"], number> = {
  auto: 0,
  approval: 1,
};

const NETWORK_EGRESS_STRICTNESS: Record<Settings["network_egress"], number> = {
  allow: 0,
  deny: 1,
};

/** Returns the stricter of two `bash_approval` modes (for mid-run tightening). */
export function stricterBashApproval(
  a: Settings["bash_approval"],
  b: Settings["bash_approval"],
): Settings["bash_approval"] {
  return BASH_APPROVAL_STRICTNESS[b] > BASH_APPROVAL_STRICTNESS[a] ? b : a;
}

export interface SecurityMutationPolicyVerdict {
  allowed: boolean;
  status?: 409;
  weakeningReasons: string[];
  error?: string;
}

function normalizeServerEnv(env: Record<string, string> | undefined): string {
  if (!env) return "[]";
  return JSON.stringify(
    Object.keys(env)
      .sort()
      .map((k) => [k, env[k]]),
  );
}

/**
 * Classifies whether transitioning `current -> next` weakens any security
 * boundary. Used centrally by every settings/apply-mode/MCP mutation endpoint
 * so rules never drift across routes.
 */
export function detectSecurityWeakening(
  current: Settings,
  next: Settings,
): string[] {
  const reasons: string[] = [];

  if (
    BASH_APPROVAL_STRICTNESS[next.bash_approval] <
    BASH_APPROVAL_STRICTNESS[current.bash_approval]
  ) {
    reasons.push(
      `bash_approval の緩和 (${current.bash_approval} -> ${next.bash_approval})`,
    );
  }

  if (
    APPLY_MODE_STRICTNESS[next.apply_mode] <
    APPLY_MODE_STRICTNESS[current.apply_mode]
  ) {
    reasons.push(`apply_mode の緩和 (${current.apply_mode} -> ${next.apply_mode})`);
  }

  if (
    NETWORK_EGRESS_STRICTNESS[next.network_egress] <
    NETWORK_EGRESS_STRICTNESS[current.network_egress]
  ) {
    reasons.push(
      `network_egress の緩和 (${current.network_egress} -> ${next.network_egress})`,
    );
  }

  const prevAllow = new Set(current.bash_env_allowlist);
  const addedEnv = next.bash_env_allowlist.filter((name) => !prevAllow.has(name));
  if (addedEnv.length > 0) {
    reasons.push(`bash_env_allowlist への追加 (${addedEnv.join(", ")})`);
  }

  if (next.working_dir !== current.working_dir) {
    reasons.push("working_dir の変更");
  }

  const prevMcpByName = new Map(
    current.mcp_servers.map((srv) => [srv.name, srv] as const),
  );
  for (const srv of next.mcp_servers) {
    if (!srv.enabled) continue;
    const prev = prevMcpByName.get(srv.name);
    if (!prev) {
      reasons.push(`MCP サーバーの追加・有効化 (${srv.name})`);
      continue;
    }
    if (!prev.enabled) {
      reasons.push(`MCP サーバーの有効化 (${srv.name})`);
      continue;
    }
    const commandChanged =
      prev.command !== srv.command ||
      JSON.stringify(prev.args) !== JSON.stringify(srv.args) ||
      normalizeServerEnv(prev.env) !== normalizeServerEnv(srv.env);
    if (commandChanged) {
      reasons.push(`有効な MCP サーバー設定の変更 (${srv.name})`);
    }
  }

  return reasons;
}

/**
 * Central policy gate for all security-related settings mutations.
 * - While any run, subagent, or background process is active, security
 *   weakening is rejected with `409 Conflict`.
 * - Security tightening (e.g. `never -> always`, `auto -> approval`, disabling
 *   an MCP server) and non-security edits remain allowed for authenticated users.
 */
export function evaluateSettingsSecurityPolicy(
  current: Settings,
  next: Settings,
  activity: ExecutionActivitySnapshot,
): SecurityMutationPolicyVerdict {
  const weakeningReasons = detectSecurityWeakening(current, next);
  if (weakeningReasons.length === 0) {
    return { allowed: true, weakeningReasons: [] };
  }
  if (!activity.isBusy) {
    return { allowed: true, weakeningReasons };
  }
  return {
    allowed: false,
    status: 409,
    weakeningReasons,
    error: `エージェント実行中はセキュリティ設定を緩和できません: ${weakeningReasons.join(" / ")}`,
  };
}

/**
 * Central policy gate for MCP server runtime actions (`enable`, `disable`,
 * `reload`). Enabling or reloading an MCP server during active execution can
 * spawn or re-initialize external tool processes, so it is blocked with `409`;
 * disabling an MCP server tightens permissions and remains allowed.
 */
export function evaluateMcpOperationPolicy(
  operation: "enable" | "disable" | "reload",
  activity: ExecutionActivitySnapshot,
  serverName?: string,
): SecurityMutationPolicyVerdict {
  if (operation === "disable" || !activity.isBusy) {
    return { allowed: true, weakeningReasons: [] };
  }
  const reason =
    operation === "reload"
      ? "MCP サーバーの再読み込み"
      : `MCP サーバーの有効化 (${serverName ?? "unknown"})`;
  return {
    allowed: false,
    status: 409,
    weakeningReasons: [reason],
    error: `エージェント実行中は ${reason} を実行できません`,
  };
}

/**
 * Central policy gate for workspace/rollback/memory/goal/skill mutations that
 * must not race with any active run, subagent, background process, or transition.
 */
export function evaluateWorkspaceMutationPolicy(
  activity: ExecutionActivitySnapshot,
  errorMessage = "エージェント実行中はワークスペース操作を実行できません",
): SecurityMutationPolicyVerdict {
  if (!activity.isBusy) {
    return { allowed: true, weakeningReasons: [] };
  }
  return {
    allowed: false,
    status: 409,
    weakeningReasons: ["実行中のワークスペース/状態変更"],
    error: errorMessage,
  };
}

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

/**
 * Computes a deterministic SHA-256 digest binding a bash command to its exact
 * working directory so an approval cannot be replayed against a different command.
 */
export function computeApprovalBindingHash(
  command: string,
  rootDir: string,
): string {
  return crypto
    .createHash("sha256")
    .update(command)
    .update("\0")
    .update(path.resolve(rootDir))
    .digest("hex");
}

function timingSafeDigestEqual(a: string, b: string): boolean {
  if (a.length === 0 || b.length === 0) return false;
  const hashA = crypto.createHash("sha256").update(a, "utf8").digest();
  const hashB = crypto.createHash("sha256").update(b, "utf8").digest();
  return crypto.timingSafeEqual(hashA, hashB);
}

export interface PendingApprovalRecord {
  readonly id: string;
  readonly threadId: string;
  readonly ownerPrincipalId: string | null;
  readonly epoch?: number;
  readonly command: string;
  readonly rootDir: string;
  readonly commandHash: string;
  readonly resolve: (decision: BashApprovalDecision) => void;
  settled: boolean;
  readonly timer: ReturnType<typeof setTimeout>;
}

export type ApprovalSettleOutcome =
  | { ok: true }
  | { ok: false; status: 400 | 403 | 404 | 409; error: string };

/**
 * Stores pending interactive bash approvals with cryptographic command+cwd
 * binding and initiating-session ownership checks.
 */
export class ApprovalBindingStore {
  private readonly pending = new Map<string, PendingApprovalRecord>();
  private readonly resolvedIds = new Set<string>();
  private readonly maxResolvedIds = 256;

  private rememberResolved(id: string): void {
    this.resolvedIds.add(id);
    if (this.resolvedIds.size > this.maxResolvedIds) {
      const oldest = this.resolvedIds.values().next().value;
      if (oldest !== undefined) this.resolvedIds.delete(oldest);
    }
  }

  register(params: {
    id: string;
    threadId: string;
    ownerPrincipalId: string | null;
    epoch?: number;
    command: string;
    rootDir: string;
    timeoutMs: number;
    onTimeout: () => void;
    resolve: (decision: BashApprovalDecision) => void;
  }): PendingApprovalRecord {
    const commandHash = computeApprovalBindingHash(params.command, params.rootDir);
    const timer = setTimeout(params.onTimeout, params.timeoutMs);
    if (typeof timer.unref === "function") {
      timer.unref();
    }
    const record: PendingApprovalRecord = {
      id: params.id,
      threadId: params.threadId,
      ownerPrincipalId: params.ownerPrincipalId,
      ...(params.epoch !== undefined ? { epoch: params.epoch } : {}),
      command: params.command,
      rootDir: params.rootDir,
      commandHash,
      resolve: params.resolve,
      settled: false,
      timer,
    };
    this.pending.set(params.id, record);
    return record;
  }

  /**
   * Settles a pending approval from an HTTP caller, enforcing:
   * 1. Not already settled / expired (409) or unknown (404)
   * 2. Calling principal matches the session that started the run (403)
   * 3. Optional epoch fence matches when both sides carry an epoch (409)
   * 4. Fail-closed binding: approving (`approved === true`) REQUIRES a valid
   *    64-char hex `expectedCommandHash` (400 if missing/malformed, 409 on mismatch)
   * 5. Optional `expectedCommand` must match verbatim when supplied (409)
   */
  settleFromCaller(params: {
    id: string;
    callerPrincipalId: string | null;
    decision: BashApprovalDecision;
    expectedCommandHash?: string;
    expectedCommand?: string;
    expectedEpoch?: number;
  }): ApprovalSettleOutcome {
    const entry = this.pending.get(params.id);
    if (!entry) {
      if (this.resolvedIds.has(params.id)) {
        return {
          ok: false,
          status: 409,
          error: "この承認リクエストは既に処理済みまたは期限切れです",
        };
      }
      return {
        ok: false,
        status: 404,
        error: "該当する承認リクエストが見つかりません",
      };
    }

    if (
      params.expectedEpoch !== undefined &&
      entry.epoch !== undefined &&
      entry.epoch !== params.expectedEpoch
    ) {
      return {
        ok: false,
        status: 409,
        error: "この承認リクエストは古いエポックのため失効しています",
      };
    }

    if (
      entry.ownerPrincipalId !== null &&
      params.callerPrincipalId !== entry.ownerPrincipalId
    ) {
      return {
        ok: false,
        status: 403,
        error: "Forbidden: この承認リクエストを開始したセッション以外からは承認できません",
      };
    }

    if (params.decision.approved) {
      const provided = params.expectedCommandHash?.trim().toLowerCase() ?? "";
      if (!SHA256_HEX_RE.test(provided)) {
        return {
          ok: false,
          status: 400,
          error: "承認には有効な commandHash (64文字の16進数SHA-256) が必要です",
        };
      }
      if (!timingSafeDigestEqual(provided, entry.commandHash)) {
        return {
          ok: false,
          status: 409,
          error: "承認対象のコマンドハッシュが一致しません（内容が変更された可能性があります）",
        };
      }
    } else if (params.expectedCommandHash !== undefined) {
      const provided = params.expectedCommandHash.trim().toLowerCase();
      if (!SHA256_HEX_RE.test(provided)) {
        return {
          ok: false,
          status: 400,
          error: "commandHash の形式が不正です",
        };
      }
      if (!timingSafeDigestEqual(provided, entry.commandHash)) {
        return {
          ok: false,
          status: 409,
          error: "承認対象のコマンドハッシュが一致しません（内容が変更された可能性があります）",
        };
      }
    }

    if (
      params.expectedCommand !== undefined &&
      params.expectedCommand !== entry.command
    ) {
      return {
        ok: false,
        status: 409,
        error: "承認対象のコマンド内容が一致しません",
      };
    }

    // Re-verify binding integrity before releasing an approval.
    const verifiedHash = computeApprovalBindingHash(entry.command, entry.rootDir);
    if (!timingSafeDigestEqual(verifiedHash, entry.commandHash)) {
      this.settleInternal(params.id, {
        approved: false,
        reason: "承認バインディング整合性検証に失敗しました",
      });
      return {
        ok: false,
        status: 409,
        error: "承認対象の整合性検証に失敗しました",
      };
    }

    this.settleInternal(params.id, params.decision);
    return { ok: true };
  }

  /** Internal settlement for abort, timeout, or server shutdown. */
  settleInternal(id: string, decision: BashApprovalDecision): boolean {
    const entry = this.pending.get(id);
    if (!entry || entry.settled) return false;
    entry.settled = true;
    clearTimeout(entry.timer);
    this.pending.delete(id);
    this.rememberResolved(id);
    entry.resolve(decision);
    return true;
  }

  cancelForThread(threadId: string, reason: string): void {
    for (const [id, entry] of Array.from(this.pending.entries())) {
      if (entry.threadId === threadId) {
        this.settleInternal(id, { approved: false, reason });
      }
    }
  }

  cancelBeforeEpoch(threadId: string, minEpoch: number, reason: string): void {
    for (const [id, entry] of Array.from(this.pending.entries())) {
      if (
        entry.threadId === threadId &&
        entry.epoch !== undefined &&
        entry.epoch < minEpoch
      ) {
        this.settleInternal(id, { approved: false, reason });
      }
    }
  }

  cancelAll(reason: string): void {
    for (const [id] of Array.from(this.pending.entries())) {
      this.settleInternal(id, { approved: false, reason });
    }
  }
}

/**
 * Normalizes a workspace-relative path identically to `WorkspaceSync.selectChanges`
 * so Windows backslash/case variants cannot bypass digest verification.
 */
export function normalizeWorkspaceRelPath(relPath: string): string {
  const normalized = relPath
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/\/+$/, "");
  return process.platform === "win32" ? normalized.toLowerCase() : normalized;
}

/** Computes a SHA-256 content digest for a staged file (`"DELETED"` when absent). */
export function computeStagedFileDigest(stagingDir: string, relPath: string): string {
  const fullPath = path.resolve(stagingDir, relPath);
  const rootAbs = path.resolve(stagingDir);
  const rel = path.relative(rootAbs, fullPath);
  if (rel === "" || path.isAbsolute(rel) || rel === ".." || rel.startsWith(`..${path.sep}`)) {
    return "INVALID";
  }
  try {
    const stat = fs.lstatSync(fullPath);
    if (stat.isSymbolicLink() || !stat.isFile()) return "NON_FILE";
    const data = fs.readFileSync(fullPath);
    return crypto.createHash("sha256").update(data).digest("hex");
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === "ENOENT" ? "DELETED" : "ERROR";
  }
}

function normalizeExpectedDigest(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (trimmed === "DELETED") return "DELETED";
  const lower = trimmed.toLowerCase();
  return SHA256_HEX_RE.test(lower) ? lower : null;
}

/**
 * Verifies caller-supplied `expectedDigests` against EVERY path in `targetPaths`
 * immediately before `acceptChanges()` so approved diffs cannot be swapped,
 * partially omitted, or bypassed via Windows path/case differences.
 */
export function verifyExpectedStagedDigests(
  stagingDir: string,
  expectedDigests: Record<string, string>,
  targetPaths: readonly string[],
): { ok: true } | { ok: false; mismatched: string[] } {
  const normalizedExpected = new Map<string, string | null>();
  for (const [key, value] of Object.entries(expectedDigests)) {
    const normKey = normalizeWorkspaceRelPath(key);
    const normVal = normalizeExpectedDigest(value);
    if (normalizedExpected.has(normKey)) {
      // Conflicting duplicate keys after normalization -> force mismatch.
      normalizedExpected.set(normKey, null);
    } else {
      normalizedExpected.set(normKey, normVal);
    }
  }

  const mismatched: string[] = [];
  for (const relPath of targetPaths) {
    const normKey = normalizeWorkspaceRelPath(relPath);
    if (!normalizedExpected.has(normKey)) {
      mismatched.push(relPath);
      continue;
    }
    const expected = normalizedExpected.get(normKey);
    if (expected === null || expected === undefined) {
      mismatched.push(relPath);
      continue;
    }
    const actual = computeStagedFileDigest(stagingDir, relPath);
    if (actual === "INVALID" || actual === "NON_FILE" || actual === "ERROR") {
      mismatched.push(relPath);
      continue;
    }
    if (!timingSafeDigestEqual(actual, expected)) {
      mismatched.push(relPath);
    }
  }
  return mismatched.length === 0 ? { ok: true } : { ok: false, mismatched };
}
