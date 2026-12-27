import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createBashTool } from "../tools/bash.js";
import type { BashApprovalMode } from "../tools/safety/bash-approval.js";
import { ToolRegistry, type HarnessTool, type ToolContext } from "../tools/registry.js";
import { Session } from "./session.js";
import {
  evaluatePassCriteria,
  summarizeVerificationFailure,
  type FrozenVerificationSpec,
} from "./verification-freeze.js";

export type WorkerIsolationMode = "shadow" | "worktree";
export type ScopeOverlapPolicy = "reject" | "serialize";

const WORKTREE_TEMP_PREFIX = "doppo-worktree-";
const WORKER_BRANCH_PREFIX = "doppo-worker/";

/**
 * Normalizes a workspace-relative scope entry (POSIX slashes, no leading `./`,
 * no traversal `..`, no absolute paths). Returns `null` if invalid.
 */
export function normalizeWriteScopeEntry(raw: string): string | null {
  const slash = raw.trim().replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  if (!slash || slash.startsWith("/") || /^[a-zA-Z]:/.test(slash)) {
    return null;
  }
  const stripped = slash.replace(/^(?:\.\/)+/, "").replace(/\/+$/, "");
  if (!stripped || stripped === ".") return "**";
  const segments = stripped.split("/");
  if (segments.some((seg) => seg === ".." || seg === ".")) {
    return null;
  }
  return stripped;
}

/**
 * Normalizes and validates a `writeScope` array. Rejects invalid/traversal paths.
 */
export function normalizeWriteScope(
  entries: readonly string[],
): { ok: true; patterns: string[] } | { ok: false; invalidEntry: string } {
  const out: string[] = [];
  for (const raw of entries) {
    const norm = normalizeWriteScopeEntry(raw);
    if (!norm) {
      return { ok: false, invalidEntry: raw };
    }
    out.push(norm);
  }
  return { ok: true, patterns: [...new Set(out)].sort() };
}

function globPatternToRegex(pattern: string): RegExp {
  // Directory prefix shorthand: `src/core` matches both `src/core` and `src/core/...`
  const hasWildcard = pattern.includes("*") || pattern.includes("?");
  if (!hasWildcard) {
    const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`^${escaped}(?:/.*)?$`);
  }
  let re = "^";
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === "*" && pattern[i + 1] === "*") {
      if (pattern[i + 2] === "/") {
        re += "(?:.*/)?";
        i += 2;
      } else {
        re += ".*";
        i += 1;
      }
    } else if (ch === "*") {
      re += "[^/]*";
    } else if (ch === "?") {
      re += "[^/]";
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      re += `\\${ch}`;
    } else {
      re += ch;
    }
  }
  re += "$";
  return new RegExp(re);
}

/**
 * True when `relPath` (workspace-relative POSIX path) is permitted by `writeScope`.
 * An empty `writeScope` means unrestricted.
 */
export function isPathWithinWriteScope(
  relPath: string,
  writeScope: readonly string[],
): boolean {
  if (writeScope.length === 0) return true;
  const norm = normalizeWriteScopeEntry(relPath);
  if (!norm || norm === "**") return false;
  return writeScope.some((pat) => globPatternToRegex(pat).test(norm));
}

function staticPrefix(pattern: string): string {
  const wildcardIdx = pattern.search(/[*?]/);
  if (wildcardIdx === -1) return pattern;
  const before = pattern.slice(0, wildcardIdx);
  const lastSlash = before.lastIndexOf("/");
  return lastSlash === -1 ? "" : before.slice(0, lastSlash);
}

function singlePatternsOverlap(a: string, b: string): boolean {
  if (a === "**" || b === "**") return true;
  if (a === b) return true;
  const aHasWild = a.includes("*") || a.includes("?");
  const bHasWild = b.includes("*") || b.includes("?");

  if (!aHasWild && !bHasWild) {
    return a.startsWith(`${b}/`) || b.startsWith(`${a}/`);
  }
  if (!aHasWild && bHasWild) {
    if (globPatternToRegex(b).test(a)) return true;
    const bPref = staticPrefix(b);
    return (
      bPref === "" ||
      bPref === a ||
      bPref.startsWith(`${a}/`) ||
      a.startsWith(`${bPref}/`)
    );
  }
  if (aHasWild && !bHasWild) {
    if (globPatternToRegex(a).test(b)) return true;
    const aPref = staticPrefix(a);
    return (
      aPref === "" ||
      aPref === b ||
      aPref.startsWith(`${b}/`) ||
      b.startsWith(`${aPref}/`)
    );
  }
  // Both contain wildcards: compare static directory prefixes conservatively
  // plus single-segment extension discrimination when prefixes match.
  const prefA = staticPrefix(a);
  const prefB = staticPrefix(b);
  if (prefA && prefB) {
    const prefixCompatible =
      prefA === prefB || prefA.startsWith(`${prefB}/`) || prefB.startsWith(`${prefA}/`);
    if (!prefixCompatible) return false;
  }
  // If both end with distinct concrete extensions like `*.ts` vs `*.md` without `**` after the extension:
  const extA = /\.([a-zA-Z0-9]+)$/.exec(a)?.[1]?.toLowerCase();
  const extB = /\.([a-zA-Z0-9]+)$/.exec(b)?.[1]?.toLowerCase();
  if (extA && extB && extA !== extB) {
    return false;
  }
  return true;
}

/**
 * Conservative, fail-closed overlap check between two `writeScope` lists.
 * An empty scope is treated as unrestricted (`**`) and overlaps with any scope.
 */
export function writeScopesOverlap(
  scopeA: readonly string[],
  scopeB: readonly string[],
): boolean {
  const a = scopeA.length === 0 ? ["**"] : scopeA;
  const b = scopeB.length === 0 ? ["**"] : scopeB;
  for (const pa of a) {
    for (const pb of b) {
      if (singlePatternsOverlap(pa, pb)) return true;
    }
  }
  return false;
}

function extractToolWritePaths(toolName: string, args: unknown): string[] {
  if (!args || typeof args !== "object" || Array.isArray(args)) return [];
  const rec = args as Record<string, unknown>;
  if (toolName === "write_file" || toolName === "edit_file") {
    return typeof rec.path === "string" && rec.path.trim() ? [rec.path.trim()] : [];
  }
  if (toolName === "edit_range" || toolName === "apply_patch") {
    const out: string[] = [];
    const topPath = typeof rec.path === "string" && rec.path.trim() ? rec.path.trim() : undefined;
    if (Array.isArray(rec.edits)) {
      for (const entry of rec.edits) {
        if (entry && typeof entry === "object" && !Array.isArray(entry)) {
          const p = (entry as Record<string, unknown>).path;
          const chosen = typeof p === "string" && p.trim() ? p.trim() : topPath;
          if (chosen) out.push(chosen);
        }
      }
    } else if (topPath) {
      out.push(topPath);
    }
    return out;
  }
  return [];
}

/**
 * Wraps file-writing tools in `registry` so any write targeting a path outside
 * `writeScope` is mechanically rejected before touching disk.
 */
export function wrapRegistryWithWriteScope(
  registry: ToolRegistry,
  writeScope: readonly string[],
): ToolRegistry {
  if (writeScope.length === 0) return registry;
  const guarded = new ToolRegistry();
  const writerTools = new Set(["write_file", "edit_file", "edit_range", "apply_patch"]);

  for (const tool of registry.list()) {
    if (!writerTools.has(tool.name)) {
      guarded.register(tool);
      continue;
    }
    const wrapped: HarnessTool = {
      name: tool.name,
      description: tool.description,
      inputSchema: tool.inputSchema,
      async execute(args: unknown, ctx: ToolContext) {
        const paths = extractToolWritePaths(tool.name, args);
        const violations = paths.filter((p) => !isPathWithinWriteScope(p, writeScope));
        if (violations.length > 0) {
          return {
            ok: false,
            output: `ERROR: write_scope_violation: ${tool.name} target(s) outside allowed writeScope [${writeScope.join(", ")}]: ${violations.join(", ")}`,
          };
        }
        return tool.execute(args, ctx);
      },
    };
    guarded.register(wrapped);
  }
  return guarded;
}

function runGit(cwd: string, args: readonly string[]): string {
  return execFileSync("git", [...args], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

function runGitRaw(cwd: string, args: readonly string[]): string {
  return execFileSync("git", [...args], {
    cwd,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

export interface DisposableWorktreeHandle {
  /** Temp wrapper directory (`<tmpdir>/doppo-worktree-<hex>`). */
  readonly wrapperDir: string;
  /** Actual git worktree checkout path (`<wrapperDir>/wt`). */
  readonly worktreeDir: string;
  /** Dedicated worker branch name (`doppo-worker/<workerId>`). */
  readonly branch: string;
  /** Resolved parent git repository root. */
  readonly repoRoot: string;
  /** Base commit SHA from which the worktree was branched. */
  readonly baseSha: string;
}

/**
 * Creates an isolated disposable git worktree under `os.tmpdir()/doppo-worktree-*`
 * on a fresh branch `doppo-worker/<workerId>`. Never touches the live working tree.
 */
export function createDisposableWorktree(
  repoDir: string,
  workerId: string,
  baseRef = "HEAD",
): DisposableWorktreeHandle {
  const repoRoot = fs.realpathSync(runGit(repoDir, ["rev-parse", "--show-toplevel"]));
  const baseSha = runGit(repoRoot, ["rev-parse", "--verify", baseRef]);
  const safeId = workerId.replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 40) || "w";
  const suffix = crypto.randomBytes(4).toString("hex");
  const branch = `${WORKER_BRANCH_PREFIX}${safeId}-${suffix}`;

  const tmpRoot = fs.realpathSync(os.tmpdir());
  const wrapperDir = fs.mkdtempSync(path.join(tmpRoot, WORKTREE_TEMP_PREFIX));
  const worktreeDir = path.join(wrapperDir, "wt");

  try {
    runGit(repoRoot, ["worktree", "add", "-b", branch, worktreeDir, baseSha]);
  } catch (err) {
    // Clean up empty wrapper if `git worktree add` failed before creating it.
    safeCleanupWrapperDir(wrapperDir, repoRoot);
    throw err;
  }

  return {
    wrapperDir,
    worktreeDir: fs.realpathSync(worktreeDir),
    branch,
    repoRoot,
    baseSha,
  };
}

function assertDisposableWorktreePath(
  targetDir: string,
  liveRepoRoot: string,
): string {
  const tmpRoot = fs.realpathSync(os.tmpdir());
  const cwdReal = fs.realpathSync(process.cwd());
  const resolvedTarget = fs.realpathSync(targetDir);
  const resolvedRepo = fs.realpathSync(liveRepoRoot);

  if (cwdReal === resolvedTarget || cwdReal.startsWith(resolvedTarget + path.sep)) {
    throw new Error(
      `ABORT worktree cleanup: current working directory (${cwdReal}) is inside target (${resolvedTarget})`,
    );
  }
  if (
    resolvedTarget === resolvedRepo ||
    resolvedRepo.startsWith(resolvedTarget + path.sep)
  ) {
    throw new Error(
      `ABORT worktree cleanup: target (${resolvedTarget}) matches or encloses live repo (${resolvedRepo})`,
    );
  }
  if (!resolvedTarget.startsWith(tmpRoot + path.sep)) {
    throw new Error(
      `ABORT worktree cleanup: target (${resolvedTarget}) is outside os.tmpdir() (${tmpRoot})`,
    );
  }
  const relFromTmp = path.relative(tmpRoot, resolvedTarget);
  const topSegment = relFromTmp.split(path.sep)[0] ?? "";
  if (!topSegment.startsWith(WORKTREE_TEMP_PREFIX)) {
    throw new Error(
      `ABORT worktree cleanup: target (${resolvedTarget}) is not under ${WORKTREE_TEMP_PREFIX}*`,
    );
  }
  return resolvedTarget;
}

function safeCleanupWrapperDir(wrapperDir: string, liveRepoRoot: string): void {
  if (!fs.existsSync(wrapperDir)) return;
  const resolved = assertDisposableWorktreePath(wrapperDir, liveRepoRoot);
  fs.rmSync(resolved, { recursive: true, force: false });
  if (fs.existsSync(resolved)) {
    throw new Error(`ABORT worktree cleanup: wrapper directory still exists (${resolved})`);
  }
}

/**
 * Safely removes a disposable git worktree:
 * 1. Verifies cwd is outside the worktree.
 * 2. Verifies resolved path is inside `os.tmpdir()/doppo-worktree-*` and not the live repo.
 * 3. Runs `git worktree remove --force` and fails loudly on any error (never swallows errors).
 * 4. Verifies directory removal before deleting the wrapper directory.
 */
export function safeRemoveDisposableWorktree(
  handle: Pick<DisposableWorktreeHandle, "repoRoot" | "worktreeDir" | "wrapperDir">,
): void {
  const resolvedWt = assertDisposableWorktreePath(handle.worktreeDir, handle.repoRoot);
  runGit(handle.repoRoot, ["worktree", "remove", "--force", resolvedWt]);
  if (fs.existsSync(resolvedWt)) {
    throw new Error(
      `ABORT worktree cleanup: git worktree remove succeeded but path still exists (${resolvedWt})`,
    );
  }
  safeCleanupWrapperDir(handle.wrapperDir, handle.repoRoot);
}

const HARNESS_INTERNAL_PREFIXES = [".harness-backups/", ".doppo/", ".doppo-staging"];

function isHarnessInternalPath(relPath: string): boolean {
  return HARNESS_INTERNAL_PREFIXES.some(
    (p) => relPath === p.replace(/\/$/, "") || relPath.startsWith(p),
  );
}

/**
 * Lists modified/added/deleted workspace-relative POSIX paths in a worktree
 * compared against `baseSha` (including untracked non-ignored files, excluding
 * internal harness backup/metadata directories).
 */
export function listWorktreeChangedFiles(worktreeDir: string): string[] {
  const raw = runGitRaw(worktreeDir, ["status", "--porcelain", "-uall"]);
  if (!raw.trim()) return [];
  const files = new Set<string>();
  for (const line of raw.split(/\r?\n/)) {
    if (line.length < 4) continue;
    const payload = line.slice(3).trim();
    const arrowIdx = payload.indexOf(" -> ");
    const target = arrowIdx >= 0 ? payload.slice(arrowIdx + 4).trim() : payload;
    const unquoted =
      target.startsWith('"') && target.endsWith('"') ? target.slice(1, -1) : target;
    const norm = unquoted.replace(/\\/g, "/");
    if (norm && !isHarnessInternalPath(norm)) {
      files.add(norm);
    }
  }
  return [...files].sort();
}

/**
 * Commits all scoped changes inside a worker worktree on its own branch after
 * verifying every changed path falls within `writeScope`. Only explicit changed
 * workspace files are staged (never `.harness-backups/`).
 */
export function commitWorktreeChanges(params: {
  worktreeDir: string;
  writeScope: readonly string[];
  commitMessage: string;
}):
  | { ok: true; commitSha: string; changedFiles: string[] }
  | { ok: false; reason: "no_changes" | "write_scope_violation"; changedFiles: string[]; violations?: string[] } {
  const changedFiles = listWorktreeChangedFiles(params.worktreeDir);
  if (changedFiles.length === 0) {
    return { ok: false, reason: "no_changes", changedFiles: [] };
  }
  if (params.writeScope.length > 0) {
    const violations = changedFiles.filter(
      (f) => !isPathWithinWriteScope(f, params.writeScope),
    );
    if (violations.length > 0) {
      return {
        ok: false,
        reason: "write_scope_violation",
        changedFiles,
        violations,
      };
    }
  }
  runGit(params.worktreeDir, ["add", "--", ...changedFiles]);
  runGit(params.worktreeDir, [
    "-c",
    "user.name=doppo-worker",
    "-c",
    "user.email=doppo-worker@local",
    "commit",
    "--no-gpg-sign",
    "-m",
    params.commitMessage,
  ]);
  const commitSha = runGit(params.worktreeDir, ["rev-parse", "HEAD"]);
  return { ok: true, commitSha, changedFiles };
}

export type IntegrationMergeResult =
  | {
      ok: true;
      mergedCommitSha: string;
      branch: string;
      verified: boolean;
    }
  | {
      ok: false;
      reason: "merge_conflict" | "verification_failed" | "dirty_target_repo" | "git_error";
      branch: string;
      conflictedFiles?: string[];
      detail: string;
    };

/**
 * Main-only integration gate:
 * 1. Creates a disposable trial-merge worktree at current target HEAD.
 * 2. Attempts `git merge --no-commit --no-ff <branch>` inside the trial worktree.
 *    If conflicts occur, aborts cleanly and instructs the worker to merge/rebase
 *    latest target and fix — main NEVER silently overwrites conflicts.
 * 3. If `frozenSpec` is supplied, re-runs the frozen verification command inside
 *    the trial-merged worktree and checks `passCriteria` BEFORE touching target!
 * 4. Only if merge is conflict-free AND frozen verification passes does main
 *    perform the real merge into `repoDir` (and cleans up the trial worktree safely).
 */
export async function integrateWorkerBranch(params: {
  repoDir: string;
  branch: string;
  frozenSpec?: FrozenVerificationSpec | null;
  bashApprovalMode?: BashApprovalMode;
  abortSignal?: AbortSignal;
}): Promise<IntegrationMergeResult> {
  const repoRoot = fs.realpathSync(runGit(params.repoDir, ["rev-parse", "--show-toplevel"]));
  const liveDirty = runGit(repoRoot, ["status", "--porcelain"]);
  if (liveDirty.length > 0) {
    return {
      ok: false,
      reason: "dirty_target_repo",
      branch: params.branch,
      detail: "target repository has uncommitted changes; refusing to integrate worker branch into dirty tree",
    };
  }

  const trialHandle = createDisposableWorktree(repoRoot, "integrate", "HEAD");
  const trialNm = path.join(trialHandle.worktreeDir, "node_modules");
  const sourceNm = path.join(repoRoot, "node_modules");

  try {
    // Step 1: Trial merge in isolated worktree (never modifies live repo on conflict/failure).
    try {
      runGit(trialHandle.worktreeDir, [
        "-c",
        "user.name=doppo-integrator",
        "-c",
        "user.email=doppo-integrator@local",
        "merge",
        "--no-commit",
        "--no-ff",
        params.branch,
      ]);
    } catch {
      let conflictedFiles: string[] = [];
      try {
        const unmerged = runGit(trialHandle.worktreeDir, [
          "diff",
          "--name-only",
          "--diff-filter=U",
        ]);
        conflictedFiles = unmerged
          ? unmerged.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
          : [];
      } catch {
        // Best-effort conflict file listing before aborting merge.
      }
      try {
        runGit(trialHandle.worktreeDir, ["merge", "--abort"]);
      } catch {
        // Worktree is disposable and will be removed cleanly in finally.
      }
      return {
        ok: false,
        reason: "merge_conflict",
        branch: params.branch,
        conflictedFiles,
        detail: `Merge conflict integrating ${params.branch} (${conflictedFiles.join(", ") || "unknown files"}). Worker must incorporate latest target branch and resolve conflicts; main refused to overwrite.`,
      };
    }

    // Step 2: Re-run frozen verification on the integrated tree before real merge.
    let verified = false;
    if (params.frozenSpec) {
      if (!fs.existsSync(trialNm) && fs.existsSync(sourceNm)) {
        execFileSync("cp", ["-a", "--reflink=auto", sourceNm, trialNm]);
      }
      const bash = createBashTool();
      const verifyRes = await bash.execute(
        {
          command: params.frozenSpec.command,
          ...(params.frozenSpec.passCriteria.timeoutMs !== undefined
            ? { timeout_ms: params.frozenSpec.passCriteria.timeoutMs }
            : {}),
        },
        {
          rootDir: trialHandle.worktreeDir,
          bashApprovalMode: params.bashApprovalMode ?? "never",
          networkEgress: "deny",
          abortSignal: params.abortSignal ?? new AbortController().signal,
          session: new Session(),
        },
      );
      const criteria = evaluatePassCriteria(
        verifyRes.ok,
        verifyRes.output,
        params.frozenSpec.passCriteria,
      );
      if (!criteria.passed) {
        const summary = summarizeVerificationFailure(verifyRes.output, {
          command: params.frozenSpec.command,
          revision: params.frozenSpec.revision,
          ...(criteria.reason && criteria.reason !== "non_zero_exit"
            ? { criteriaFailure: criteria.reason }
            : {}),
          authorTargets: params.frozenSpec.targets,
        });
        return {
          ok: false,
          reason: "verification_failed",
          branch: params.branch,
          detail: `Pre-merge frozen verification failed for ${params.branch}:\n${summary}`,
        };
      }
      verified = true;
    }

    // Step 3: Perform real merge into target repo only after conflict-free + verification pass.
    runGit(repoRoot, [
      "-c",
      "user.name=doppo-integrator",
      "-c",
      "user.email=doppo-integrator@local",
      "merge",
      "--no-ff",
      "--no-gpg-sign",
      "-m",
      `merge(worker): integrate ${params.branch}`,
      params.branch,
    ]);
    const mergedCommitSha = runGit(repoRoot, ["rev-parse", "HEAD"]);
    return {
      ok: true,
      mergedCommitSha,
      branch: params.branch,
      verified,
    };
  } catch (err) {
    return {
      ok: false,
      reason: "git_error",
      branch: params.branch,
      detail: err instanceof Error ? err.message : String(err),
    };
  } finally {
    safeRemoveDisposableWorktree(trialHandle);
    try {
      runGit(repoRoot, ["branch", "-D", trialHandle.branch]);
    } catch {
      // Trial integration branch cleanup best-effort after worktree removal.
    }
  }
}

export interface CoordinatedWorkerRecord {
  readonly workerId: string;
  readonly writeScope: readonly string[];
  readonly dependsOn: readonly string[];
  status: "running" | "completed" | "failed";
  branch?: string;
  commitSha?: string;
}

interface ActiveSlot {
  readonly workerId: string;
  readonly writeScope: readonly string[];
  readonly done: Promise<void>;
  resolveDone: () => void;
}

export type AcquireSlotResult =
  | { ok: true; workerId: string; release: (outcome: { ok: boolean; branch?: string; commitSha?: string }) => void }
  | {
      ok: false;
      code: "invalid_write_scope" | "scope_overlap" | "dependency_not_found" | "dependency_failed" | "duplicate_worker_id";
      detail: string;
      conflictingWorkerId?: string;
    };

/**
 * Mechanical multi-worker coordinator: enforces `writeScope` non-overlap
 * (reject or serialize) and `dependsOn` ordering at the tool/runtime layer.
 */
export class WorkerCoordinator {
  private readonly active = new Map<string, ActiveSlot>();
  private readonly pendingIds = new Set<string>();
  private readonly records = new Map<string, CoordinatedWorkerRecord>();

  constructor(private readonly overlapPolicy: ScopeOverlapPolicy = "reject") {}

  getRecord(workerId: string): CoordinatedWorkerRecord | undefined {
    return this.records.get(workerId);
  }

  listRecords(): CoordinatedWorkerRecord[] {
    return [...this.records.values()];
  }

  async acquireSlot(params: {
    workerId?: string;
    writeScope?: readonly string[];
    dependsOn?: readonly string[];
  }): Promise<AcquireSlotResult> {
    const workerId =
      params.workerId?.trim() || `w-${crypto.randomBytes(3).toString("hex")}`;
    if (this.records.has(workerId) || this.pendingIds.has(workerId)) {
      return {
        ok: false,
        code: "duplicate_worker_id",
        detail: `workerId "${workerId}" is already registered in this coordinator`,
      };
    }

    const normScope = normalizeWriteScope(params.writeScope ?? []);
    if (!normScope.ok) {
      return {
        ok: false,
        code: "invalid_write_scope",
        detail: `invalid writeScope entry "${normScope.invalidEntry}" (must be workspace-relative without traversal)`,
      };
    }
    const writeScope = normScope.patterns;
    const dependsOn = (params.dependsOn ?? []).map((d) => d.trim()).filter(Boolean);

    // Reserve workerId synchronously before any async wait to prevent races.
    this.pendingIds.add(workerId);
    try {
      // 1. Enforce dependsOn ordering: wait for running dependencies; reject missing or failed ones.
      for (const depId of dependsOn) {
        const activeDep = this.active.get(depId);
        if (activeDep) {
          await activeDep.done;
        }
        const depRecord = this.records.get(depId);
        if (!depRecord) {
          return {
            ok: false,
            code: "dependency_not_found",
            detail: `dependsOn worker "${depId}" has not been started in this coordinator`,
          };
        }
        if (depRecord.status !== "completed") {
          return {
            ok: false,
            code: "dependency_failed",
            detail: `dependsOn worker "${depId}" ended with status="${depRecord.status}"`,
          };
        }
      }

      // 2. Enforce mechanical writeScope non-overlap across concurrent active workers.
      while (true) {
        let conflict: ActiveSlot | undefined;
        for (const slot of this.active.values()) {
          if (writeScopesOverlap(writeScope, slot.writeScope)) {
            conflict = slot;
            break;
          }
        }
        if (!conflict) break;
        if (this.overlapPolicy === "reject") {
          return {
            ok: false,
            code: "scope_overlap",
            conflictingWorkerId: conflict.workerId,
            detail: `writeScope [${writeScope.join(", ") || "**"}] overlaps with active worker "${conflict.workerId}" ([${conflict.writeScope.join(", ") || "**"}])`,
          };
        }
        await conflict.done;
      }

      if (this.records.has(workerId)) {
        return {
          ok: false,
          code: "duplicate_worker_id",
          detail: `workerId "${workerId}" is already registered in this coordinator`,
        };
      }

      let resolveDone!: () => void;
      const done = new Promise<void>((resolve) => {
        resolveDone = resolve;
      });
      const slot: ActiveSlot = { workerId, writeScope, done, resolveDone };
      this.active.set(workerId, slot);
      const record: CoordinatedWorkerRecord = {
        workerId,
        writeScope,
        dependsOn,
        status: "running",
      };
      this.records.set(workerId, record);

      const release = (outcome: { ok: boolean; branch?: string; commitSha?: string }) => {
        record.status = outcome.ok ? "completed" : "failed";
        if (outcome.branch !== undefined) record.branch = outcome.branch;
        if (outcome.commitSha !== undefined) record.commitSha = outcome.commitSha;
        this.active.delete(workerId);
        slot.resolveDone();
      };

      return { ok: true, workerId, release };
    } finally {
      this.pendingIds.delete(workerId);
    }
  }
}
