import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Settings } from "../config/settings.js";
import type { ConsoleReporter } from "../observability/console-logger.js";
import type { LogWriter } from "../observability/jsonl-logger.js";
import { createApplyPatchTool } from "../tools/apply-patch.js";
import { createBashTool } from "../tools/bash.js";
import { createEditFileTool } from "../tools/edit-file.js";
import { createEditRangeTool } from "../tools/edit-range.js";
import { createFileOutlineTool } from "../tools/file-outline.js";
import {
  createFindReferencesTool,
  createGoToDefinitionTool,
} from "../tools/ts-symbols.js";
import { createFindFilesTool } from "../tools/find-files.js";
import { createGrepSearchTool } from "../tools/grep-search.js";
import { createListDirTool } from "../tools/list-dir.js";
import {
  createReadMemoryTool,
  createSearchMemoryTool,
} from "../tools/memory.js";
import { createReadFileTool } from "../tools/read-file.js";
import { createReadFilesTool } from "../tools/read-files.js";
import { createReadImageTool } from "../tools/read-image.js";
import { createReadUrlTool } from "../tools/read-url.js";
import {
  ToolRegistry,
  type ToolExecutionResult,
} from "../tools/registry.js";
import { createRepoOverviewTool } from "../tools/repo-overview.js";
import {
  createFindSymbolTool,
  createOutlineFileTool,
  createReferencesOfTool,
} from "../tools/repo-map.js";
import { createWriteFileTool } from "../tools/write-file.js";
import {
  isWithinRoot,
  resolveSafePath,
} from "../tools/safety/path-utils.js";
import { runAgentLoop, type AgentLoopResult } from "./agent-loop.js";
import { ContextManager } from "./context-manager.js";
import type { LlmClient } from "./llm-client.js";
import type { ProjectMemoryStore } from "./memory-store.js";
import { Session } from "./session.js";
import type { TurnUsage } from "./types.js";
import {
  copyTree,
  hashTree,
  pruneEmptyDirs,
  safeRemoveTree,
  sha256File,
} from "./workspace-sync.js";
import type { FreezeVerificationInput } from "./verification-freeze.js";
import {
  commitWorktreeChanges,
  createDisposableWorktree,
  isPathWithinWriteScope,
  normalizeWriteScope,
  safeRemoveDisposableWorktree,
  wrapRegistryWithWriteScope,
  type DisposableWorktreeHandle,
  type WorkerCoordinator,
  type WorkerIsolationMode,
} from "./worker-coordinator.js";

export const WORKER_DEFAULT_MAX_STEPS = 12;
export const WORKER_MAX_STEPS_CAP = 20;

/**
 * System prompt for the writable worker subagent. The worker runs inside a
 * disposable shadow copy of the parent workspace, so it can edit files and run
 * tests freely; only its net file changes are copied back when it finishes.
 */
export const WORKER_SYSTEM_PROMPT = [
  "あなたは親エージェントから委譲された作業ワーカーです。現在、親ワークスペースの隔離された一時コピー内で作業しています。",
  "利用可能なツール: read_file / read_files / repo_overview / find_files / grep_search / list_dir / file_outline / read_url / read_image / read_memory / search_memory / write_file / edit_file / apply_patch / bash。",
  "サブエージェントの起動やメモリ・ゴール状態の更新はできません。依頼された作業に必要な変更だけを行ってください。",
  "編集前に必ず read_file で対象ファイルを読み、edit_file / apply_patch で最小差分を当ててください。",
  "テストや型チェックは bash でこの一時コピー内で実行し、結果を確認してください。",
  "変更はワーカー完了後に親ワークスペースへ差分として反映されます。最終応答では、変更したファイル・実行した検証・結果を簡潔に報告してください。",
].join("\n");

export interface WorkerSubagentRequest {
  task: string;
  focus?: string;
  /** Apply net file changes back to parentRootDir (default true in shadow mode; ignored in worktree mode where main integrates). */
  applyChanges?: boolean;
  /** Turn cap; defaults to 12 and is clamped to 20. */
  maxSteps?: number;
  /** Isolation mode: "worktree" (dedicated git worktree + branch) or "shadow" (default). */
  isolation?: WorkerIsolationMode;
  /** Allowed workspace-relative paths/globs mechanically enforced inside the worker. */
  writeScope?: string[];
  /** Worker IDs that must finish cleanly before this worker runs. */
  dependsOn?: string[];
  /** Optional explicit worker ID for dependency ordering. */
  workerId?: string;
  /** Optional frozen verification enforced inside the worker run. */
  frozenVerification?: FreezeVerificationInput;
}

export type WorkerSubagentStatus =
  | "completed"
  | "max_steps"
  | "aborted"
  | "error";

export type WorkerFileChangeStatus = "added" | "modified" | "deleted";

export interface WorkerFileChange {
  /** POSIX path relative to the workspace root. */
  path: string;
  status: WorkerFileChangeStatus;
}

export interface WorkerSubagentConflict {
  path: string;
  reason: string;
}

export interface WorkerSubagentResult extends ToolExecutionResult {
  usage: TurnUsage;
  status: WorkerSubagentStatus;
  turns: number;
  durationMs: number;
  report: string;
  /** Every created/modified/deleted file detected in the shadow copy. */
  changes: WorkerFileChange[];
  /** Convenience list of all changed paths (added + modified + deleted). */
  changedFiles: string[];
  /** Files copied back into parentRootDir (added + modified). */
  appliedFiles: string[];
  /** Files deleted from parentRootDir (only when changes were applied). */
  deletedFiles: string[];
  conflicts: WorkerSubagentConflict[];
  /** True when net changes were applied to parentRootDir. */
  applied: boolean;
  /** Worker ID assigned to this run. */
  workerId?: string;
  /** Isolation mode used ("shadow" | "worktree"). */
  isolation?: WorkerIsolationMode;
  /** Dedicated worker branch name in worktree mode (main integrates explicitly). */
  branch?: string;
  /** Committed SHA on the worker branch in worktree mode. */
  commitSha?: string;
}

export interface WorkerSubagentRuntime {
  /** The parent workspace root cloned into an isolated shadow copy or worktree. */
  parentRootDir: string;
  settings: Settings;
  llmClient: LlmClient;
  logger: LogWriter;
  reporter?: ConsoleReporter;
  abortSignal: AbortSignal;
  /** Read-only project memory store exposed to read_memory/search_memory. */
  memoryStore?: ProjectMemoryStore;
  /** Optional coordinator enforcing mechanical writeScope non-overlap and dependsOn ordering. */
  coordinator?: WorkerCoordinator;
}

/**
 * Writable tool registry for the isolated worker: read tools plus file writers
 * and `bash`, so it can implement and verify changes inside its shadow copy.
 * Deliberately excludes `spawn_subagent` / `spawn_worker` (no recursion),
 * `write_memory`, `update_goal_state`, and `update_scratchpad` (no parent or
 * persistent state mutation).
 */
export function createWorkerRegistry(): ToolRegistry {
  const registry = new ToolRegistry();
  // Read-only inspection tools.
  registry.register(createRepoOverviewTool());
  registry.register(createReadFilesTool());
  registry.register(createReadFileTool());
  registry.register(createReadImageTool());
  registry.register(createReadUrlTool());
  registry.register(createListDirTool());
  registry.register(createFindFilesTool());
  registry.register(createGrepSearchTool());
  registry.register(createFileOutlineTool());
  registry.register(createGoToDefinitionTool());
  registry.register(createFindReferencesTool());
  registry.register(createFindSymbolTool());
  registry.register(createReferencesOfTool());
  registry.register(createOutlineFileTool());
  registry.register(createReadMemoryTool());
  registry.register(createSearchMemoryTool());
  // Writable tools confined to the shadow copy by ctx.rootDir.
  registry.register(createWriteFileTool());
  registry.register(createEditFileTool());
  registry.register(createEditRangeTool());
  registry.register(createApplyPatchTool());
  registry.register(createBashTool());
  return registry;
}

function resolveWorkerMaxSteps(raw: number | undefined): number {
  if (raw === undefined || !Number.isFinite(raw)) {
    return WORKER_DEFAULT_MAX_STEPS;
  }
  return Math.min(
    WORKER_MAX_STEPS_CAP,
    Math.max(1, Math.trunc(raw)),
  );
}

const WORKER_FINAL_WRAP_UP_PROMPT =
  "最終ターンです（ツールは使用できません）。これまでに実施した変更ファイル・検証結果・未完了事項（あれば）を簡潔な最終レポートとして出力してください。";

function lastAssistantText(session: Session): string {
  const last = session.messages[session.messages.length - 1];
  if (last && last.role === "assistant" && last.calls.length === 0) {
    return last.content ? last.content.trim() : "";
  }
  for (let i = session.messages.length - 1; i >= 0; i--) {
    const m = session.messages[i]!;
    if (m.role === "assistant" && m.content && m.content.trim()) {
      return m.content.trim();
    }
  }
  return "";
}

function mapWorkerStatus(
  result: AgentLoopResult,
  aborted: boolean,
): WorkerSubagentStatus {
  if (aborted || result.endReason === "stopped") return "aborted";
  if (result.endReason === "max_steps") return "max_steps";
  if (result.endReason === "completed") return "completed";
  return "error";
}

interface DiffResult {
  added: string[];
  modified: string[];
  deleted: string[];
  changes: WorkerFileChange[];
  changedFiles: string[];
}

function diffSnapshots(
  before: Map<string, string>,
  after: Map<string, string>,
): DiffResult {
  const added: string[] = [];
  const modified: string[] = [];
  const deleted: string[] = [];
  const all = Array.from(new Set([...before.keys(), ...after.keys()])).sort();
  for (const rel of all) {
    const prev = before.get(rel);
    const next = after.get(rel);
    if (prev === undefined && next !== undefined) added.push(rel);
    else if (prev !== undefined && next === undefined) deleted.push(rel);
    else if (prev !== next) modified.push(rel);
  }
  const changes: WorkerFileChange[] = [
    ...added.map((p) => ({ path: p, status: "added" as const })),
    ...modified.map((p) => ({ path: p, status: "modified" as const })),
    ...deleted.map((p) => ({ path: p, status: "deleted" as const })),
  ].sort((a, b) => a.path.localeCompare(b.path));
  const changedFiles = changes.map((c) => c.path);
  return { added, modified, deleted, changes, changedFiles };
}

/**
 * True when `target` escapes `root`, or when any path segment from `root` down
 * to `target` is a symlink/junction. Mirrors the workspace-sync safeguard so a
 * write/delete can never be redirected outside the parent workspace.
 *
 * Fails CLOSED on unexpected `lstat` errors (EACCES, ELOOP, ...): an
 * uninspectable path is treated as unsafe. Only a clean `ENOENT` counts as
 * safe, since nothing can exist below a missing segment.
 */
function hasSymlinkOnPath(rootDir: string, target: string): boolean {
  const rootAbs = path.resolve(rootDir);
  const targetAbs = path.resolve(target);
  if (!isWithinRoot(rootAbs, targetAbs)) return true;
  const rel = path.relative(rootAbs, targetAbs);
  if (rel === "") {
    try {
      return fs.lstatSync(rootAbs).isSymbolicLink();
    } catch (err) {
      return (err as NodeJS.ErrnoException | undefined)?.code !== "ENOENT";
    }
  }
  let current = rootAbs;
  for (const segment of rel.split(path.sep)) {
    current = path.join(current, segment);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(current);
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === "ENOENT") {
        // The segment does not exist yet, so nothing below it can either.
        return false;
      }
      // EACCES / ELOOP / any other failure: fail closed (unsafe).
      return true;
    }
    if (stat.isSymbolicLink()) return true;
  }
  return false;
}

interface ApplyResult {
  appliedFiles: string[];
  deletedFiles: string[];
  conflicts: WorkerSubagentConflict[];
}

function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/** Pre-mutation state of one parent file touched during an apply. */
interface ParentFileBackup {
  /** Absolute parent-workspace path that was touched. */
  path: string;
  /** Whether the file existed before the apply mutated it. */
  existed: boolean;
  /** Pre-mutation bytes (null only when the file did not exist). */
  bytes: Buffer | null;
}

/**
 * Writes `bytes` to `target` atomically: a temp file inside the same parent
 * directory followed by a rename, so readers never observe a half-written
 * file. The temp file is cleaned up when the write or rename fails.
 */
function atomicWrite(target: string, bytes: Buffer): void {
  const dir = path.dirname(target);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(target)}.doppo-tmp-${crypto.randomBytes(6).toString("hex")}`,
  );
  try {
    fs.writeFileSync(tmpPath, bytes);
    fs.renameSync(tmpPath, target);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // Best-effort temp cleanup; the original error is what matters.
    }
    throw err;
  }
}

function applyShadowChanges(
  parentRootDir: string,
  shadowDir: string,
  changes: DiffResult,
  baseline: ReadonlyMap<string, string>,
): ApplyResult {
  const parentRoot = path.resolve(parentRootDir);
  const appliedFiles: string[] = [];
  const deletedFiles: string[] = [];
  const conflicts: WorkerSubagentConflict[] = [];

  const parentChanged = (rel: string, target: string): boolean => {
    const stat = fs.lstatSync(target, { throwIfNoEntry: false });
    const original = baseline.get(rel);
    if (!stat) return original !== undefined;
    return original === undefined || !stat.isFile() || sha256File(target) !== original;
  };

  // Phase 1 — pre-check EVERY touched path BEFORE mutating any parent file.
  // A symlink escape, a baseline hash conflict, or an inspection I/O error on
  // any single path aborts the whole apply with all conflicts recorded, so
  // the parent workspace is never left half-modified.
  const targets = [
    ...changes.deleted,
    ...changes.added,
    ...changes.modified,
  ].sort();
  for (const rel of targets) {
    try {
      const dst = resolveSafePath(parentRoot, rel);
      if (hasSymlinkOnPath(parentRoot, dst)) {
        conflicts.push({
          path: rel,
          reason: "refusing to modify through a symlink/junction",
        });
        continue;
      }
      if (parentChanged(rel, dst)) {
        conflicts.push({ path: rel, reason: "parent file changed since the worker started" });
        continue;
      }
    } catch (err) {
      conflicts.push({ path: rel, reason: errorText(err) });
    }
  }
  if (conflicts.length > 0) {
    return { appliedFiles, deletedFiles, conflicts };
  }

  // Phase 2 — mutate with compensation. Every parent file is backed up
  // (existence + bytes) before its first mutation so an unexpected I/O error
  // mid-apply can be rolled back to the exact pre-apply state.
  const backups = new Map<string, ParentFileBackup>();
  const backupFile = (dst: string): void => {
    if (backups.has(dst)) return;
    const stat = fs.lstatSync(dst, { throwIfNoEntry: false });
    if (stat && stat.isFile()) {
      backups.set(dst, { path: dst, existed: true, bytes: fs.readFileSync(dst) });
    } else {
      backups.set(dst, { path: dst, existed: false, bytes: null });
    }
  };
  const restoreBackups = (): string[] => {
    const failed: string[] = [];
    // Reverse mutation order so later writes/deletes are undone first.
    for (const backup of [...backups.values()].reverse()) {
      try {
        if (backup.existed && backup.bytes !== null) {
          atomicWrite(backup.path, backup.bytes);
        } else {
          fs.rmSync(backup.path, { force: true });
        }
      } catch {
        failed.push(backup.path);
      }
    }
    return failed;
  };

  let currentRel: string | undefined;
  try {
    // Process deletions first so a case-only rename on a case-insensitive
    // filesystem removes the old entry before the new casing is written.
    for (const rel of changes.deleted) {
      currentRel = rel;
      const dst = resolveSafePath(parentRoot, rel);
      if (!fs.existsSync(dst)) continue;
      backupFile(dst);
      fs.rmSync(dst, { force: true });
      pruneEmptyDirs(path.dirname(dst), parentRoot);
      deletedFiles.push(rel);
    }

    const writes = [...changes.added, ...changes.modified].sort();
    for (const rel of writes) {
      currentRel = rel;
      const src = resolveSafePath(shadowDir, rel);
      const dst = resolveSafePath(parentRoot, rel);
      backupFile(dst);
      atomicWrite(dst, fs.readFileSync(src));
      appliedFiles.push(rel);
    }
  } catch (err) {
    // Compensating rollback: restore every touched parent file to its
    // pre-apply bytes/existence, then report the failure as a conflict.
    const rollbackFailures = restoreBackups();
    if (currentRel !== undefined) {
      conflicts.push({ path: currentRel, reason: errorText(err) });
    }
    for (const failedPath of rollbackFailures) {
      conflicts.push({
        path: failedPath,
        reason:
          "rollback failed after an apply error; parent workspace may be partially modified",
      });
    }
    return { appliedFiles: [], deletedFiles: [], conflicts };
  }

  return { appliedFiles, deletedFiles, conflicts };
}

function buildWorkerOutput(params: {
  status: WorkerSubagentStatus;
  turns: number;
  usage: TurnUsage;
  durationMs: number;
  changes: DiffResult;
  applyRequested: boolean;
  applied: boolean;
  appliedFiles: string[];
  deletedFiles: string[];
  conflicts: WorkerSubagentConflict[];
  report: string;
}): string {
  const input = params.usage.inputTokens ?? 0;
  const output = params.usage.outputTokens ?? 0;
  const cached = params.usage.cachedInputTokens ?? 0;
  const total = params.usage.totalTokens ?? input + output;
  const rate = input > 0 ? Math.round((cached / input) * 100) : 0;
  const applyMode = !params.applyRequested
    ? "dry-run"
    : params.applied
      ? "applied"
      : "skipped";
  const lines = [
    `[worker status=${params.status} turns=${params.turns} in=${input} out=${output} cache=${cached} (${rate}%) total=${total} ${params.durationMs}ms apply=${applyMode}]`,
  ];

  if (!params.applyRequested) {
    lines.push(
      "dry-run: changes were NOT applied to the parent workspace; diff summary only.",
    );
  } else if (params.applied || params.conflicts.length > 0) {
    lines.push(
      `applied files: ${params.appliedFiles.length}, deleted files: ${params.deletedFiles.length}, conflicts: ${params.conflicts.length}`,
    );
    if (params.appliedFiles.length > 0) {
      lines.push(`applied: ${params.appliedFiles.join(", ")}`);
    }
    if (params.deletedFiles.length > 0) {
      lines.push(`deleted: ${params.deletedFiles.join(", ")}`);
    }
    for (const c of params.conflicts) {
      lines.push(`conflict: ${c.path} (${c.reason})`);
    }
  } else {
    lines.push(
      `changes were NOT applied to the parent workspace (status=${params.status})`,
    );
  }

  if (params.changes.changes.length > 0) {
    lines.push("diff summary:");
    for (const change of params.changes.changes) {
      const marker =
        change.status === "added"
          ? "A"
          : change.status === "modified"
            ? "M"
            : "D";
      lines.push(`${marker} ${change.path}`);
    }
  } else {
    lines.push("diff summary: (no file changes)");
  }

  lines.push("", "report:", params.report);
  return lines.join("\n");
}

function emptyResult(params: {
  status: WorkerSubagentStatus;
  output: string;
  usage: TurnUsage;
  turns: number;
  durationMs: number;
  report: string;
}): WorkerSubagentResult {
  return {
    ok: false,
    output: params.output,
    usage: params.usage,
    status: params.status,
    turns: params.turns,
    durationMs: params.durationMs,
    report: params.report,
    changes: [],
    changedFiles: [],
    appliedFiles: [],
    deletedFiles: [],
    conflicts: [],
    applied: false,
  };
}

/**
 * Runs one writable worker subagent inside a fresh isolated copy of
 * `runtime.parentRootDir` (under `os.tmpdir()/doppo-worker-*`), then computes
 * the net created/modified/deleted files by comparing the shadow copy against
 * its pre-run snapshot. When `applyChanges !== false` and the worker finished
 * cleanly, those changes are copied back into the parent workspace. The shadow
 * directory is always removed before returning.
 */
export async function runWorkerSubagent(
  runtime: WorkerSubagentRuntime,
  request: WorkerSubagentRequest,
): Promise<WorkerSubagentResult> {
  const startedAt = Date.now();
  const parentRootDir = path.resolve(runtime.parentRootDir);
  const maxSteps = resolveWorkerMaxSteps(request.maxSteps);
  const isolation: WorkerIsolationMode = request.isolation ?? "shadow";
  const applyRequested = isolation === "worktree" ? false : request.applyChanges !== false;

  // Validate writeScope up front (fail-closed on traversal or invalid patterns).
  const normScope = normalizeWriteScope(request.writeScope ?? []);
  if (!normScope.ok) {
    const msg = `ERROR: invalid writeScope entry "${normScope.invalidEntry}"`;
    return emptyResult({
      status: "error",
      output: msg,
      usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
      turns: 0,
      durationMs: Date.now() - startedAt,
      report: msg,
    });
  }
  const writeScope = normScope.patterns;

  let slotRelease:
    | ((outcome: { ok: boolean; branch?: string; commitSha?: string }) => void)
    | undefined;
  let id = request.workerId?.trim() || crypto.randomBytes(3).toString("hex");

  if (runtime.coordinator) {
    const acquired = await runtime.coordinator.acquireSlot({
      ...(request.workerId ? { workerId: request.workerId } : { workerId: id }),
      writeScope,
      ...(request.dependsOn ? { dependsOn: request.dependsOn } : {}),
    });
    if (!acquired.ok) {
      const msg = `ERROR: worker launch blocked (${acquired.code}): ${acquired.detail}`;
      return {
        ...emptyResult({
          status: "error",
          output: msg,
          usage: { inputTokens: 0, outputTokens: 0, totalTokens: 0 },
          turns: 0,
          durationMs: Date.now() - startedAt,
          report: msg,
        }),
        workerId: id,
        isolation,
      };
    }
    id = acquired.workerId;
    slotRelease = acquired.release;
  }

  runtime.reporter?.subagentStart?.({ id, task: request.task });

  let shadowDir: string | undefined;
  let worktreeHandle: DisposableWorktreeHandle | undefined;
  let slotOutcome: { ok: boolean; branch?: string; commitSha?: string } = { ok: false };
  // Declared outside the outer try so an exception during post-loop work
  // (hashTree / apply / reporting) cannot zero out consumed token usage.
  let session: Session | undefined;
  let accumulatedUsage: TurnUsage = {
    inputTokens: 0,
    outputTokens: 0,
    totalTokens: 0,
  };
  let accumulatedTurns = 0;
  try {
    let workerRootDir: string;
    let before: Map<string, string> | undefined;

    if (isolation === "worktree") {
      worktreeHandle = createDisposableWorktree(parentRootDir, id);
      workerRootDir = worktreeHandle.worktreeDir;
    } else {
      shadowDir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-worker-"));
      copyTree(parentRootDir, shadowDir, {
        // copyTree already skips .git, dist, .harness-backups, logs, and links
        // node_modules; `data` is skipped explicitly as it is not in the
        // workspace-sync exclusion list.
        excludeAbsRoots: [path.join(parentRootDir, "data")],
      });
      before = hashTree(shadowDir);
      workerRootDir = shadowDir;
    }

    session = new Session();
    const promptLines = [`タスク: ${request.task.trim()}`];
    if (request.focus && request.focus.trim()) {
      promptLines.push("", "フォーカス:", request.focus.trim());
    }
    if (writeScope.length > 0) {
      promptLines.push("", `許可された変更範囲 (writeScope): ${writeScope.join(", ")}`);
    }
    session.push({ role: "user", content: promptLines.join("\n") });

    const childSettings: Settings = {
      ...runtime.settings,
      system_prompt: WORKER_SYSTEM_PROMPT,
      max_steps: maxSteps,
      auto_compaction: false,
      // The worker edits a disposable copy/worktree, so bash approval prompts meant for
      // the parent workspace would only block it.
      bash_approval: "never",
    };

    const childLogger = runtime.logger.forSubagent
      ? runtime.logger.forSubagent(`worker-${id}`)
      : runtime.logger;

    const workerRegistry = wrapRegistryWithWriteScope(
      createWorkerRegistry(),
      writeScope,
    );

    let status: WorkerSubagentStatus;
    let turns: number;
    let usage: TurnUsage;
    let loopError: string | undefined;

    try {
      const loopResult = await runAgentLoop({
        session,
        settings: childSettings,
        rootDir: workerRootDir,
        llmClient: runtime.llmClient,
        registry: workerRegistry,
        contextManager: new ContextManager(),
        logger: childLogger,
        emit: () => {
          // Worker internals stay out of the parent SSE stream.
        },
        abortSignal: runtime.abortSignal,
        ...(runtime.memoryStore !== undefined
          ? { memoryStore: runtime.memoryStore }
          : {}),
        ...(request.frozenVerification !== undefined
          ? { frozenVerification: request.frozenVerification }
          : {}),
        finalTurnWrapUpPrompt: WORKER_FINAL_WRAP_UP_PROMPT,
      });
      status = mapWorkerStatus(loopResult, runtime.abortSignal.aborted);
      turns = loopResult.totalTurns;
      usage = loopResult.usage;
      loopError = loopResult.error;
    } catch (err) {
      // Turns that completed before an unexpected throw still consumed tokens.
      status = "error";
      loopError = errorText(err);
      usage = { ...session.totalUsage };
      turns = session.lastTurn;
    }
    accumulatedUsage = usage;
    accumulatedTurns = turns;

    let report = lastAssistantText(session);
    if (!report) {
      report =
        status === "aborted"
          ? "(中止されました。レポートはありません)"
          : "(ワーカーは最終レポートを返しませんでした)";
    }
    if (status === "error" && loopError) {
      report = `ERROR: ${loopError}\n${report}`;
    }

    if (isolation === "worktree" && worktreeHandle) {
      let commitSha: string | undefined;
      let changedFiles: string[] = [];
      let conflicts: WorkerSubagentConflict[] = [];
      if (status === "completed") {
        const committed = commitWorktreeChanges({
          worktreeDir: worktreeHandle.worktreeDir,
          writeScope,
          commitMessage: `worker(${id}): ${request.task.trim().slice(0, 72)}`,
        });
        if (committed.ok) {
          commitSha = committed.commitSha;
          changedFiles = committed.changedFiles;
        } else if (committed.reason === "write_scope_violation") {
          changedFiles = committed.changedFiles;
          for (const v of committed.violations ?? []) {
            conflicts.push({
              path: v,
              reason: `write_scope_violation: outside [${writeScope.join(", ")}]`,
            });
          }
        }
      }
      const changes: WorkerFileChange[] = changedFiles.map((p) => ({
        path: p,
        status: "modified",
      }));
      const ok = status === "completed" && conflicts.length === 0;
      slotOutcome = {
        ok,
        branch: worktreeHandle.branch,
        ...(commitSha !== undefined ? { commitSha } : {}),
      };
      const durationMs = Date.now() - startedAt;
      runtime.reporter?.subagentEnd?.({ id, status, turns, usage, durationMs });
      const outputLines = [
        `[worker id=${id} isolation=worktree status=${status} branch=${worktreeHandle.branch}${commitSha ? ` commit=${commitSha.slice(0, 12)}` : ""} turns=${turns} ${durationMs}ms integration=main-only]`,
        ...(changedFiles.length > 0
          ? [`changed files: ${changedFiles.join(", ")}`]
          : ["changed files: (none)"]),
        ...conflicts.map((c) => `conflict: ${c.path} (${c.reason})`),
        "",
        "report:",
        report,
      ];
      return {
        ok,
        output: outputLines.join("\n"),
        usage,
        status,
        turns,
        durationMs,
        report,
        changes,
        changedFiles,
        appliedFiles: [],
        deletedFiles: [],
        conflicts,
        applied: false,
        workerId: id,
        isolation: "worktree",
        branch: worktreeHandle.branch,
        ...(commitSha !== undefined ? { commitSha } : {}),
      };
    }

    const after = hashTree(shadowDir!);
    const diff = diffSnapshots(before!, after);

    // Enforce writeScope post-hoc on shadow diffs too (catches bash writes outside scope).
    const scopeViolations: WorkerSubagentConflict[] =
      writeScope.length > 0
        ? diff.changedFiles
            .filter((f) => !isPathWithinWriteScope(f, writeScope))
            .map((p) => ({
              path: p,
              reason: `write_scope_violation: outside [${writeScope.join(", ")}]`,
            }))
        : [];

    // Strictly refuse to auto-apply partial/unverified edits when the worker
    // failed to complete cleanly (e.g. max_steps, aborted, or error) or violated writeScope.
    const canApply =
      applyRequested && status === "completed" && scopeViolations.length === 0;
    let appliedFiles: string[] = [];
    let deletedFiles: string[] = [];
    let conflicts: WorkerSubagentConflict[] = [...scopeViolations];
    if (canApply) {
      const result = applyShadowChanges(parentRootDir, shadowDir!, diff, before!);
      appliedFiles = result.appliedFiles;
      deletedFiles = result.deletedFiles;
      conflicts = result.conflicts;
    }
    const applied = appliedFiles.length + deletedFiles.length > 0;

    const durationMs = Date.now() - startedAt;
    runtime.reporter?.subagentEnd?.({
      id,
      status,
      turns,
      usage,
      durationMs,
    });

    const output = buildWorkerOutput({
      status,
      turns,
      usage,
      durationMs,
      changes: diff,
      applyRequested,
      applied,
      appliedFiles,
      deletedFiles,
      conflicts,
      report,
    });

    const ok =
      status === "completed" &&
      scopeViolations.length === 0 &&
      (!applyRequested || conflicts.length === 0);
    slotOutcome = { ok };

    return {
      ok,
      output,
      usage,
      status,
      turns,
      durationMs,
      report,
      changes: diff.changes,
      changedFiles: diff.changedFiles,
      appliedFiles,
      deletedFiles,
      conflicts,
      applied,
      workerId: id,
      isolation: "shadow",
    };
  } catch (err) {
    const message = errorText(err);
    const durationMs = Date.now() - startedAt;
    // Preserve what the worker already consumed: an exception during post-loop
    // hashTree / apply / reporting must not zero out token usage or turns.
    if (session !== undefined && accumulatedTurns === 0) {
      accumulatedTurns = session.lastTurn;
      accumulatedUsage = { ...session.totalUsage };
    }
    runtime.reporter?.subagentEnd?.({
      id,
      status: "error",
      turns: accumulatedTurns,
      usage: accumulatedUsage,
      durationMs,
    });
    const report = `ERROR: ${message}`;
    const emptyDiff: DiffResult = {
      added: [],
      modified: [],
      deleted: [],
      changes: [],
      changedFiles: [],
    };
    const output = buildWorkerOutput({
      status: "error",
      turns: accumulatedTurns,
      usage: accumulatedUsage,
      durationMs,
      changes: emptyDiff,
      applyRequested,
      applied: false,
      appliedFiles: [],
      deletedFiles: [],
      conflicts: [],
      report,
    });
    return {
      ...emptyResult({
        status: "error",
        output,
        usage: accumulatedUsage,
        turns: accumulatedTurns,
        durationMs,
        report,
      }),
      workerId: id,
      isolation,
    };
  } finally {
    slotRelease?.(slotOutcome);
    if (worktreeHandle) safeRemoveDisposableWorktree(worktreeHandle);
    if (shadowDir) safeRemoveTree(shadowDir);
  }
}
