import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { resolveSafePath } from "../tools/safety/backup.js";

export type RunJournalEvent =
  | {
      type: "run_started";
      seq: number;
      ts: string;
      runId: string;
      rootDir: string;
      gitHead?: string;
    }
  | {
      type: "tool_intent";
      seq: number;
      ts: string;
      turn: number;
      epoch?: number;
      approvalTokenDigest?: string;
      callId: string;
      toolName: string;
      argsSummary: string;
      hasSideEffects: boolean;
      targetPaths?: string[];
    }
  | {
      type: "tool_result";
      seq: number;
      ts: string;
      turn: number;
      epoch?: number;
      callId: string;
      toolName: string;
      ok: boolean;
      outputSummary: string;
      durationMs: number;
    }
  | {
      type: "epoch_advanced";
      seq: number;
      ts: string;
      epoch: number;
      turn: number;
      reason: string;
    }
  | {
      type: "approval_token_issued";
      seq: number;
      ts: string;
      epoch: number;
      turn: number;
      callId: string;
      toolName: string;
      tokenDigest: string;
      argsHash: string;
    }
  | {
      type: "approval_token_consumed";
      seq: number;
      ts: string;
      epoch: number;
      turn: number;
      callId: string;
      toolName: string;
      tokenDigest: string;
    }
  | {
      type: "approval_token_revoked";
      seq: number;
      ts: string;
      epoch: number;
      reason: string;
      tokenDigests: string[];
    }
  | {
      type: "file_mutated";
      seq: number;
      ts: string;
      turn: number;
      callId: string;
      path: string;
      beforeHash: string;
      afterHash: string;
    }
  | {
      type: "verification_frozen";
      seq: number;
      ts: string;
      turn: number;
      revision: number;
      specHash: string;
      command: string;
      targets: string[];
    }
  | {
      type: "verification_passed";
      seq: number;
      ts: string;
      turn: number;
      revision: number;
      specHash: string;
      command: string;
      targetHashes: Record<string, string>;
    }
  | {
      type: "run_completed";
      seq: number;
      ts: string;
      endReason: string;
      totalTurns: number;
      error?: string;
    };

export interface RunJournalSnapshot {
  readonly runId: string;
  readonly updatedAt: string;
  readonly lastSeq: number;
  readonly completed: boolean;
  readonly endReason?: string;
  readonly lastConfirmedTool?: {
    callId: string;
    turn: number;
    toolName: string;
    ok: boolean;
    outputSummary: string;
  };
  readonly pendingIntents: Array<{
    callId: string;
    turn: number;
    toolName: string;
    hasSideEffects: boolean;
    argsSummary: string;
  }>;
  readonly mutatedFileHashes: Record<string, string>;
  readonly frozenSpec?: {
    revision: number;
    specHash: string;
    command: string;
    targets: string[];
  };
  readonly lastVerificationPass?: {
    revision: number;
    specHash: string;
    command: string;
    targetHashes: Record<string, string>;
  };
  readonly currentEpoch?: number;
  readonly activeTokenDigests?: string[];
}

export interface ParsedJournalResult {
  readonly events: RunJournalEvent[];
  readonly truncatedTailLines: number;
  readonly skippedCorruptLines: number;
}

export interface FileHashMismatch {
  readonly path: string;
  readonly expectedHash: string;
  readonly actualHash: string;
}

export interface JournalRecoveryReport {
  readonly runId: string | null;
  readonly completed: boolean;
  readonly truncatedTailLines: number;
  readonly lastConfirmedTool: {
    callId: string;
    turn: number;
    toolName: string;
    ok: boolean;
    outputSummary: string;
  } | null;
  /** Intents written before a crash with no matching tool_result — MUST NOT be auto-re-executed. */
  readonly ambiguousTools: Array<{
    callId: string;
    turn: number;
    toolName: string;
    argsSummary: string;
    hasSideEffects: boolean;
    targetPaths?: string[];
  }>;
  readonly fileMismatches: FileHashMismatch[];
  readonly gitDirtyFiles: string[];
  readonly verificationStatus: "none" | "valid" | "invalidated";
  readonly staleVerificationPaths: string[];
  readonly frozenCommand: string | null;
  /** Highest epoch observed in the journal (0 if legacy journal had no epoch events). */
  readonly highestEpoch: number;
  /** Strict next safe epoch (`highestEpoch + 1`) so recovered turns never overlap pre-crash epochs. */
  readonly nextSafeEpoch: number;
  /** Unconsumed approval token digests open at crash time — permanently revoked on recovery. */
  readonly revokedOnRecoveryTokenDigests: string[];
  /** Previously consumed approval token digests — permanently non-reusable on recovery. */
  readonly consumedTokenDigests: string[];
  /**
   * - `clean_completed`: run finished cleanly.
   * - `ready_to_resume`: interrupted cleanly between tools, workspace matches journal.
   * - `halt_ambiguous_or_mismatch`: unconfirmed side-effecting tool or workspace hash mismatch;
   *   caller MUST NOT auto-re-execute and must inspect/confirm before continuing.
   */
  readonly reconciliation:
    | "clean_completed"
    | "ready_to_resume"
    | "halt_ambiguous_or_mismatch";
  readonly haltReasons: string[];
}

const VALID_EVENT_TYPES = new Set<string>([
  "run_started",
  "tool_intent",
  "tool_result",
  "file_mutated",
  "verification_frozen",
  "verification_passed",
  "run_completed",
  "epoch_advanced",
  "approval_token_issued",
  "approval_token_consumed",
  "approval_token_revoked",
]);

/** Computes SHA-256 hex for a workspace file, or `"MISSING"` if absent (fail-closed on unreadable/symlink). */
export function hashWorkspaceFileSync(
  rootDir: string,
  relOrAbsPath: string,
): string {
  let safePath: string;
  try {
    safePath = resolveSafePath(rootDir, relOrAbsPath);
  } catch {
    return "UNREADABLE";
  }
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(safePath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException | null)?.code === "ENOENT") {
      return "MISSING";
    }
    return "UNREADABLE";
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    return "UNREADABLE";
  }
  try {
    const bytes = fs.readFileSync(safePath);
    return crypto.createHash("sha256").update(bytes).digest("hex");
  } catch {
    return "UNREADABLE";
  }
}

function normalizeRelPosix(rootDir: string, rawPath: string): string | null {
  try {
    const safe = resolveSafePath(rootDir, rawPath);
    const rel = path.relative(path.resolve(rootDir), safe).replace(/\\/g, "/");
    if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
      return null;
    }
    return rel;
  } catch {
    return null;
  }
}

function tryReadGitHead(rootDir: string): string | undefined {
  try {
    return execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    }).trim();
  } catch {
    return undefined;
  }
}

function tryListGitDirtyFiles(rootDir: string): string[] {
  try {
    const raw = execFileSync("git", ["status", "--porcelain", "-uall"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    if (!raw.trim()) return [];
    const files: string[] = [];
    for (const line of raw.split(/\r?\n/)) {
      if (line.length < 4) continue;
      const p = line.slice(3).trim();
      const arrow = p.indexOf(" -> ");
      const rel = (arrow >= 0 ? p.slice(arrow + 4).trim() : p)
        .replace(/^"|"$/g, "")
        .replace(/\\/g, "/");
      if (rel) files.push(rel);
    }
    return [...new Set(files)].sort();
  } catch {
    return [];
  }
}

/**
 * Atomically writes a JSON file via temp-file + fsync + rename so a mid-write
 * crash never leaves a half-written snapshot on disk.
 */
export function writeJsonAtomicFsync(targetPath: string, data: unknown): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`,
  );
  const payload = `${JSON.stringify(data, null, 2)}\n`;
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmpPath, "w", 0o600);
    fs.writeSync(fd, payload, undefined, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error during error cleanup.
      }
    }
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // Ignore unlink error during error cleanup.
    }
    throw err;
  }
}

/**
 * Append-only durable per-run journal (JSONL with per-append `fsync` plus
 * atomic snapshot replacement).
 */
export class RunJournal {
  readonly journalPath: string;
  readonly snapshotPath: string;
  readonly runId: string;
  private seq = 0;
  private completed = false;
  private endReason: string | undefined;
  private lastConfirmedTool: RunJournalSnapshot["lastConfirmedTool"];
  private readonly pendingIntents = new Map<
    string,
    {
      callId: string;
      turn: number;
      toolName: string;
      hasSideEffects: boolean;
      argsSummary: string;
    }
  >();
  private readonly mutatedFileHashes: Record<string, string> = {};
  private frozenSpec: RunJournalSnapshot["frozenSpec"];
  private lastVerificationPass: RunJournalSnapshot["lastVerificationPass"];
  private currentEpoch = 0;
  private readonly activeTokenDigests = new Set<string>();

  constructor(params: {
    journalDir: string;
    runId?: string;
    snapshotPath?: string;
  }) {
    this.runId = params.runId?.trim() || `run-${crypto.randomBytes(6).toString("hex")}`;
    const safeId = this.runId.replace(/[^a-zA-Z0-9._-]/g, "-").slice(0, 64) || "run";
    this.journalPath = path.join(params.journalDir, `${safeId}.journal.jsonl`);
    this.snapshotPath =
      params.snapshotPath ?? path.join(params.journalDir, `${safeId}.snapshot.json`);
  }

  private appendEvent(event: RunJournalEvent): void {
    fs.mkdirSync(path.dirname(this.journalPath), { recursive: true });
    const line = `${JSON.stringify(event)}\n`;
    const fd = fs.openSync(this.journalPath, "a", 0o600);
    try {
      fs.writeSync(fd, line, undefined, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  private writeSnapshot(): void {
    const snap: RunJournalSnapshot = {
      runId: this.runId,
      updatedAt: new Date().toISOString(),
      lastSeq: this.seq,
      completed: this.completed,
      ...(this.endReason !== undefined ? { endReason: this.endReason } : {}),
      ...(this.lastConfirmedTool !== undefined
        ? { lastConfirmedTool: this.lastConfirmedTool }
        : {}),
      pendingIntents: [...this.pendingIntents.values()],
      mutatedFileHashes: { ...this.mutatedFileHashes },
      ...(this.frozenSpec !== undefined ? { frozenSpec: this.frozenSpec } : {}),
      ...(this.lastVerificationPass !== undefined
        ? { lastVerificationPass: this.lastVerificationPass }
        : {}),
      ...(this.currentEpoch > 0 ? { currentEpoch: this.currentEpoch } : {}),
      ...(this.activeTokenDigests.size > 0
        ? { activeTokenDigests: [...this.activeTokenDigests].sort() }
        : {}),
    };
    writeJsonAtomicFsync(this.snapshotPath, snap);
  }

  recordEpochAdvanced(params: {
    epoch: number;
    turn: number;
    reason: string;
  }): void {
    this.currentEpoch = Math.max(this.currentEpoch, params.epoch);
    this.seq += 1;
    this.appendEvent({
      type: "epoch_advanced",
      seq: this.seq,
      ts: new Date().toISOString(),
      epoch: params.epoch,
      turn: params.turn,
      reason: params.reason,
    });
    this.writeSnapshot();
  }

  recordApprovalTokenIssued(params: {
    epoch: number;
    turn: number;
    callId: string;
    toolName: string;
    tokenDigest: string;
    argsHash: string;
  }): void {
    this.currentEpoch = Math.max(this.currentEpoch, params.epoch);
    this.activeTokenDigests.add(params.tokenDigest);
    this.seq += 1;
    this.appendEvent({
      type: "approval_token_issued",
      seq: this.seq,
      ts: new Date().toISOString(),
      epoch: params.epoch,
      turn: params.turn,
      callId: params.callId,
      toolName: params.toolName,
      tokenDigest: params.tokenDigest,
      argsHash: params.argsHash,
    });
    this.writeSnapshot();
  }

  recordApprovalTokenConsumed(params: {
    epoch: number;
    turn: number;
    callId: string;
    toolName: string;
    tokenDigest: string;
  }): void {
    this.activeTokenDigests.delete(params.tokenDigest);
    this.seq += 1;
    this.appendEvent({
      type: "approval_token_consumed",
      seq: this.seq,
      ts: new Date().toISOString(),
      epoch: params.epoch,
      turn: params.turn,
      callId: params.callId,
      toolName: params.toolName,
      tokenDigest: params.tokenDigest,
    });
    this.writeSnapshot();
  }

  recordApprovalTokenRevoked(params: {
    epoch: number;
    reason: string;
    tokenDigests: string[];
  }): void {
    for (const d of params.tokenDigests) {
      this.activeTokenDigests.delete(d);
    }
    this.seq += 1;
    this.appendEvent({
      type: "approval_token_revoked",
      seq: this.seq,
      ts: new Date().toISOString(),
      epoch: params.epoch,
      reason: params.reason,
      tokenDigests: [...params.tokenDigests],
    });
    this.writeSnapshot();
  }

  recordRunStarted(rootDir: string): void {
    const gitHead = tryReadGitHead(rootDir);
    this.seq += 1;
    this.appendEvent({
      type: "run_started",
      seq: this.seq,
      ts: new Date().toISOString(),
      runId: this.runId,
      rootDir: path.resolve(rootDir),
      ...(gitHead !== undefined ? { gitHead } : {}),
    });
    this.writeSnapshot();
  }

  /**
   * Writes `tool_intent` durably BEFORE executing a tool, and captures
   * pre-mutation file hashes for any declared target paths.
   */
  recordToolIntent(params: {
    turn: number;
    epoch?: number;
    approvalTokenDigest?: string;
    callId: string;
    toolName: string;
    argsSummary: string;
    hasSideEffects: boolean;
    targetPaths?: readonly string[];
    rootDir: string;
  }): Map<string, string> {
    const beforeHashes = new Map<string, string>();
    const normalizedTargets: string[] = [];
    for (const raw of params.targetPaths ?? []) {
      const rel = normalizeRelPosix(params.rootDir, raw);
      if (rel) {
        normalizedTargets.push(rel);
        beforeHashes.set(rel, hashWorkspaceFileSync(params.rootDir, rel));
      }
    }

    this.seq += 1;
    const argsSummary = params.argsSummary.slice(0, 400);
    this.appendEvent({
      type: "tool_intent",
      seq: this.seq,
      ts: new Date().toISOString(),
      turn: params.turn,
      ...(params.epoch !== undefined ? { epoch: params.epoch } : {}),
      ...(params.approvalTokenDigest !== undefined
        ? { approvalTokenDigest: params.approvalTokenDigest }
        : {}),
      callId: params.callId,
      toolName: params.toolName,
      argsSummary,
      hasSideEffects: params.hasSideEffects,
      ...(normalizedTargets.length > 0 ? { targetPaths: normalizedTargets } : {}),
    });
    this.pendingIntents.set(params.callId, {
      callId: params.callId,
      turn: params.turn,
      toolName: params.toolName,
      hasSideEffects: params.hasSideEffects,
      argsSummary,
    });
    this.writeSnapshot();
    return beforeHashes;
  }

  /**
   * Records `file_mutated` for every target whose hash changed, followed by
   * `tool_result` durably AFTER the tool finishes.
   */
  recordToolResult(params: {
    turn: number;
    epoch?: number;
    callId: string;
    toolName: string;
    ok: boolean;
    outputSummary: string;
    durationMs: number;
    beforeHashes?: ReadonlyMap<string, string>;
    rootDir: string;
  }): void {
    if (params.beforeHashes) {
      for (const [rel, beforeHash] of params.beforeHashes) {
        const afterHash = hashWorkspaceFileSync(params.rootDir, rel);
        if (afterHash !== beforeHash) {
          this.seq += 1;
          this.appendEvent({
            type: "file_mutated",
            seq: this.seq,
            ts: new Date().toISOString(),
            turn: params.turn,
            callId: params.callId,
            path: rel,
            beforeHash,
            afterHash,
          });
          this.mutatedFileHashes[rel] = afterHash;
        }
      }
    }

    const summary = params.outputSummary.slice(0, 400);
    this.seq += 1;
    this.appendEvent({
      type: "tool_result",
      seq: this.seq,
      ts: new Date().toISOString(),
      turn: params.turn,
      ...(params.epoch !== undefined ? { epoch: params.epoch } : {}),
      callId: params.callId,
      toolName: params.toolName,
      ok: params.ok,
      outputSummary: summary,
      durationMs: params.durationMs,
    });
    this.pendingIntents.delete(params.callId);
    this.lastConfirmedTool = {
      callId: params.callId,
      turn: params.turn,
      toolName: params.toolName,
      ok: params.ok,
      outputSummary: summary,
    };
    this.writeSnapshot();
  }

  recordVerificationFrozen(params: {
    turn: number;
    revision: number;
    specHash: string;
    command: string;
    targets: readonly string[];
  }): void {
    this.seq += 1;
    const targets = [...params.targets];
    this.appendEvent({
      type: "verification_frozen",
      seq: this.seq,
      ts: new Date().toISOString(),
      turn: params.turn,
      revision: params.revision,
      specHash: params.specHash,
      command: params.command,
      targets,
    });
    this.frozenSpec = {
      revision: params.revision,
      specHash: params.specHash,
      command: params.command,
      targets,
    };
    this.writeSnapshot();
  }

  recordVerificationPassed(params: {
    turn: number;
    revision: number;
    specHash: string;
    command: string;
    targetHashes: Readonly<Record<string, string>>;
  }): void {
    this.seq += 1;
    const targetHashes = { ...params.targetHashes };
    this.appendEvent({
      type: "verification_passed",
      seq: this.seq,
      ts: new Date().toISOString(),
      turn: params.turn,
      revision: params.revision,
      specHash: params.specHash,
      command: params.command,
      targetHashes,
    });
    this.lastVerificationPass = {
      revision: params.revision,
      specHash: params.specHash,
      command: params.command,
      targetHashes,
    };
    this.writeSnapshot();
  }

  recordRunCompleted(params: {
    endReason: string;
    totalTurns: number;
    error?: string;
  }): void {
    this.seq += 1;
    this.completed = true;
    this.endReason = params.endReason;
    this.appendEvent({
      type: "run_completed",
      seq: this.seq,
      ts: new Date().toISOString(),
      endReason: params.endReason,
      totalTurns: params.totalTurns,
      ...(params.error !== undefined ? { error: params.error.slice(0, 400) } : {}),
    });
    this.writeSnapshot();
  }
}

/**
 * Reads a crash-tolerant JSONL journal. A half-written trailing line from a
 * sudden crash is counted in `truncatedTailLines` and ignored rather than
 * breaking recovery of all earlier durable records.
 */
export function readRunJournal(journalPath: string): ParsedJournalResult {
  if (!fs.existsSync(journalPath)) {
    return { events: [], truncatedTailLines: 0, skippedCorruptLines: 0 };
  }
  const raw = fs.readFileSync(journalPath, "utf8");
  const lines = raw.split(/\r?\n/);
  // Trim trailing empty element after final newline.
  while (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }

  const events: RunJournalEvent[] = [];
  let truncatedTailLines = 0;
  let skippedCorruptLines = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!.trim();
    if (!line) continue;
    const isLast = i === lines.length - 1;
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      if (isLast) {
        truncatedTailLines += 1;
      } else {
        skippedCorruptLines += 1;
      }
      continue;
    }
    if (
      parsed !== null &&
      typeof parsed === "object" &&
      !Array.isArray(parsed) &&
      typeof (parsed as { type?: unknown }).type === "string" &&
      VALID_EVENT_TYPES.has((parsed as { type: string }).type)
    ) {
      events.push(parsed as RunJournalEvent);
    } else {
      skippedCorruptLines += 1;
    }
  }

  return { events, truncatedTailLines, skippedCorruptLines };
}

/**
 * Inspects a journal against the live workspace on restart:
 * - Flags any `tool_intent` lacking a `tool_result` as `ambiguousTools` (never auto-re-run).
 * - Verifies all `file_mutated` paths against live disk SHA-256 hashes + git dirty list.
 * - Re-verifies `verification_passed` target hashes against live disk state.
 */
export function inspectRunJournalForRecovery(
  journalPath: string,
  rootDir: string,
): JournalRecoveryReport {
  const { events, truncatedTailLines } = readRunJournal(journalPath);

  let runId: string | null = null;
  let completed = false;
  let lastConfirmedTool: JournalRecoveryReport["lastConfirmedTool"] = null;
  const openIntents = new Map<
    string,
    {
      callId: string;
      turn: number;
      toolName: string;
      argsSummary: string;
      hasSideEffects: boolean;
      targetPaths?: string[];
    }
  >();
  const expectedFileHashes = new Map<string, string>();
  let frozenCommand: string | null = null;
  let highestEpoch = 0;
  const openTokenDigests = new Set<string>();
  const consumedTokenDigests = new Set<string>();
  const explicitlyRevokedTokenDigests = new Set<string>();
  let lastPass:
    | {
        revision: number;
        specHash: string;
        command: string;
        targetHashes: Record<string, string>;
      }
    | null = null;

  for (const ev of events) {
    switch (ev.type) {
      case "run_started":
        runId = ev.runId;
        break;
      case "epoch_advanced":
        if (Number.isSafeInteger(ev.epoch) && ev.epoch >= 0) {
          highestEpoch = Math.max(highestEpoch, ev.epoch);
        }
        break;
      case "approval_token_issued":
        if (Number.isSafeInteger(ev.epoch) && ev.epoch >= 0) {
          highestEpoch = Math.max(highestEpoch, ev.epoch);
        }
        openTokenDigests.add(ev.tokenDigest);
        break;
      case "approval_token_consumed":
        if (Number.isSafeInteger(ev.epoch) && ev.epoch >= 0) {
          highestEpoch = Math.max(highestEpoch, ev.epoch);
        }
        openTokenDigests.delete(ev.tokenDigest);
        consumedTokenDigests.add(ev.tokenDigest);
        break;
      case "approval_token_revoked":
        if (Number.isSafeInteger(ev.epoch) && ev.epoch >= 0) {
          highestEpoch = Math.max(highestEpoch, ev.epoch);
        }
        for (const d of ev.tokenDigests) {
          openTokenDigests.delete(d);
          explicitlyRevokedTokenDigests.add(d);
        }
        break;
      case "tool_intent":
        if (ev.epoch !== undefined && Number.isSafeInteger(ev.epoch) && ev.epoch >= 0) {
          highestEpoch = Math.max(highestEpoch, ev.epoch);
        }
        openIntents.set(ev.callId, {
          callId: ev.callId,
          turn: ev.turn,
          toolName: ev.toolName,
          argsSummary: ev.argsSummary,
          hasSideEffects: ev.hasSideEffects,
          ...(ev.targetPaths !== undefined ? { targetPaths: ev.targetPaths } : {}),
        });
        break;
      case "tool_result":
        if (ev.epoch !== undefined && Number.isSafeInteger(ev.epoch) && ev.epoch >= 0) {
          highestEpoch = Math.max(highestEpoch, ev.epoch);
        }
        openIntents.delete(ev.callId);
        lastConfirmedTool = {
          callId: ev.callId,
          turn: ev.turn,
          toolName: ev.toolName,
          ok: ev.ok,
          outputSummary: ev.outputSummary,
        };
        break;
      case "file_mutated":
        expectedFileHashes.set(ev.path, ev.afterHash);
        break;
      case "verification_frozen":
        frozenCommand = ev.command;
        break;
      case "verification_passed":
        frozenCommand = ev.command;
        lastPass = {
          revision: ev.revision,
          specHash: ev.specHash,
          command: ev.command,
          targetHashes: ev.targetHashes,
        };
        break;
      case "run_completed":
        completed = true;
        break;
    }
  }

  const ambiguousTools = [...openIntents.values()];

  const fileMismatches: FileHashMismatch[] = [];
  for (const [relPath, expectedHash] of expectedFileHashes) {
    const actualHash = hashWorkspaceFileSync(rootDir, relPath);
    if (actualHash !== expectedHash) {
      fileMismatches.push({ path: relPath, expectedHash, actualHash });
    }
  }

  const gitDirtyFiles = tryListGitDirtyFiles(rootDir);

  let verificationStatus: "none" | "valid" | "invalidated" = "none";
  const staleVerificationPaths: string[] = [];
  if (lastPass) {
    for (const [relPath, passHash] of Object.entries(lastPass.targetHashes)) {
      const actual = hashWorkspaceFileSync(rootDir, relPath);
      if (actual !== passHash) {
        staleVerificationPaths.push(relPath);
      }
    }
    verificationStatus =
      staleVerificationPaths.length === 0 ? "valid" : "invalidated";
  }

  const haltReasons: string[] = [];
  const hasSideEffectingAmbiguous = ambiguousTools.some((t) => t.hasSideEffects);
  if (hasSideEffectingAmbiguous) {
    haltReasons.push(
      `unconfirmed side-effecting tool(s): ${ambiguousTools
        .filter((t) => t.hasSideEffects)
        .map((t) => `${t.toolName}(${t.callId})`)
        .join(", ")} — outcome unknown, auto-re-execution prohibited`,
    );
  }
  if (fileMismatches.length > 0) {
    haltReasons.push(
      `workspace hash mismatch against journal: ${fileMismatches
        .map((m) => m.path)
        .join(", ")}`,
    );
  }
  // If an ambiguous side-effecting tool (e.g. bash) left untracked/dirty files not accounted for in expectedFileHashes:
  const unaccountedDirty = gitDirtyFiles.filter((f) => !expectedFileHashes.has(f));
  if (hasSideEffectingAmbiguous && unaccountedDirty.length > 0) {
    haltReasons.push(
      `unaccounted git diff after interrupted tool: ${unaccountedDirty.join(", ")}`,
    );
  }

  let reconciliation: JournalRecoveryReport["reconciliation"];
  if (completed && haltReasons.length === 0) {
    reconciliation = "clean_completed";
  } else if (haltReasons.length > 0) {
    reconciliation = "halt_ambiguous_or_mismatch";
  } else {
    reconciliation = "ready_to_resume";
  }

  // Merge sibling snapshot's epoch & activeTokenDigests so truncated tail lines
  // can never understate highestEpoch or drop an open token digest.
  const siblingSnapPath = journalPath.replace(/\.journal\.jsonl$/, ".snapshot.json");
  if (siblingSnapPath !== journalPath && fs.existsSync(siblingSnapPath)) {
    try {
      const snapRaw = JSON.parse(fs.readFileSync(siblingSnapPath, "utf8")) as Record<string, unknown>;
      if (snapRaw && typeof snapRaw === "object" && (runId === null || snapRaw.runId === runId)) {
        if (
          typeof snapRaw.currentEpoch === "number" &&
          Number.isSafeInteger(snapRaw.currentEpoch) &&
          snapRaw.currentEpoch >= 0
        ) {
          highestEpoch = Math.max(highestEpoch, snapRaw.currentEpoch);
        }
        if (Array.isArray(snapRaw.activeTokenDigests)) {
          for (const d of snapRaw.activeTokenDigests) {
            if (typeof d === "string" && d.length > 0 && !consumedTokenDigests.has(d)) {
              openTokenDigests.add(d);
            }
          }
        }
      }
    } catch (snapErr: unknown) {
      // Corrupt/partial snapshot is non-fatal when journal itself is readable;
      // fail-closed recovery still proceeds from journal events.
      if (snapErr instanceof Error && snapErr.message.length === 0) {
        throw snapErr;
      }
    }
  }

  // Every pre-crash unconsumed or previously revoked approval token is
  // permanently invalidated on recovery so stale approvals never revive.
  const revokedOnRecoveryTokenDigests = [
    ...new Set([...openTokenDigests, ...explicitlyRevokedTokenDigests]),
  ].sort();

  return {
    runId,
    completed,
    truncatedTailLines,
    lastConfirmedTool,
    ambiguousTools,
    fileMismatches,
    gitDirtyFiles,
    verificationStatus,
    staleVerificationPaths,
    frozenCommand,
    highestEpoch,
    nextSafeEpoch: highestEpoch + 1,
    revokedOnRecoveryTokenDigests,
    consumedTokenDigests: [...consumedTokenDigests].sort(),
    reconciliation,
    haltReasons,
  };
}

/**
 * Formats a compact deterministic recovery block for tail-context injection on
 * restart: last confirmed tool, unconfirmed/ambiguous tools (never auto-re-run),
 * and live frozen verification hash status.
 */
export function formatJournalRecoveryContext(report: JournalRecoveryReport): string {
  const lines = [
    `<journal-recovery status="${report.reconciliation}">`,
    `- last_confirmed_tool: ${
      report.lastConfirmedTool
        ? `${report.lastConfirmedTool.toolName} (turn ${report.lastConfirmedTool.turn}, ok=${report.lastConfirmedTool.ok})`
        : "none"
    }`,
    `- ambiguous_tools (DO NOT auto-re-execute without inspecting workspace): ${
      report.ambiguousTools.length > 0
        ? report.ambiguousTools
            .map(
              (t) =>
                `${t.toolName}[${t.callId}, sideEffects=${t.hasSideEffects}] ${t.argsSummary}`,
            )
            .join("; ")
        : "none"
    }`,
    `- frozen_verification: status=${report.verificationStatus}${
      report.frozenCommand ? ` command=${JSON.stringify(report.frozenCommand)}` : ""
    }${
      report.staleVerificationPaths.length > 0
        ? ` stale_files=[${report.staleVerificationPaths.join(", ")}]`
        : ""
    }`,
  ];
  if (report.fileMismatches.length > 0) {
    lines.push(
      `- hash_mismatches: ${report.fileMismatches.map((m) => m.path).join(", ")}`,
    );
  }
  if (report.haltReasons.length > 0) {
    lines.push(`- halt_reasons: ${report.haltReasons.join(" | ")}`);
  }
  lines.push("</journal-recovery>");
  return lines.join("\n");
}
