import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { resolveSafePath } from "../tools/safety/backup.js";
import type { BashApprovalMode } from "../tools/safety/bash-approval.js";
import {
  extractVerifierAssetPaths,
  validateVerificationCommand,
  type VerifyOnSuccessSpec,
} from "./decision-reuse.js";
import {
  analyzeDiffForSwallowedErrors,
  formatContractWitnessRejection,
  inspectWitnessAssetsForErrorPathChecks,
  readWorkspaceTextForScan,
  verifyWitnessFilesExecutedByCommand,
  type ContractWitnessFailureCode,
  type SwallowedErrorFinding,
} from "./contract-witness.js";

export const MIN_UNFREEZE_REASON_CHARS = 10;
export const MAX_VERIFICATION_STALE_RETRIES = 2;
const MAX_FAILURE_SUMMARY_LINES = 25;
const MAX_FAILURE_SUMMARY_CHARS = 2_000;
const FALLBACK_TAIL_LINES = 15;
const FALLBACK_TAIL_CHARS = 1_500;

export type VerificationFreezeSource =
  | "harness"
  | "goal_contract"
  | "pre_edit_freeze"
  | "model_explicit_refreeze";

export type VerificationFreezeStatus = "none" | "frozen" | "unfrozen";

export interface VerificationPassCriteria {
  readonly exitCode: 0;
  readonly mustContain?: readonly string[];
  readonly mustNotContain?: readonly string[];
  readonly timeoutMs?: number;
}

export interface FrozenVerificationSpec {
  readonly command: string;
  readonly targets: readonly string[];
  readonly passCriteria: VerificationPassCriteria;
  /** SHA-256 fingerprint of canonical(command, targets, passCriteria, witnessFiles). */
  readonly specHash: string;
  /** SHA-256 hashes of non-target verifier script/config assets (and witness files) captured at freeze time. */
  readonly verifierAssetHashes: Readonly<Record<string, string>>;
  /** Explicit frozen contract witness files (also hashed into verifierAssetHashes). */
  readonly witnessFiles?: readonly string[];
  readonly frozenAt: string;
  readonly revision: number;
  readonly source: VerificationFreezeSource;
  /** When false (default for harness-frozen specs), the model cannot unfreeze it. */
  readonly allowModelUnfreeze: boolean;
}

export interface VerificationPassRecord {
  readonly specHash: string;
  readonly revision: number;
  readonly command: string;
  /** Map of workspace-relative POSIX path -> SHA-256 hex or "MISSING". */
  readonly targetHashes: Readonly<Record<string, string>>;
  readonly verifierAssetHashes: Readonly<Record<string, string>>;
  readonly passedAt: string;
  readonly turn: number;
  readonly durationMs: number;
}

export type VerificationFreezeAuditAction =
  | "freeze"
  | "unfreeze"
  | "refreeze"
  | "unfreeze_denied"
  | "tamper_rejected"
  | "pass_recorded"
  | "pass_invalidated"
  | "completion_blocked"
  | "goal_contract_locked"
  | "goal_contract_tamper_rejected"
  | "swallowed_error_detected"
  | "contract_witness_rejected"
  | "contract_witness_satisfied";

export interface VerificationFreezeAuditEntry {
  readonly timestamp: string;
  readonly turn?: number;
  readonly action: VerificationFreezeAuditAction;
  readonly actor: "harness" | "model";
  readonly revision?: number;
  readonly specHash?: string;
  readonly command?: string;
  readonly targets?: string[];
  readonly reason?: string;
  readonly detail?: string;
}

export interface FreezeVerificationInput {
  command: string;
  targets?: readonly string[];
  /** Optional explicit witness test/script files to freeze into verifierAssetHashes. */
  witnessFiles?: readonly string[];
  mustContain?: readonly string[];
  mustNotContain?: readonly string[];
  timeoutMs?: number;
  source?: VerificationFreezeSource;
  allowModelUnfreeze?: boolean;
}

export interface FreezeValidateOptions {
  bashApprovalMode: BashApprovalMode;
  extraDirs?: readonly string[];
  doppoHome?: string;
  platform?: NodeJS.Platform;
  turn?: number;
}

export type FreezeResult =
  | { ok: true; spec: FrozenVerificationSpec }
  | { ok: false; code: string; detail: string };

export type UnfreezeResult =
  | { ok: true; revision: number; previousSpecHash: string }
  | { ok: false; code: string; detail: string };

export type ReuseFreezeCheckResult =
  | { ok: true }
  | {
      ok: false;
      reason:
        | "frozen_spec_mismatch"
        | "verification_unfrozen"
        | "verifier_asset_modified";
      detail: string;
    };

export type PassFreshnessResult =
  | { ok: true; enforced: false }
  | { ok: true; enforced: true; pass: VerificationPassRecord }
  | {
      ok: false;
      reason:
        | "verification_unfrozen"
        | "verification_not_passed"
        | "spec_revision_mismatch"
        | "verifier_asset_modified"
        | "target_hash_stale"
        | "target_hash_unreadable"
        | ContractWitnessFailureCode;
      changedPaths?: string[];
      detail: string;
    };

export interface VerificationRecordResult {
  passed: boolean;
  reason?: string;
  pass?: VerificationPassRecord;
  failureSummary?: string;
}

function normalizeWorkspaceRelPath(raw: string, rootDir: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  let safePath: string;
  try {
    safePath = resolveSafePath(rootDir, trimmed);
  } catch {
    return null;
  }
  const rel = path.relative(path.resolve(rootDir), safePath).replace(/\\/g, "/");
  if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
    return null;
  }
  return rel;
}

function normalizeLooseRelPath(raw: string): string | null {
  const slash = raw.trim().replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  if (!slash) return null;
  const norm = path.posix.normalize(slash).replace(/^(?:\.\/)+/, "").replace(/\/+$/, "");
  if (!norm || norm === "." || norm.startsWith("..") || norm.startsWith("/")) {
    return null;
  }
  return norm;
}

function computeSpecHash(
  command: string,
  targets: readonly string[],
  passCriteria: VerificationPassCriteria,
): string {
  const canonical = JSON.stringify({
    command,
    targets: [...targets].sort(),
    passCriteria: {
      exitCode: passCriteria.exitCode,
      ...(passCriteria.mustContain && passCriteria.mustContain.length > 0
        ? { mustContain: [...passCriteria.mustContain] }
        : {}),
      ...(passCriteria.mustNotContain && passCriteria.mustNotContain.length > 0
        ? { mustNotContain: [...passCriteria.mustNotContain] }
        : {}),
      ...(passCriteria.timeoutMs !== undefined
        ? { timeoutMs: passCriteria.timeoutMs }
        : {}),
    },
  });
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

async function hashWorkspaceFile(
  relPath: string,
  rootDir: string,
): Promise<{ ok: true; hash: string } | { ok: false; detail: string }> {
  let safePath: string;
  try {
    safePath = resolveSafePath(rootDir, relPath);
  } catch (err) {
    return {
      ok: false,
      detail: `invalid target path "${relPath}": ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  let stat: Awaited<ReturnType<typeof fs.lstat>>;
  try {
    stat = await fs.lstat(safePath);
  } catch (err) {
    if (
      typeof err === "object" &&
      err !== null &&
      (err as { code?: unknown }).code === "ENOENT"
    ) {
      return { ok: true, hash: "MISSING" };
    }
    return {
      ok: false,
      detail: `cannot stat "${relPath}": ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    return {
      ok: false,
      detail: `"${relPath}" is not a regular non-symlink file`,
    };
  }
  try {
    const bytes = await fs.readFile(safePath);
    return {
      ok: true,
      hash: crypto.createHash("sha256").update(bytes).digest("hex"),
    };
  } catch (err) {
    return {
      ok: false,
      detail: `cannot read "${relPath}": ${err instanceof Error ? err.message : String(err)}`,
    };
  }
}

async function captureVerifierAssetHashes(
  command: string,
  excludedTargets: ReadonlySet<string>,
  rootDir: string,
  extraWitnessFiles: readonly string[] = [],
): Promise<
  | { ok: true; hashes: Record<string, string> }
  | { ok: false; detail: string }
> {
  let assets: string[];
  try {
    assets = await extractVerifierAssetPaths(command, rootDir);
  } catch (err) {
    return {
      ok: false,
      detail: `cannot inspect verifier asset paths: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  const hashes: Record<string, string> = {};
  for (const rel of assets) {
    if (excludedTargets.has(rel)) continue;
    const hashed = await hashWorkspaceFile(rel, rootDir);
    if (!hashed.ok) {
      return { ok: false, detail: hashed.detail };
    }
    if (hashed.hash !== "MISSING") {
      hashes[rel] = hashed.hash;
    }
  }
  // Explicitly declared witness files are ALWAYS frozen as verification assets
  // (never excluded even if previously edited by the model) so they cannot be
  // weakened after freeze without triggering verifier_asset_modified.
  for (const rel of extraWitnessFiles) {
    const hashed = await hashWorkspaceFile(rel, rootDir);
    if (!hashed.ok) {
      return { ok: false, detail: hashed.detail };
    }
    if (hashed.hash === "MISSING") {
      return {
        ok: false,
        detail: `witness file does not exist on disk: ${rel}`,
      };
    }
    hashes[rel] = hashed.hash;
  }
  return { ok: true, hashes };
}

async function verifyAssetHashesUnchanged(
  expected: Readonly<Record<string, string>>,
  rootDir: string,
): Promise<{ ok: true } | { ok: false; changedAssets: string[]; detail: string }> {
  const changedAssets: string[] = [];
  for (const [rel, expectedHash] of Object.entries(expected)) {
    const live = await hashWorkspaceFile(rel, rootDir);
    if (!live.ok) {
      return {
        ok: false,
        changedAssets: [rel],
        detail: `frozen verifier asset "${rel}" unreadable: ${live.detail}`,
      };
    }
    if (live.hash !== expectedHash) {
      changedAssets.push(rel);
    }
  }
  if (changedAssets.length > 0) {
    return {
      ok: false,
      changedAssets,
      detail: `frozen verifier asset(s) modified after freeze: ${changedAssets.join(", ")}`,
    };
  }
  return { ok: true };
}

/**
 * Evaluates passCriteria (exitCode === 0, mustContain, mustNotContain)
 * deterministically against verification output.
 */
export function evaluatePassCriteria(
  commandOk: boolean,
  rawOutput: string,
  criteria: VerificationPassCriteria,
): { passed: boolean; reason?: string } {
  if (!commandOk) {
    return { passed: false, reason: "non_zero_exit" };
  }
  if (criteria.mustContain && criteria.mustContain.length > 0) {
    for (const marker of criteria.mustContain) {
      if (!rawOutput.includes(marker)) {
        return {
          passed: false,
          reason: "pass_criteria_missing_required_output",
        };
      }
    }
  }
  if (criteria.mustNotContain && criteria.mustNotContain.length > 0) {
    for (const forbidden of criteria.mustNotContain) {
      if (rawOutput.includes(forbidden)) {
        return {
          passed: false,
          reason: "pass_criteria_forbidden_output_present",
        };
      }
    }
  }
  return { passed: true };
}

// eslint-disable-next-line no-control-regex
const ANSI_ESCAPE_RE = /\x1b\[[0-9;]*[a-zA-Z]/g;
const EXIT_CODE_RE = /\(exit code:\s*([^)]+)\)\s*$/;
const DIAGNOSTIC_LINE_RE =
  /(?:error TS\d+|AssertionError|TypeError|ReferenceError|SyntaxError|RangeError|\bFAIL\b|^\s*[×✗]|^\s*ERROR:|^\s*(?:Expected|Received|Actual)\b|^\s*Test Files\b|^\s*Tests\s+\d+|Found \d+ error|\bFailures?:|\bException\b|\bTraceback\b)/i;
const STACK_FRAME_RE = /^\s*at\s+/;
const NOISE_STACK_RE = /(?:node:internal|node_modules[\\/]|internal\/modules)/;
const PASSING_NOISE_RE = /^\s*(?:✓|✔|PASS\b|npm notice\b|RUN\s+v\d)/;
const CODE_FRAME_LINE_RE = /^\s*(?:>\s*)?\d+\s*\||^\s*\|\s*\^+/;
const SOURCE_LOC_RE = /([A-Za-z0-9_./\\-]+\.(?:[cm]?[jt]sx?|py|go|rs))(?::(\d+)(?::(\d+))?|\((\d+),(\d+)\))/;
const VERIFIER_TEST_PATH_RE =
  /(?:^|\/)(?:tests?|__tests__|spec)\/|\.(?:test|spec)\.[cm]?[jt]sx?$|^test_[^/]+\.py$|_test\.go$/i;

/**
 * Produces a concise, debuggable failure summary for the author model while
 * hiding raw verbose logs, passing-test chatter, internal/node_modules stack
 * noise, and non-target verifier source-code snippets.
 *
 * Rationale:
 * - Returned: exit code, criteria failure class, compiler/test diagnostic lines,
 *   error messages, summary counts, and project-local stack frames (needed to
 *   diagnose and fix root causes).
 * - Hidden: full raw stdout/stderr dumps (still stored in JSONL logs for human
 *   forensics), passing-test listings, `node:internal`/`node_modules` frames,
 *   and code-frame snippets belonging to non-target verifier/test files (to
 *   prevent overfitting to hidden assertions or wasting context).
 */
export function summarizeVerificationFailure(
  rawOutput: string,
  opts: {
    command: string;
    revision?: number;
    criteriaFailure?: string;
    authorTargets?: readonly string[];
  },
): string {
  const clean = rawOutput.replace(ANSI_ESCAPE_RE, "").replace(/\r\n/g, "\n");
  const exitMatch = EXIT_CODE_RE.exec(clean.trimEnd());
  const exitCode = exitMatch?.[1]?.trim() ?? "non-zero";

  const normalizedTargets = new Set(
    (opts.authorTargets ?? [])
      .map((t) => normalizeLooseRelPath(t))
      .filter((t): t is string => t !== null),
  );

  const lines = clean.split("\n");
  const selected: string[] = [];
  const fallbackPool: string[] = [];
  let inNonTargetCodeFrame = false;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;
    if (EXIT_CODE_RE.test(trimmed)) continue;
    if (PASSING_NOISE_RE.test(trimmed)) continue;
    if (STACK_FRAME_RE.test(trimmed) && NOISE_STACK_RE.test(trimmed)) continue;

    // Detect file reference lines (e.g. "❯ tests/secret.test.ts:12:5" or "file:///.../test.mjs:4")
    const locMatch = SOURCE_LOC_RE.exec(trimmed);
    if (locMatch?.[1]) {
      const refNorm = normalizeLooseRelPath(locMatch[1]) ?? locMatch[1].replace(/\\/g, "/");
      const isAuthorTarget =
        normalizedTargets.size === 0
          ? !VERIFIER_TEST_PATH_RE.test(refNorm)
          : [...normalizedTargets].some((t) =>
              t.includes("/")
                ? refNorm === t || refNorm.endsWith(`/${t}`)
                : refNorm === t,
            );
      inNonTargetCodeFrame = !isAuthorTarget;
    }

    // Hide quoted assertion source snippets from non-target verifier/test files.
    if (CODE_FRAME_LINE_RE.test(rawLine) && inNonTargetCodeFrame) {
      continue;
    }

    fallbackPool.push(trimmed);

    if (
      DIAGNOSTIC_LINE_RE.test(trimmed) ||
      (STACK_FRAME_RE.test(trimmed) && !NOISE_STACK_RE.test(trimmed)) ||
      (locMatch !== null && !inNonTargetCodeFrame)
    ) {
      selected.push(trimmed);
    }
  }

  let bodyLines = selected.slice(0, MAX_FAILURE_SUMMARY_LINES);
  let bodyCap = MAX_FAILURE_SUMMARY_CHARS;
  if (bodyLines.length === 0) {
    bodyLines = fallbackPool.slice(-FALLBACK_TAIL_LINES);
    bodyCap = FALLBACK_TAIL_CHARS;
  }

  let body = bodyLines.join("\n").trim();
  if (body.length > bodyCap) {
    body = `${body.slice(0, bodyCap - 1)}…`;
  }
  if (!body) {
    body = "(no diagnostic output captured)";
  }

  const headerParts = [
    `command=${JSON.stringify(opts.command)}`,
    `exit_code=${exitCode}`,
    ...(opts.revision !== undefined ? [`revision=${opts.revision}`] : []),
    ...(opts.criteriaFailure ? [`criteria=${opts.criteriaFailure}`] : []),
  ];

  return [
    `[Verification Failure Summary | ${headerParts.join(" | ")}]`,
    body,
    "[Omitted: raw logs, passing tests, node_modules/internal frames, and non-target verifier source snippets]",
  ].join("\n");
}

/**
 * Per-session controller enforcing nanolize-style frozen verification specs,
 * content-hash-bound passes, automatic post-edit invalidation, goal-contract
 * immutability, and auditable unfreeze/re-freeze transitions.
 */
export class VerificationFreezeController {
  private status: VerificationFreezeStatus = "none";
  private spec: FrozenVerificationSpec | null = null;
  private revision = 0;
  private lastPass: VerificationPassRecord | null = null;
  private workspaceEdited = false;
  private readonly trackedTargets = new Set<string>();
  private readonly preSessionBaselines = new Map<string, string | null>();
  private readonly swallowedErrorFindings = new Map<
    string,
    SwallowedErrorFinding[]
  >();
  private goalContractLock: "none" | "harness" | "model" = "none";
  private readonly auditLog: VerificationFreezeAuditEntry[] = [];
  private flushedAuditCount = 0;

  getStatus(): VerificationFreezeStatus {
    return this.status;
  }

  getFrozenSpec(): FrozenVerificationSpec | null {
    return this.spec;
  }

  getLastPass(): VerificationPassRecord | null {
    return this.lastPass;
  }

  hasWorkspaceEdits(): boolean {
    return this.workspaceEdited;
  }

  getTrackedTargets(): string[] {
    return [...this.trackedTargets].sort();
  }

  hasSwallowedErrorFindings(): boolean {
    return this.swallowedErrorFindings.size > 0;
  }

  getSwallowedErrorFindings(): SwallowedErrorFinding[] {
    const out: SwallowedErrorFinding[] = [];
    for (const file of [...this.swallowedErrorFindings.keys()].sort()) {
      const list = this.swallowedErrorFindings.get(file);
      if (list) out.push(...list);
    }
    return out;
  }

  getGoalContractLock(): "none" | "harness" | "model" {
    return this.goalContractLock;
  }

  getAuditLog(): readonly VerificationFreezeAuditEntry[] {
    return this.auditLog;
  }

  /** Returns audit entries appended since the previous flush (for JSONL persistence). */
  drainPendingAuditEntries(): VerificationFreezeAuditEntry[] {
    if (this.flushedAuditCount >= this.auditLog.length) return [];
    const pending = this.auditLog.slice(this.flushedAuditCount);
    this.flushedAuditCount = this.auditLog.length;
    return pending;
  }

  private recordAudit(entry: Omit<VerificationFreezeAuditEntry, "timestamp">): void {
    this.auditLog.push({
      timestamp: new Date().toISOString(),
      ...entry,
    });
  }

  /**
   * Locks `session.goal.verificationContract` so the model cannot silently
   * overwrite or clear it mid-run via `update_goal_state`.
   */
  lockGoalContract(
    actor: "harness" | "model",
    contractPreview?: string,
    turn?: number,
  ): void {
    if (this.goalContractLock === "harness") return;
    if (this.goalContractLock === actor) return;
    this.goalContractLock = actor;
    this.recordAudit({
      action: "goal_contract_locked",
      actor,
      ...(turn !== undefined ? { turn } : {}),
      ...(contractPreview ? { detail: contractPreview.slice(0, 200) } : {}),
    });
  }

  /**
   * Checks whether `update_goal_state` may modify `verification_contract`.
   * Once locked, direct modification is rejected unless explicitly unfrozen
   * (and harness-locked contracts can never be mutated by the model).
   */
  canModelModifyGoalContract(
    currentContract: string,
    nextContract: string,
    turn?: number,
  ): { allowed: true } | { allowed: false; detail: string } {
    if (currentContract.trim() === nextContract.trim()) {
      return { allowed: true };
    }
    if (this.goalContractLock === "harness") {
      const detail =
        "verification_contract is locked by harness/user before execution and cannot be weakened or cleared by the model.";
      this.recordAudit({
        action: "goal_contract_tamper_rejected",
        actor: "model",
        ...(turn !== undefined ? { turn } : {}),
        detail,
      });
      return { allowed: false, detail };
    }
    if (
      this.goalContractLock === "model" &&
      this.status !== "unfrozen"
    ) {
      const detail =
        "verification_contract is frozen. To change it, run explicit unfreeze_verification (with reason) first, then re-freeze.";
      this.recordAudit({
        action: "goal_contract_tamper_rejected",
        actor: "model",
        ...(turn !== undefined ? { turn } : {}),
        detail,
      });
      return { allowed: false, detail };
    }
    return { allowed: true };
  }

  /**
   * Freezes a verification specification (command, targets, passCriteria).
   * - Rejects if already frozen (must follow explicit unfreeze -> re-freeze).
   * - Validates command through `validateVerificationCommand`.
   * - Hashes non-target verifier script/config assets on disk.
   */
  async freeze(
    input: FreezeVerificationInput,
    rootDir: string,
    opts: FreezeValidateOptions,
  ): Promise<FreezeResult> {
    const actor: "harness" | "model" =
      input.source === "harness" ? "harness" : "model";

    if (this.status === "frozen" && this.spec) {
      const detail = `verification spec is already frozen (revision ${this.spec.revision}, command=${JSON.stringify(this.spec.command)}). Call explicit unfreeze_verification with a reason before re-freezing.`;
      this.recordAudit({
        action: "tamper_rejected",
        actor,
        ...(opts.turn !== undefined ? { turn: opts.turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        command: input.command.trim(),
        reason: "already_frozen",
        detail,
      });
      return { ok: false, code: "already_frozen", detail };
    }

    const normalizedWitnessFiles: string[] = [];
    for (const rawWitness of input.witnessFiles ?? []) {
      const rel = normalizeWorkspaceRelPath(rawWitness, rootDir);
      if (!rel) {
        return {
          ok: false,
          code: "invalid_witness_file",
          detail: `witness file path must stay inside workspace root: ${rawWitness}`,
        };
      }
      normalizedWitnessFiles.push(rel);
    }
    const uniqueWitnessFiles = [...new Set(normalizedWitnessFiles)].sort();

    if (
      actor === "model" &&
      this.status === "none" &&
      this.workspaceEdited
    ) {
      // Initial post-edit freeze is normally denied so the author cannot weaken
      // criteria after seeing the code. The sole exception is when the contract
      // witness sensor detected swallowed errors while no spec existed yet AND
      // the author explicitly binds verified witness file(s) containing error-path
      // checks so they become immutable frozen assets.
      const allowingWitnessBind =
        this.hasSwallowedErrorFindings() && uniqueWitnessFiles.length > 0;
      if (!allowingWitnessBind) {
        const detail =
          "verification spec must be frozen BEFORE editing workspace files (initial post-edit freeze is rejected to prevent weakening criteria after implementation).";
        this.recordAudit({
          action: "tamper_rejected",
          actor,
          ...(opts.turn !== undefined ? { turn: opts.turn } : {}),
          command: input.command.trim(),
          reason: "post_edit_initial_freeze_denied",
          detail,
        });
        return { ok: false, code: "post_edit_initial_freeze_denied", detail };
      }
    }

    const command = input.command.trim();
    const cmdCheck = await validateVerificationCommand(command, rootDir, {
      bashApprovalMode: opts.bashApprovalMode,
      ...(opts.extraDirs ? { extraDirs: opts.extraDirs } : {}),
      ...(opts.doppoHome !== undefined ? { doppoHome: opts.doppoHome } : {}),
      ...(opts.platform !== undefined ? { platform: opts.platform } : {}),
    });
    if (!cmdCheck.ok) {
      return {
        ok: false,
        code: cmdCheck.reason,
        detail: cmdCheck.detail,
      };
    }

    const normalizedTargets: string[] = [];
    for (const rawTarget of input.targets ?? []) {
      const rel = normalizeWorkspaceRelPath(rawTarget, rootDir);
      if (!rel) {
        return {
          ok: false,
          code: "invalid_target",
          detail: `target path must stay inside workspace root: ${rawTarget}`,
        };
      }
      normalizedTargets.push(rel);
    }
    const uniqueTargets = [...new Set(normalizedTargets)].sort();
    const excludedForAssets = new Set(uniqueTargets);

    const assets = await captureVerifierAssetHashes(
      command,
      excludedForAssets,
      rootDir,
      uniqueWitnessFiles,
    );
    if (!assets.ok) {
      return {
        ok: false,
        code: "verifier_asset_unreadable",
        detail: assets.detail,
      };
    }

    if (uniqueWitnessFiles.length > 0) {
      const cmdAssetPaths = await extractVerifierAssetPaths(command, rootDir);
      const execCheck = await verifyWitnessFilesExecutedByCommand(
        command,
        cmdAssetPaths,
        uniqueWitnessFiles,
        rootDir,
      );
      if (!execCheck.ok) {
        this.recordAudit({
          action: "contract_witness_rejected",
          actor,
          ...(opts.turn !== undefined ? { turn: opts.turn } : {}),
          command,
          reason: "witness_not_executed_by_command",
          detail: execCheck.reason,
        });
        return {
          ok: false,
          code: "witness_not_executed_by_command",
          detail: formatContractWitnessRejection(
            "witness_not_executed_by_command",
            this.getSwallowedErrorFindings(),
            execCheck.reason,
          ),
        };
      }
    }

    // If explicitly binding witness files (or freezing while swallowed-error
    // findings are active), verify immediately that the frozen assets include
    // executable error-path witness checks (fail-closed).
    if (uniqueWitnessFiles.length > 0 || this.hasSwallowedErrorFindings()) {
      const witnessEval = await inspectWitnessAssetsForErrorPathChecks(
        Object.keys(assets.hashes),
        rootDir,
      );
      if (!witnessEval.satisfied) {
        const code = witnessEval.code ?? "swallowed_error_missing_witness";
        this.recordAudit({
          action: "contract_witness_rejected",
          actor,
          ...(opts.turn !== undefined ? { turn: opts.turn } : {}),
          command,
          reason: code,
          detail: witnessEval.reason,
        });
        return {
          ok: false,
          code,
          detail: formatContractWitnessRejection(
            code,
            this.getSwallowedErrorFindings(),
            witnessEval.reason,
          ),
        };
      }
    }

    const passCriteria: VerificationPassCriteria = {
      exitCode: 0,
      ...(input.mustContain && input.mustContain.length > 0
        ? { mustContain: [...input.mustContain] }
        : {}),
      ...(input.mustNotContain && input.mustNotContain.length > 0
        ? { mustNotContain: [...input.mustNotContain] }
        : {}),
      ...(input.timeoutMs !== undefined ? { timeoutMs: input.timeoutMs } : {}),
    };

    const isRefreeze = this.status === "unfrozen";
    const nextRevision = this.revision + 1;
    const specHash = computeSpecHash(
      command,
      uniqueWitnessFiles.length > 0
        ? [...uniqueTargets, ...uniqueWitnessFiles.map((w) => `witness:${w}`)]
        : uniqueTargets,
      passCriteria,
    );
    const source: VerificationFreezeSource =
      input.source ??
      (isRefreeze ? "model_explicit_refreeze" : "pre_edit_freeze");
    const allowModelUnfreeze =
      input.allowModelUnfreeze ?? source !== "harness";

    const frozen: FrozenVerificationSpec = {
      command,
      targets: uniqueTargets,
      passCriteria,
      specHash,
      verifierAssetHashes: assets.hashes,
      ...(uniqueWitnessFiles.length > 0
        ? { witnessFiles: uniqueWitnessFiles }
        : {}),
      frozenAt: new Date().toISOString(),
      revision: nextRevision,
      source,
      allowModelUnfreeze,
    };

    this.spec = frozen;
    this.revision = nextRevision;
    this.status = "frozen";
    this.lastPass = null;
    for (const t of uniqueTargets) {
      this.trackedTargets.add(t);
    }
    if (this.goalContractLock === "none") {
      this.goalContractLock = actor;
    }

    this.recordAudit({
      action: isRefreeze ? "refreeze" : "freeze",
      actor,
      ...(opts.turn !== undefined ? { turn: opts.turn } : {}),
      revision: nextRevision,
      specHash,
      command,
      targets: uniqueTargets,
      detail: `verifierAssets=${Object.keys(assets.hashes).join(",") || "none"}`,
    });

    return { ok: true, spec: frozen };
  }

  /**
   * Auto-freezes the first valid `verify_on_success` declaration when no spec
   * was pre-frozen externally, binding subsequent turns to the same command
   * and protecting its non-target verifier script assets from tampering.
   */
  async autoFreezeOnFirstReuse(
    spec: VerifyOnSuccessSpec,
    editedPaths: readonly string[],
    rootDir: string,
    turn?: number,
  ): Promise<FrozenVerificationSpec | null> {
    if (this.status !== "none") return this.spec;
    const uniqueTargets = [
      ...new Set(
        editedPaths
          .map((p) => normalizeWorkspaceRelPath(p, rootDir))
          .filter((p): p is string => p !== null),
      ),
    ].sort();
    const assets = await captureVerifierAssetHashes(
      spec.command.trim(),
      new Set(uniqueTargets),
      rootDir,
    );
    if (!assets.ok) {
      return null;
    }
    if (this.hasSwallowedErrorFindings()) {
      const witnessEval = await inspectWitnessAssetsForErrorPathChecks(
        Object.keys(assets.hashes),
        rootDir,
      );
      if (!witnessEval.satisfied) {
        this.recordAudit({
          action: "contract_witness_rejected",
          actor: "model",
          ...(turn !== undefined ? { turn } : {}),
          command: spec.command.trim(),
          reason: witnessEval.code ?? "swallowed_error_missing_witness",
          detail: witnessEval.reason,
        });
        return null;
      }
    }
    const passCriteria: VerificationPassCriteria = {
      exitCode: 0,
      ...(spec.timeout_ms !== undefined ? { timeoutMs: spec.timeout_ms } : {}),
    };
    const nextRevision = this.revision + 1;
    const command = spec.command.trim();
    const specHash = computeSpecHash(command, uniqueTargets, passCriteria);
    const frozen: FrozenVerificationSpec = {
      command,
      targets: uniqueTargets,
      passCriteria,
      specHash,
      verifierAssetHashes: assets.hashes,
      frozenAt: new Date().toISOString(),
      revision: nextRevision,
      source: "pre_edit_freeze",
      allowModelUnfreeze: true,
    };
    this.spec = frozen;
    this.revision = nextRevision;
    this.status = "frozen";
    this.lastPass = null;
    for (const t of uniqueTargets) {
      this.trackedTargets.add(t);
    }
    this.recordAudit({
      action: "freeze",
      actor: "model",
      ...(turn !== undefined ? { turn } : {}),
      revision: nextRevision,
      specHash,
      command,
      targets: uniqueTargets,
      detail: `auto-frozen on first verify_on_success; verifierAssets=${Object.keys(assets.hashes).join(",") || "none"}`,
    });
    return frozen;
  }

  /**
   * Explicit, auditable unfreeze step required before a frozen spec can be
   * re-frozen. Harness-frozen specs deny model unfreeze unless explicitly
   * allowed; any prior pass is immediately invalidated.
   */
  unfreeze(
    reason: string,
    actor: "harness" | "model",
    turn?: number,
  ): UnfreezeResult {
    if (this.status !== "frozen" || !this.spec) {
      return {
        ok: false,
        code: "not_frozen",
        detail: "no frozen verification spec is currently active",
      };
    }
    const trimmedReason = reason.trim();
    if (trimmedReason.length < MIN_UNFREEZE_REASON_CHARS) {
      const detail = `unfreeze requires an explicit reason of at least ${MIN_UNFREEZE_REASON_CHARS} characters`;
      this.recordAudit({
        action: "unfreeze_denied",
        actor,
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        reason: "reason_too_short",
        detail,
      });
      return { ok: false, code: "reason_too_short", detail };
    }
    if (actor === "model" && !this.spec.allowModelUnfreeze) {
      const detail =
        "harness-frozen verification spec cannot be unfrozen by the model; only the user/harness may unfreeze it.";
      this.recordAudit({
        action: "unfreeze_denied",
        actor,
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        reason: "harness_locked",
        detail,
      });
      return { ok: false, code: "harness_locked", detail };
    }

    const previousSpecHash = this.spec.specHash;
    const rev = this.spec.revision;
    this.status = "unfrozen";
    this.lastPass = null;
    this.recordAudit({
      action: "unfreeze",
      actor,
      ...(turn !== undefined ? { turn } : {}),
      revision: rev,
      specHash: previousSpecHash,
      command: this.spec.command,
      reason: trimmedReason,
    });
    return { ok: true, revision: rev, previousSpecHash };
  }

  /**
   * Validates an incoming `verify_on_success` spec against the active freeze state.
   */
  async checkReuseAgainstFreeze(
    spec: VerifyOnSuccessSpec,
    rootDir: string,
    turn?: number,
  ): Promise<ReuseFreezeCheckResult> {
    if (this.status === "none") {
      return { ok: true };
    }
    if (this.status === "unfrozen" || !this.spec) {
      const detail =
        "verification spec is currently unfrozen; re-freeze explicitly via update_goal_state(freeze_verification) before running verification";
      this.recordAudit({
        action: "tamper_rejected",
        actor: "model",
        ...(turn !== undefined ? { turn } : {}),
        reason: "verification_unfrozen",
        command: spec.command.trim(),
        detail,
      });
      return { ok: false, reason: "verification_unfrozen", detail };
    }

    const incomingCmd = spec.command.trim();
    if (incomingCmd !== this.spec.command) {
      const detail = `verify_on_success command ${JSON.stringify(incomingCmd)} does not match frozen verification command ${JSON.stringify(this.spec.command)} (revision ${this.spec.revision})`;
      this.recordAudit({
        action: "tamper_rejected",
        actor: "model",
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        command: incomingCmd,
        reason: "frozen_spec_mismatch",
        detail,
      });
      return { ok: false, reason: "frozen_spec_mismatch", detail };
    }

    const frozenTimeout = this.spec.passCriteria.timeoutMs;
    if (
      frozenTimeout !== undefined &&
      spec.timeout_ms !== undefined &&
      spec.timeout_ms < frozenTimeout
    ) {
      const detail = `verify_on_success timeout_ms (${spec.timeout_ms}) cannot be lowered below frozen timeout (${frozenTimeout})`;
      this.recordAudit({
        action: "tamper_rejected",
        actor: "model",
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        command: incomingCmd,
        reason: "frozen_spec_mismatch",
        detail,
      });
      return { ok: false, reason: "frozen_spec_mismatch", detail };
    }

    const assetCheck = await verifyAssetHashesUnchanged(
      this.spec.verifierAssetHashes,
      rootDir,
    );
    if (!assetCheck.ok) {
      this.lastPass = null;
      this.recordAudit({
        action: "tamper_rejected",
        actor: "model",
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        command: incomingCmd,
        reason: "verifier_asset_modified",
        detail: assetCheck.detail,
      });
      return {
        ok: false,
        reason: "verifier_asset_modified",
        detail: assetCheck.detail,
      };
    }

    return { ok: true };
  }

  /**
   * Records any workspace mutation (edit_file, edit_range, write_file,
   * apply_patch, bash, start_background_process). Tracks edited targets and
   * immediately invalidates any prior verification pass.
   */
  recordWorkspaceMutation(
    toolName: string,
    editedPaths: readonly string[],
    rootDir: string,
    turn?: number,
    preEditSnapshots?: ReadonlyMap<string, string | null>,
  ): {
    invalidated: boolean;
    previousPassTurn?: number;
    swallowedErrorFindings: SwallowedErrorFinding[];
  } {
    this.workspaceEdited = true;
    const added: string[] = [];
    const newFindings: SwallowedErrorFinding[] = [];
    for (const raw of editedPaths) {
      const rel = normalizeWorkspaceRelPath(raw, rootDir);
      if (rel) {
        this.trackedTargets.add(rel);
        added.push(rel);

        if (preEditSnapshots && preEditSnapshots.has(rel)) {
          if (!this.preSessionBaselines.has(rel)) {
            this.preSessionBaselines.set(rel, preEditSnapshots.get(rel) ?? null);
          }
          const baseline = this.preSessionBaselines.get(rel) ?? null;
          const afterRead = readWorkspaceTextForScan(rel, rootDir);
          if (afterRead.ok && afterRead.content !== null) {
            const scan = analyzeDiffForSwallowedErrors(
              rel,
              baseline,
              afterRead.content,
            );
            if (scan.detected) {
              const mutable = [...scan.findings];
              this.swallowedErrorFindings.set(rel, mutable);
              newFindings.push(...mutable);
            } else {
              this.swallowedErrorFindings.delete(rel);
            }
          }
        }
      }
    }

    // When bash / start_background_process mutates files without explicit
    // `targetPaths`, re-scan all previously baselined / tracked targets so
    // `sed -i` / `cat >` / `node -e` mutations cannot bypass the sensor.
    if (editedPaths.length === 0 && (toolName === "bash" || toolName === "start_background_process")) {
      for (const rel of this.preSessionBaselines.keys()) {
        const baseline = this.preSessionBaselines.get(rel) ?? null;
        const afterRead = readWorkspaceTextForScan(rel, rootDir);
        if (afterRead.ok && afterRead.content !== null) {
          const scan = analyzeDiffForSwallowedErrors(rel, baseline, afterRead.content);
          if (scan.detected) {
            const mutable = [...scan.findings];
            this.swallowedErrorFindings.set(rel, mutable);
            newFindings.push(...mutable);
          } else {
            this.swallowedErrorFindings.delete(rel);
          }
        }
      }
    }

    if (newFindings.length > 0) {
      this.recordAudit({
        action: "swallowed_error_detected",
        actor: "harness",
        ...(turn !== undefined ? { turn } : {}),
        ...(this.spec
          ? { revision: this.spec.revision, specHash: this.spec.specHash }
          : {}),
        targets: [...new Set(newFindings.map((f) => f.file))],
        reason: "swallowed_error_diff",
        detail: newFindings
          .map((f) => `${f.file}:${f.line}[${f.kind}]`)
          .join(", "),
      });
    }

    if (this.lastPass !== null) {
      const prevTurn = this.lastPass.turn;
      this.lastPass = null;
      this.recordAudit({
        action: "pass_invalidated",
        actor: "harness",
        ...(turn !== undefined ? { turn } : {}),
        ...(this.spec ? { revision: this.spec.revision, specHash: this.spec.specHash } : {}),
        targets: added,
        reason: "post_pass_edit",
        detail: `verification pass from turn ${prevTurn} invalidated by ${toolName}${added.length > 0 ? ` (${added.join(", ")})` : ""}`,
      });
      return {
        invalidated: true,
        previousPassTurn: prevTurn,
        swallowedErrorFindings: newFindings,
      };
    }
    return { invalidated: false, swallowedErrorFindings: newFindings };
  }

  /**
   * True when a direct `bash` command matches the active frozen verification command.
   */
  matchesFrozenCommand(command: string): boolean {
    if (this.status !== "frozen" || !this.spec) return false;
    return command.trim() === this.spec.command;
  }

  /**
   * Evaluates a verification run against the frozen spec, checks verifier asset
   * integrity, and binds a passing run to current SHA-256 hashes of all target
   * files (frozen targets ∪ edited workspace targets).
   */
  async recordVerificationResult(
    input: {
      command: string;
      ok: boolean;
      rawOutput: string;
      turn: number;
      durationMs: number;
      editedPaths?: readonly string[];
    },
    rootDir: string,
  ): Promise<VerificationRecordResult> {
    if (this.status !== "frozen" || !this.spec) {
      return {
        passed: input.ok,
        ...(input.ok
          ? {}
          : {
              reason: "non_zero_exit",
              failureSummary: summarizeVerificationFailure(input.rawOutput, {
                command: input.command,
                authorTargets: this.getTrackedTargets(),
              }),
            }),
      };
    }

    for (const raw of input.editedPaths ?? []) {
      const rel = normalizeWorkspaceRelPath(raw, rootDir);
      if (rel) this.trackedTargets.add(rel);
    }

    const assetCheck = await verifyAssetHashesUnchanged(
      this.spec.verifierAssetHashes,
      rootDir,
    );
    if (!assetCheck.ok) {
      this.lastPass = null;
      this.recordAudit({
        action: "tamper_rejected",
        actor: "model",
        turn: input.turn,
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        command: input.command,
        reason: "verifier_asset_modified",
        detail: assetCheck.detail,
      });
      return {
        passed: false,
        reason: "verifier_asset_modified",
        failureSummary: summarizeVerificationFailure(assetCheck.detail, {
          command: input.command,
          revision: this.spec.revision,
          criteriaFailure: "verifier_asset_modified",
          authorTargets: this.getTrackedTargets(),
        }),
      };
    }

    const criteriaEval = evaluatePassCriteria(
      input.ok,
      input.rawOutput,
      this.spec.passCriteria,
    );
    if (!criteriaEval.passed) {
      this.lastPass = null;
      const summary = summarizeVerificationFailure(input.rawOutput, {
        command: this.spec.command,
        revision: this.spec.revision,
        ...(criteriaEval.reason && criteriaEval.reason !== "non_zero_exit"
          ? { criteriaFailure: criteriaEval.reason }
          : {}),
        authorTargets: this.getTrackedTargets(),
      });
      return {
        passed: false,
        ...(criteriaEval.reason ? { reason: criteriaEval.reason } : {}),
        failureSummary: summary,
      };
    }

    if (this.hasSwallowedErrorFindings()) {
      const witnessEval = await inspectWitnessAssetsForErrorPathChecks(
        Object.keys(this.spec.verifierAssetHashes),
        rootDir,
      );
      if (!witnessEval.satisfied) {
        const code = witnessEval.code ?? "swallowed_error_missing_witness";
        const detail = formatContractWitnessRejection(
          code,
          this.getSwallowedErrorFindings(),
          witnessEval.reason,
        );
        this.lastPass = null;
        this.recordAudit({
          action: "contract_witness_rejected",
          actor: "harness",
          turn: input.turn,
          revision: this.spec.revision,
          specHash: this.spec.specHash,
          command: input.command,
          reason: code,
          detail: witnessEval.reason,
        });
        return {
          passed: false,
          reason: code,
          failureSummary: detail,
        };
      }
      this.recordAudit({
        action: "contract_witness_satisfied",
        actor: "harness",
        turn: input.turn,
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        command: input.command,
        detail: witnessEval.reason,
      });
    }

    const allTargets = new Set<string>([
      ...this.spec.targets,
      ...this.trackedTargets,
    ]);
    const targetHashes: Record<string, string> = {};
    for (const rel of [...allTargets].sort()) {
      const hashed = await hashWorkspaceFile(rel, rootDir);
      if (!hashed.ok) {
        this.lastPass = null;
        return {
          passed: false,
          reason: "target_hash_unreadable",
          failureSummary: summarizeVerificationFailure(hashed.detail, {
            command: this.spec.command,
            revision: this.spec.revision,
            criteriaFailure: "target_hash_unreadable",
            authorTargets: this.getTrackedTargets(),
          }),
        };
      }
      targetHashes[rel] = hashed.hash;
    }

    const pass: VerificationPassRecord = {
      specHash: this.spec.specHash,
      revision: this.spec.revision,
      command: this.spec.command,
      targetHashes,
      verifierAssetHashes: { ...this.spec.verifierAssetHashes },
      passedAt: new Date().toISOString(),
      turn: input.turn,
      durationMs: input.durationMs,
    };
    this.lastPass = pass;
    this.recordAudit({
      action: "pass_recorded",
      actor: "harness",
      turn: input.turn,
      revision: this.spec.revision,
      specHash: this.spec.specHash,
      command: this.spec.command,
      targets: Object.keys(targetHashes),
      detail: `bound to ${Object.keys(targetHashes).length} target hash(es)`,
    });
    return { passed: true, pass };
  }

  /**
   * Deterministic completion gate: re-hashes every tracked target and frozen
   * verifier asset on disk to guarantee that no post-pass edit (whether via
   * edit tools, bash, or external modification) leaves a stale pass intact.
   */
  async verifyPassFreshness(
    rootDir: string,
    turn?: number,
  ): Promise<PassFreshnessResult> {
    if (this.status === "none") {
      if (this.hasSwallowedErrorFindings()) {
        const code: ContractWitnessFailureCode = "swallowed_error_missing_witness";
        const detail = formatContractWitnessRejection(
          code,
          this.getSwallowedErrorFindings(),
          "No frozen verification spec with an executable error-path witness has been registered and passed.",
        );
        this.recordAudit({
          action: "completion_blocked",
          actor: "harness",
          ...(turn !== undefined ? { turn } : {}),
          reason: code,
          detail,
        });
        return { ok: false, reason: code, detail };
      }
      return { ok: true, enforced: false };
    }
    if (this.status === "unfrozen" || !this.spec) {
      const detail =
        "verification spec was unfrozen and has not been re-frozen; completion is blocked until a spec is frozen and passes.";
      this.recordAudit({
        action: "completion_blocked",
        actor: "harness",
        ...(turn !== undefined ? { turn } : {}),
        reason: "verification_unfrozen",
        detail,
      });
      return { ok: false, reason: "verification_unfrozen", detail };
    }
    if (!this.lastPass) {
      const detail = `frozen verification command ${JSON.stringify(this.spec.command)} (revision ${this.spec.revision}) has no valid pass for the current workspace state.`;
      this.recordAudit({
        action: "completion_blocked",
        actor: "harness",
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        command: this.spec.command,
        reason: "verification_not_passed",
        detail,
      });
      return { ok: false, reason: "verification_not_passed", detail };
    }
    if (this.lastPass.specHash !== this.spec.specHash) {
      this.lastPass = null;
      const detail =
        "recorded verification pass belongs to an older spec revision; re-run frozen verification.";
      this.recordAudit({
        action: "completion_blocked",
        actor: "harness",
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        reason: "spec_revision_mismatch",
        detail,
      });
      return { ok: false, reason: "spec_revision_mismatch", detail };
    }

    const assetCheck = await verifyAssetHashesUnchanged(
      this.spec.verifierAssetHashes,
      rootDir,
    );
    if (!assetCheck.ok) {
      this.lastPass = null;
      this.recordAudit({
        action: "completion_blocked",
        actor: "harness",
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        reason: "verifier_asset_modified",
        detail: assetCheck.detail,
      });
      return {
        ok: false,
        reason: "verifier_asset_modified",
        changedPaths: assetCheck.changedAssets,
        detail: assetCheck.detail,
      };
    }

    const allTargets = new Set<string>([
      ...this.spec.targets,
      ...this.trackedTargets,
      ...Object.keys(this.lastPass.targetHashes),
    ]);
    const changedPaths: string[] = [];
    for (const rel of [...allTargets].sort()) {
      const expectedHash = this.lastPass.targetHashes[rel];
      if (expectedHash === undefined) {
        changedPaths.push(rel);
        continue;
      }
      const live = await hashWorkspaceFile(rel, rootDir);
      if (!live.ok) {
        this.lastPass = null;
        this.recordAudit({
          action: "completion_blocked",
          actor: "harness",
          ...(turn !== undefined ? { turn } : {}),
          revision: this.spec.revision,
          specHash: this.spec.specHash,
          reason: "target_hash_unreadable",
          detail: live.detail,
        });
        return {
          ok: false,
          reason: "target_hash_unreadable",
          changedPaths: [rel],
          detail: live.detail,
        };
      }
      if (live.hash !== expectedHash) {
        changedPaths.push(rel);
      }
    }

    if (changedPaths.length > 0) {
      this.lastPass = null;
      const detail = `target file(s) changed after last verification pass: ${changedPaths.join(", ")}. Re-run ${JSON.stringify(this.spec.command)} before completing.`;
      this.recordAudit({
        action: "pass_invalidated",
        actor: "harness",
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        targets: changedPaths,
        reason: "target_hash_stale",
        detail,
      });
      this.recordAudit({
        action: "completion_blocked",
        actor: "harness",
        ...(turn !== undefined ? { turn } : {}),
        revision: this.spec.revision,
        specHash: this.spec.specHash,
        command: this.spec.command,
        targets: changedPaths,
        reason: "target_hash_stale",
        detail,
      });
      return {
        ok: false,
        reason: "target_hash_stale",
        changedPaths,
        detail,
      };
    }

    if (this.hasSwallowedErrorFindings()) {
      const witnessEval = await inspectWitnessAssetsForErrorPathChecks(
        Object.keys(this.spec.verifierAssetHashes),
        rootDir,
      );
      if (!witnessEval.satisfied) {
        const code = witnessEval.code ?? "swallowed_error_missing_witness";
        const detail = formatContractWitnessRejection(
          code,
          this.getSwallowedErrorFindings(),
          witnessEval.reason,
        );
        this.lastPass = null;
        this.recordAudit({
          action: "completion_blocked",
          actor: "harness",
          ...(turn !== undefined ? { turn } : {}),
          revision: this.spec.revision,
          specHash: this.spec.specHash,
          command: this.spec.command,
          reason: code,
          detail: witnessEval.reason,
        });
        return { ok: false, reason: code, detail };
      }
    }

    return { ok: true, enforced: true, pass: this.lastPass };
  }

  resetForClear(): void {
    this.status = "none";
    this.spec = null;
    this.revision = 0;
    this.lastPass = null;
    this.workspaceEdited = false;
    this.trackedTargets.clear();
    this.preSessionBaselines.clear();
    this.swallowedErrorFindings.clear();
    this.goalContractLock = "none";
    this.auditLog.length = 0;
    this.flushedAuditCount = 0;
  }

  clone(): VerificationFreezeController {
    const next = new VerificationFreezeController();
    next.status = this.status;
    next.spec = this.spec ? structuredClone(this.spec) : null;
    next.revision = this.revision;
    next.lastPass = this.lastPass ? structuredClone(this.lastPass) : null;
    next.workspaceEdited = this.workspaceEdited;
    for (const t of this.trackedTargets) {
      next.trackedTargets.add(t);
    }
    for (const [k, v] of this.preSessionBaselines) {
      next.preSessionBaselines.set(k, v);
    }
    for (const [k, v] of this.swallowedErrorFindings) {
      next.swallowedErrorFindings.set(k, structuredClone(v));
    }
    next.goalContractLock = this.goalContractLock;
    for (const entry of this.auditLog) {
      next.auditLog.push(structuredClone(entry));
    }
    next.flushedAuditCount = this.flushedAuditCount;
    return next;
  }
}

/**
 * Drains pending audit entries from `controller` and writes them to `logger`.
 */
export async function flushVerificationAuditEntries(
  controller: VerificationFreezeController,
  writeLog: (entry: { type: "verification_freeze" } & VerificationFreezeAuditEntry) => Promise<void>,
  turn?: number,
): Promise<void> {
  for (const entry of controller.drainPendingAuditEntries()) {
    await writeLog({
      type: "verification_freeze",
      ...entry,
      ...(turn !== undefined && entry.turn === undefined ? { turn } : {}),
    });
  }
}

/**
 * Initializes run-start freeze state (locks any pre-existing goal contract and
 * freezes any harness-supplied `frozenVerification` before turn 1).
 */
export async function initializeRunVerification(params: {
  controller: VerificationFreezeController;
  goalVerificationContract: string;
  frozenVerification?: FreezeVerificationInput;
  rootDir: string;
  bashApprovalMode: BashApprovalMode;
  extraDirs?: readonly string[];
  doppoHome?: string;
}): Promise<{ ok: true } | { ok: false; error: string }> {
  if (params.goalVerificationContract.trim().length > 0) {
    params.controller.lockGoalContract(
      "harness",
      params.goalVerificationContract,
      0,
    );
  }
  if (!params.frozenVerification) {
    return { ok: true };
  }
  const preFreeze = await params.controller.freeze(
    {
      ...params.frozenVerification,
      source: params.frozenVerification.source ?? "harness",
    },
    params.rootDir,
    {
      bashApprovalMode: params.bashApprovalMode,
      ...(params.extraDirs ? { extraDirs: params.extraDirs } : {}),
      ...(params.doppoHome !== undefined ? { doppoHome: params.doppoHome } : {}),
      turn: 0,
    },
  );
  if (!preFreeze.ok) {
    return {
      ok: false,
      error: `Frozen verification setup failed (${preFreeze.code}): ${preFreeze.detail}`,
    };
  }
  return { ok: true };
}

/**
 * Handles post-execution verification tracking for a mutating tool call:
 * - Direct `bash` matching the frozen command updates pass/fail state (and
 *   returns concise failure summary on failure).
 * - Any other workspace mutation invalidates any prior pass.
 */
export async function applyPostMutationVerification(params: {
  controller: VerificationFreezeController;
  toolName: string;
  parsedArgs: unknown;
  targetPaths: readonly string[];
  rawOk: boolean;
  rawOutput: string;
  turn: number;
  durationMs: number;
  rootDir: string;
  preEditSnapshots?: ReadonlyMap<string, string | null>;
}): Promise<{ ok: boolean; output: string }> {
  const directBashCmd =
    params.toolName === "bash" &&
    params.parsedArgs !== null &&
    typeof params.parsedArgs === "object" &&
    !Array.isArray(params.parsedArgs) &&
    typeof (params.parsedArgs as Record<string, unknown>).command === "string"
      ? ((params.parsedArgs as Record<string, unknown>).command as string)
      : null;

  if (
    directBashCmd !== null &&
    params.controller.matchesFrozenCommand(directBashCmd)
  ) {
    const rec = await params.controller.recordVerificationResult(
      {
        command: directBashCmd,
        ok: params.rawOk,
        rawOutput: params.rawOutput,
        turn: params.turn,
        durationMs: params.durationMs,
      },
      params.rootDir,
    );
    return {
      ok: rec.passed,
      output: !rec.passed && rec.failureSummary ? rec.failureSummary : params.rawOutput,
    };
  }

  const mutation = params.controller.recordWorkspaceMutation(
    params.toolName,
    params.targetPaths,
    params.rootDir,
    params.turn,
    params.preEditSnapshots,
  );
  if (params.rawOk && mutation.swallowedErrorFindings.length > 0) {
    const summary = mutation.swallowedErrorFindings
      .slice(0, 5)
      .map((f) => `${f.file}:${f.line}[${f.kind}]`)
      .join(", ");
    return {
      ok: params.rawOk,
      output: `${params.rawOutput}\n[CONTRACT_WITNESS_SENSOR detected=${mutation.swallowedErrorFindings.length} (${summary}): 凍結検証にエラー経路を直接検証する実行可能な witness チェックが必要です]`,
    };
  }
  return { ok: params.rawOk, output: params.rawOutput };
}

export function buildVerificationGateNudge(
  retry: number,
  maxRetries: number,
  detail: string,
  frozenCommand?: string,
): string {
  return [
    `[Verification Freeze Gate ${retry}/${maxRetries}]`,
    detail,
    frozenCommand
      ? `凍結済み検証コマンド ${JSON.stringify(frozenCommand)} を再実行し、現在のファイル内容で通過してから完了してください（検証条件の緩和は禁止）。`
      : "検証仕様を再凍結し、現在のファイル内容で通過してから完了してください。",
  ].join("\n");
}
