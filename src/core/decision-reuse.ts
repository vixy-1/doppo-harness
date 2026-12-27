import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import { resolveSafePath } from "../tools/safety/backup.js";
import {
  classifyBashCommand,
  needsBashApproval,
  type BashApprovalMode,
} from "../tools/safety/bash-approval.js";
import {
  readBlockedReason,
  writeBlockedReason,
} from "../tools/safety/sensitive-paths.js";

/**
 * Strict, model-declared follow-up verification attached to `edit_file`.
 * Only executed by the harness when every guarded precondition passes;
 * any ambiguity or failure returns control immediately to the model (fail-closed).
 */
export const VerifyOnSuccessSchema = z
  .object({
    command: z
      .string()
      .trim()
      .min(1)
      .max(500)
      .refine((v) => !/[\r\n\0]/.test(v), "single-line command required"),
    timeout_ms: z.number().int().min(1_000).max(120_000).optional(),
  })
  .strict();

export type VerifyOnSuccessSpec = z.infer<typeof VerifyOnSuccessSchema>;

/** Closed set of fail-closed reasons why Guarded Decision Reuse did not fire. */
export type DecisionReuseRejectReason =
  | "not_requested"
  | "invalid_spec"
  | "previous_tool_failed"
  | "previous_tool_deduplicated"
  | "diagnostic_errors_present"
  | "not_final_call_in_turn"
  | "earlier_call_failed_in_turn"
  | "turn_has_parse_errors"
  | "aborted"
  | "steering_pending"
  | "bash_unavailable"
  | "target_file_changed"
  | "target_file_unreadable"
  | "command_not_allowlisted"
  | "command_dangerous"
  | "approval_required"
  | "gate_indeterminate"
  | "circuit_breaker_tripped"
  | "frozen_spec_mismatch"
  | "verification_unfrozen"
  | "verifier_asset_modified";

export type GuardedDecisionReuseEvaluation =
  | {
      reuse: true;
      spec: VerifyOnSuccessSpec;
      targetPath: string;
      verifiedSha256: string;
    }
  | {
      reuse: false;
      requested: boolean;
      reason: DecisionReuseRejectReason;
      detail?: string;
    };

export type VerificationCommandValidation =
  | { ok: true; tokens: string[] }
  | {
      ok: false;
      reason:
        | "command_not_allowlisted"
        | "command_dangerous"
        | "approval_required"
        | "gate_indeterminate";
      detail: string;
    };

/**
 * Shell operators / expansions that are unconditionally disallowed in reused
 * verification commands. A reused callback must be a single deterministic
 * command with zero shell chaining, redirection, piping, or variable expansion.
 */
const FORBIDDEN_SHELL_METACHARS = /[;&|<>`$\r\n\0%(){}!]/;

const PACKAGE_MANAGERS = new Set(["npm", "pnpm", "yarn", "bun"]);
const SAFE_SCRIPT_NAME_RE =
  /^(?:test|tests|typecheck|check|lint|build|verify|validate)(?:[:_-][a-zA-Z0-9._-]+)?$/i;
const SAFE_NPX_TOOLS = new Set([
  "tsc",
  "vitest",
  "jest",
  "eslint",
  "biome",
  "prettier",
]);
const DIRECT_VERIFIERS = new Set([
  "tsc",
  "vitest",
  "jest",
  "pytest",
  "mocha",
  "ava",
]);
const MUTATING_VERIFIER_FLAGS = new Set([
  "--write",
  "-w",
  "--fix",
  "--fix-dry-run",
  "--yes",
  "-y",
  "--install",
  "--update-snapshots",
  "-u",
  "--publish",
]);
const FORBIDDEN_NODE_FLAGS = new Set([
  "-e",
  "--eval",
  "-p",
  "--print",
  "-r",
  "--require",
  "--import",
  "--loader",
  "--experimental-loader",
  "-i",
  "--interactive",
  "--check-syntax",
]);
const CARGO_SAFE_SUBCOMMANDS = new Set(["check", "test", "clippy", "build"]);
const GO_SAFE_SUBCOMMANDS = new Set(["test", "vet", "build"]);
const PYTHON_BINARIES = new Set(["python", "python3", "py"]);
const PYTHON_SAFE_MODULES = new Set(["pytest", "unittest", "py_compile"]);

/**
 * Strict quote-balanced command tokenizer. Rejects unclosed quotes so
 * malformed commands fail closed (shell metacharacters are rejected upstream).
 */
function tokenizeStrict(command: string): string[] | null {
  const tokens: string[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let hasToken = false;

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (quote !== null) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      hasToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = "";
        hasToken = false;
      }
      continue;
    }
    current += ch;
    hasToken = true;
  }

  if (quote !== null) return null;
  if (hasToken) tokens.push(current);
  return tokens;
}

function isRelativePathLikeToken(token: string): boolean {
  if (!token || token.startsWith("-")) return false;
  if (
    token.includes("/") ||
    token.includes("\\") ||
    token.includes("..") ||
    token.startsWith(".")
  ) {
    return true;
  }
  return /\.[a-zA-Z0-9]{1,10}$/.test(token);
}

function validatePathTokenInsideWorkspace(
  token: string,
  rootDir: string,
): string | null {
  // Go package wildcard `./...` stays within workspace root.
  if (token === "./..." || token === ".") return null;
  if (path.isAbsolute(token) || /^[a-zA-Z]:/.test(token)) {
    return `absolute path argument is not allowed in reused verification: ${token}`;
  }
  let resolved: string;
  try {
    resolved = resolveSafePath(rootDir, token);
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
  const readBlocked = readBlockedReason(resolved, rootDir);
  if (readBlocked) {
    return `sensitive path argument blocked: ${readBlocked}`;
  }
  const writeBlocked = writeBlockedReason(resolved, rootDir);
  if (writeBlocked) {
    return `protected path argument blocked: ${writeBlocked}`;
  }
  return null;
}

function hasForbiddenFlag(tokens: readonly string[]): string | null {
  for (const tok of tokens) {
    const base = tok.split("=")[0]?.toLowerCase() ?? "";
    if (MUTATING_VERIFIER_FLAGS.has(base)) {
      return `mutating or auto-install flag not allowed in reused verification: ${tok}`;
    }
  }
  return null;
}

function normalizeBinaryName(raw: string): string {
  const lower = raw.toLowerCase();
  if (lower.includes("/") || lower.includes("\\")) {
    return "";
  }
  return lower.replace(/\.(?:exe|cmd|bat)$/i, "");
}

async function isSafeRegularWorkspaceScript(
  scriptToken: string,
  rootDir: string,
): Promise<string | null> {
  const pathErr = validatePathTokenInsideWorkspace(scriptToken, rootDir);
  if (pathErr) return pathErr;
  let resolved: string;
  try {
    resolved = resolveSafePath(rootDir, scriptToken);
  } catch (err) {
    return err instanceof Error ? err.message : String(err);
  }
  try {
    const stat = await fs.lstat(resolved);
    if (!stat.isFile() || stat.isSymbolicLink()) {
      return `node verification target must be a regular non-symlink file: ${scriptToken}`;
    }
  } catch {
    return `node verification script does not exist: ${scriptToken}`;
  }
  return null;
}

/**
 * Validates that a pre-declared verification command is deterministic,
 * single-command, strictly allowlisted as a verification/check/test command,
 * non-dangerous under `classifyBashCommand`, and requires no interactive
 * approval under `bashApprovalMode`.
 */
export async function validateVerificationCommand(
  command: string,
  rootDir: string,
  opts: {
    bashApprovalMode: BashApprovalMode;
    extraDirs?: readonly string[];
    doppoHome?: string;
    platform?: NodeJS.Platform;
  },
): Promise<VerificationCommandValidation> {
  const trimmed = command.trim();
  if (!trimmed || trimmed.length > 500) {
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: "command is empty or exceeds 500 chars",
    };
  }

  const classifyOpts = {
    ...(opts.platform !== undefined ? { platform: opts.platform } : {}),
    ...(opts.extraDirs ? { extraDirs: [...opts.extraDirs] } : {}),
    ...(opts.doppoHome !== undefined ? { doppoHome: opts.doppoHome } : {}),
  };

  // Defense-in-depth: run the existing bash safety classifier FIRST so
  // dangerous commands are always flagged as `command_dangerous` (even if
  // `bash_approval === "never"` or shell metacharacters are also present).
  // Fail closed on classifier or approval-gate exceptions (`gate_indeterminate`).
  let classification: ReturnType<typeof classifyBashCommand>;
  try {
    classification = classifyBashCommand(trimmed, rootDir, classifyOpts);
  } catch (err) {
    return {
      ok: false,
      reason: "gate_indeterminate",
      detail: `bash classifier error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (classification.dangerous) {
    return {
      ok: false,
      reason: "command_dangerous",
      detail: classification.reasons.join(" / "),
    };
  }

  let approval: ReturnType<typeof needsBashApproval>;
  try {
    approval = needsBashApproval(
      opts.bashApprovalMode,
      trimmed,
      rootDir,
      classifyOpts,
    );
  } catch (err) {
    return {
      ok: false,
      reason: "gate_indeterminate",
      detail: `bash approval check error: ${err instanceof Error ? err.message : String(err)}`,
    };
  }
  if (approval.indeterminate) {
    return {
      ok: false,
      reason: "gate_indeterminate",
      detail: approval.indeterminate.reason,
    };
  }
  if (approval.required) {
    return {
      ok: false,
      reason: "approval_required",
      detail: approval.reasons.join(" / "),
    };
  }

  if (FORBIDDEN_SHELL_METACHARS.test(trimmed)) {
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: "shell chaining, redirection, piping, or expansion is disallowed",
    };
  }

  const tokens = tokenizeStrict(trimmed);
  if (!tokens || tokens.length === 0) {
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: "unparseable or unclosed-quote command",
    };
  }

  const flagErr = hasForbiddenFlag(tokens.slice(1));
  if (flagErr) {
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: flagErr,
    };
  }

  // Every path-like argument (including `--flag=value` RHS) must stay inside
  // rootDir and avoid sensitive paths.
  for (const tok of tokens.slice(1)) {
    const candidates: string[] = [];
    if (tok.startsWith("-") && tok.includes("=")) {
      const rhs = tok.slice(tok.indexOf("=") + 1).trim();
      if (rhs) candidates.push(rhs);
    } else {
      candidates.push(tok);
    }
    for (const candidate of candidates) {
      if (
        isRelativePathLikeToken(candidate) ||
        path.isAbsolute(candidate) ||
        /^[a-zA-Z]:/.test(candidate)
      ) {
        const pathErr = validatePathTokenInsideWorkspace(candidate, rootDir);
        if (pathErr) {
          return {
            ok: false,
            reason: "command_not_allowlisted",
            detail: pathErr,
          };
        }
      }
    }
  }

  const bin = normalizeBinaryName(tokens[0]!);
  if (!bin) {
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: "explicit path executables are not allowlisted",
    };
  }

  if (PACKAGE_MANAGERS.has(bin)) {
    const sub = (tokens[1] ?? "").toLowerCase();
    if (sub === "test" || sub === "t") {
      return { ok: true, tokens };
    }
    if (sub === "run") {
      const scriptName = tokens[2] ?? "";
      if (SAFE_SCRIPT_NAME_RE.test(scriptName)) {
        return { ok: true, tokens };
      }
      return {
        ok: false,
        reason: "command_not_allowlisted",
        detail: `npm/package-manager script "${scriptName}" is not a recognized verification script`,
      };
    }
    if (bin === "pnpm" && sub === "exec") {
      const toolBin = normalizeBinaryName(tokens[2] ?? "");
      if (SAFE_NPX_TOOLS.has(toolBin)) {
        return { ok: true, tokens };
      }
    }
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: `package manager subcommand "${sub}" is not allowlisted`,
    };
  }

  if (bin === "npx" || bin === "bunx") {
    let idx = 1;
    while (idx < tokens.length && tokens[idx]!.startsWith("-")) {
      const fl = tokens[idx]!.toLowerCase();
      if (fl === "--no-install" || fl === "--no") {
        idx += 1;
        continue;
      }
      return {
        ok: false,
        reason: "command_not_allowlisted",
        detail: `npx flag "${tokens[idx]}" is not allowlisted`,
      };
    }
    const toolBin = normalizeBinaryName(tokens[idx] ?? "");
    if (SAFE_NPX_TOOLS.has(toolBin)) {
      return { ok: true, tokens };
    }
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: `npx tool "${tokens[idx] ?? ""}" is not allowlisted`,
    };
  }

  if (DIRECT_VERIFIERS.has(bin)) {
    return { ok: true, tokens };
  }

  if (bin === "node") {
    const rest = tokens.slice(1);
    if (rest.length === 0) {
      return {
        ok: false,
        reason: "command_not_allowlisted",
        detail: "bare node invocation is not allowlisted",
      };
    }
    for (const tok of rest) {
      const base = tok.split("=")[0]?.toLowerCase() ?? "";
      if (FORBIDDEN_NODE_FLAGS.has(base) || tok === "-") {
        return {
          ok: false,
          reason: "command_not_allowlisted",
          detail: `node flag "${tok}" is disallowed in reused verification`,
        };
      }
    }
    if (rest[0] === "--test") {
      return { ok: true, tokens };
    }
    // Single workspace script file: `node <script-file> [args...]`
    const scriptToken = rest[0]!;
    if (scriptToken.startsWith("-")) {
      return {
        ok: false,
        reason: "command_not_allowlisted",
        detail: `node option "${scriptToken}" is not allowlisted`,
      };
    }
    const scriptErr = await isSafeRegularWorkspaceScript(scriptToken, rootDir);
    if (scriptErr) {
      return {
        ok: false,
        reason: "command_not_allowlisted",
        detail: scriptErr,
      };
    }
    return { ok: true, tokens };
  }

  if (bin === "cargo") {
    const sub = (tokens[1] ?? "").toLowerCase();
    if (CARGO_SAFE_SUBCOMMANDS.has(sub)) {
      return { ok: true, tokens };
    }
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: `cargo subcommand "${sub}" is not allowlisted`,
    };
  }

  if (bin === "go") {
    const sub = (tokens[1] ?? "").toLowerCase();
    if (GO_SAFE_SUBCOMMANDS.has(sub)) {
      return { ok: true, tokens };
    }
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: `go subcommand "${sub}" is not allowlisted`,
    };
  }

  if (PYTHON_BINARIES.has(bin)) {
    if (
      tokens[1] === "-m" &&
      PYTHON_SAFE_MODULES.has((tokens[2] ?? "").toLowerCase())
    ) {
      return { ok: true, tokens };
    }
    return {
      ok: false,
      reason: "command_not_allowlisted",
      detail: "python verification requires -m pytest|unittest|py_compile",
    };
  }

  return {
    ok: false,
    reason: "command_not_allowlisted",
    detail: `executable "${bin}" is not in the verification allowlist`,
  };
}

/**
 * Verifies that the edited file still exists inside `rootDir` as a regular
 * non-symlink, non-sensitive file and matches the exact SHA-256 hash written
 * by `edit_file` immediately before Guarded Decision Reuse fires.
 */
export async function verifyEditedFileUnchanged(
  editedFilePath: string,
  expectedSha256: string,
  rootDir: string,
): Promise<
  | { ok: true; sha256: string }
  | { ok: false; reason: "target_file_changed" | "target_file_unreadable"; detail: string }
> {
  if (!editedFilePath.trim() || !/^[a-f0-9]{64}$/i.test(expectedSha256)) {
    return {
      ok: false,
      reason: "target_file_unreadable",
      detail: "missing edited file path or valid post-edit sha256",
    };
  }
  let safePath: string;
  try {
    safePath = resolveSafePath(rootDir, editedFilePath);
  } catch (err) {
    return {
      ok: false,
      reason: "target_file_unreadable",
      detail: err instanceof Error ? err.message : String(err),
    };
  }
  const blocked = writeBlockedReason(safePath, rootDir);
  if (blocked) {
    return {
      ok: false,
      reason: "target_file_unreadable",
      detail: blocked,
    };
  }
  let stat: Awaited<ReturnType<typeof fs.lstat>>;
  try {
    stat = await fs.lstat(safePath);
  } catch (err) {
    return {
      ok: false,
      reason: "target_file_unreadable",
      detail: err instanceof Error ? err.message : String(err),
    };
  }
  if (!stat.isFile() || stat.isSymbolicLink()) {
    return {
      ok: false,
      reason: "target_file_changed",
      detail: "edited target is no longer a regular non-symlink file",
    };
  }
  let liveBytes: Buffer;
  try {
    liveBytes = await fs.readFile(safePath);
  } catch (err) {
    return {
      ok: false,
      reason: "target_file_unreadable",
      detail: err instanceof Error ? err.message : String(err),
    };
  }
  const liveSha256 = crypto.createHash("sha256").update(liveBytes).digest("hex");
  if (liveSha256 !== expectedSha256.toLowerCase()) {
    return {
      ok: false,
      reason: "target_file_changed",
      detail: "target file content changed between edit_file and verification",
    };
  }
  return { ok: true, sha256: liveSha256 };
}

export interface EvaluateEditVerifyReuseInput {
  parsedArgs: unknown;
  editOk: boolean;
  editDeduplicated: boolean;
  editedFilePath?: string;
  editedFileSha256?: string;
  /** Optional list of edited files (for batch `edit_range`); every file's SHA-256 is verified. */
  editedFiles?: readonly { path: string; sha256: string }[];
  hasDiagnosticErrors?: boolean;
  isFinalCallInTurn: boolean;
  earlierCallFailedInTurn: boolean;
  hasTurnParseErrors: boolean;
  aborted: boolean;
  steeringPending: boolean;
  bashAvailable: boolean;
  circuitBreakerTrippedForBash: (command: string) => boolean;
  rootDir: string;
  bashApprovalMode: BashApprovalMode;
  extraDirs?: readonly string[];
  doppoHome?: string;
  platform?: NodeJS.Platform;
}

/**
 * Evaluates all strict fail-closed preconditions for the single Guarded
 * Decision Reuse path (`edit_file` / `edit_range` success -> pre-declared
 * `bash` verification). If ANY precondition fails or is ambiguous, returns
 * `{ reuse: false, ... }` and the loop hands control straight back to the model.
 */
export async function evaluateEditVerifyReuse(
  input: EvaluateEditVerifyReuseInput,
): Promise<GuardedDecisionReuseEvaluation> {
  if (
    !input.parsedArgs ||
    typeof input.parsedArgs !== "object" ||
    Array.isArray(input.parsedArgs)
  ) {
    return { reuse: false, requested: false, reason: "not_requested" };
  }
  const rawSpec = (input.parsedArgs as Record<string, unknown>).verify_on_success;
  if (rawSpec === undefined) {
    return { reuse: false, requested: false, reason: "not_requested" };
  }

  const parsedSpec = VerifyOnSuccessSchema.safeParse(rawSpec);
  if (!parsedSpec.success) {
    return {
      reuse: false,
      requested: true,
      reason: "invalid_spec",
      detail: parsedSpec.error.issues
        .map((issue) => `${issue.path.join(".") || "verify_on_success"}: ${issue.message}`)
        .join("; "),
    };
  }
  const spec = parsedSpec.data;

  if (!input.editOk) {
    return {
      reuse: false,
      requested: true,
      reason: "previous_tool_failed",
    };
  }
  if (input.editDeduplicated) {
    return {
      reuse: false,
      requested: true,
      reason: "previous_tool_deduplicated",
    };
  }
  if (input.hasDiagnosticErrors === true) {
    return {
      reuse: false,
      requested: true,
      reason: "diagnostic_errors_present",
      detail: "TypeScript diagnostics reported error(s) on the edited file",
    };
  }
  if (input.aborted) {
    return { reuse: false, requested: true, reason: "aborted" };
  }
  if (input.steeringPending) {
    return { reuse: false, requested: true, reason: "steering_pending" };
  }
  if (!input.isFinalCallInTurn) {
    return { reuse: false, requested: true, reason: "not_final_call_in_turn" };
  }
  if (input.earlierCallFailedInTurn) {
    return {
      reuse: false,
      requested: true,
      reason: "earlier_call_failed_in_turn",
    };
  }
  if (input.hasTurnParseErrors) {
    return { reuse: false, requested: true, reason: "turn_has_parse_errors" };
  }
  if (!input.bashAvailable) {
    return { reuse: false, requested: true, reason: "bash_unavailable" };
  }

  const filesToVerify: Array<{ path: string; sha256: string }> =
    input.editedFiles && input.editedFiles.length > 0
      ? [...input.editedFiles]
      : input.editedFilePath && input.editedFileSha256
        ? [{ path: input.editedFilePath, sha256: input.editedFileSha256 }]
        : [];
  if (filesToVerify.length === 0) {
    return {
      reuse: false,
      requested: true,
      reason: "target_file_unreadable",
      detail: "edit tool did not provide a post-edit file hash",
    };
  }

  let primaryTargetPath = filesToVerify[0]!.path;
  let primaryVerifiedSha256 = "";
  for (let idx = 0; idx < filesToVerify.length; idx++) {
    const entry = filesToVerify[idx]!;
    const fileCheck = await verifyEditedFileUnchanged(
      entry.path,
      entry.sha256,
      input.rootDir,
    );
    if (!fileCheck.ok) {
      return {
        reuse: false,
        requested: true,
        reason: fileCheck.reason,
        detail: fileCheck.detail,
      };
    }
    if (idx === 0) {
      primaryTargetPath = entry.path;
      primaryVerifiedSha256 = fileCheck.sha256;
    }
  }

  const cmdCheck = await validateVerificationCommand(
    spec.command,
    input.rootDir,
    {
      bashApprovalMode: input.bashApprovalMode,
      ...(input.extraDirs ? { extraDirs: input.extraDirs } : {}),
      ...(input.doppoHome !== undefined ? { doppoHome: input.doppoHome } : {}),
      ...(input.platform !== undefined ? { platform: input.platform } : {}),
    },
  );
  if (!cmdCheck.ok) {
    return {
      reuse: false,
      requested: true,
      reason: cmdCheck.reason,
      detail: cmdCheck.detail,
    };
  }

  if (input.circuitBreakerTrippedForBash(spec.command)) {
    return {
      reuse: false,
      requested: true,
      reason: "circuit_breaker_tripped",
    };
  }

  return {
    reuse: true,
    spec,
    targetPath: primaryTargetPath,
    verifiedSha256: primaryVerifiedSha256,
  };
}

/**
 * Extracts workspace-relative paths of regular, non-symlink verifier script/config
 * assets referenced by a verification command (e.g. `node test.mjs` -> `test.mjs`,
 * `npm test` -> `package.json`, `npx vitest run tests/a.test.ts` -> `tests/a.test.ts`)
 * so they can be integrity-hashed when a verification spec is frozen.
 */
export async function extractVerifierAssetPaths(
  command: string,
  rootDir: string,
): Promise<string[]> {
  const trimmed = command.trim();
  if (!trimmed || FORBIDDEN_SHELL_METACHARS.test(trimmed)) return [];
  const tokens = tokenizeStrict(trimmed);
  if (!tokens || tokens.length === 0) return [];

  const bin = normalizeBinaryName(tokens[0]!);
  if (!bin) return [];

  const candidates = new Set<string>();
  if (PACKAGE_MANAGERS.has(bin)) {
    candidates.add("package.json");
  }

  // `node <script>` can invoke an extensionless regular workspace file.
  if (bin === "node" && tokens[1] && !tokens[1].startsWith("-") && tokens[1] !== "." && tokens[1] !== "./...") {
    candidates.add(tokens[1]);
  }

  for (const tok of tokens.slice(1)) {
    let candidate = tok;
    if (tok.startsWith("-")) {
      const eqIdx = tok.indexOf("=");
      if (eqIdx === -1) continue;
      candidate = tok.slice(eqIdx + 1).trim();
      if (!candidate) continue;
    }
    if (candidate === "." || candidate === "./...") continue;
    if (isRelativePathLikeToken(candidate)) {
      candidates.add(candidate);
    }
  }

  const verified: string[] = [];
  const realRoot = path.resolve(rootDir);
  for (const candidate of candidates) {
    if (validatePathTokenInsideWorkspace(candidate, rootDir) !== null) {
      continue;
    }
    let resolved: string;
    try {
      resolved = resolveSafePath(rootDir, candidate);
    } catch {
      continue;
    }
    try {
      const stat = await fs.lstat(resolved);
      if (!stat.isFile() || stat.isSymbolicLink()) continue;
      const rel = path.relative(realRoot, resolved).replace(/\\/g, "/");
      if (rel && !rel.startsWith("..") && !path.isAbsolute(rel)) {
        verified.push(rel);
      }
    } catch (err) {
      const code =
        typeof err === "object" && err !== null
          ? (err as { code?: unknown }).code
          : undefined;
      if (code === "ENOENT" || code === "ENOTDIR") {
        // Non-existent path token (e.g. a vitest filter pattern) is not a disk asset.
        continue;
      }
      throw err;
    }
  }
  return [...new Set(verified)].sort();
}

export function formatReusedVerificationBlock(
  command: string,
  ok: boolean,
  output: string,
): string {
  return [
    "",
    `[Guarded Decision Reuse: bash(${JSON.stringify(command)}) — skipped 1 model call]`,
    `status: ${ok ? "ok" : "failed"}`,
    output,
  ].join("\n");
}

export function formatReuseSkippedNote(
  reason: DecisionReuseRejectReason,
  detail?: string,
): string {
  const suffix = detail ? `: ${detail}` : "";
  return `\n[Guarded Decision Reuse not executed (${reason}${suffix}): verification command did not run; decide next step explicitly]`;
}
