import path from "node:path";
import { resolveRealPathThroughLinks } from "./path-utils.js";
import { formatGateError, type GateDecision } from "./pre-tool-gate.js";

/** Directories whose contents must never be written through the edit tools. */
const WRITE_DENIED_DIRS = new Set([".git", ".harness-backups", "node_modules", ".doppo"]);

/** Directories whose contents must never be surfaced to the model. */
const READ_DENIED_DIRS = new Set([".git", ".harness-backups", ".doppo"]);

/**
 * Credential/config file names that must never enter the model context NOR be
 * written through the edit tools. Writing them (e.g. a prompt-injected
 * `write_file` targeting `harness-config.json` or `.npmrc`) can exfiltrate or
 * hijack credentials just as effectively as reading them.
 */
const SENSITIVE_FILES = new Set([
  "harness-config.json",
  ".npmrc",
  ".netrc",
  ".git-credentials",
  "id_rsa",
  "id_ed25519",
]);

/**
 * Splits `absPath` into path segments relative to `rootDir`. Returns an empty
 * array when the path is the root itself or lies outside it.
 *
 * The escape check is segment-based on purpose: `rel.startsWith("..")` would
 * wrongly treat a sibling merely NAMED like an escape (`..assets/x.js`) as
 * outside the root and skip sensitive-path blocking for it.
 */
function relSegments(rootDir: string, absPath: string): string[] {
  const rel = path.relative(path.resolve(rootDir), path.resolve(absPath));
  if (rel === "" || path.isAbsolute(rel)) return [];
  const segments = rel.split(/[\\/]+/).filter((s) => s.length > 0);
  if (segments[0] === "..") return [];
  return segments;
}

/**
 * Whether `name` is a dotenv-style secrets file. Public templates such as
 * `.env.example` stay readable and writable so projects can document them.
 */
export function isEnvSecretFile(name: string): boolean {
  const lower = name.toLowerCase();
  if (!lower.startsWith(".env")) return false;
  return !(
    lower.endsWith(".example") ||
    lower.endsWith(".sample") ||
    lower.endsWith(".template") ||
    lower.endsWith(".dist") ||
    lower.endsWith(".defaults")
  );
}

/**
 * Runs `check` against BOTH the lexical `absPath` (relative to `rootDir`) and
 * the symlink/8.3-resolved real path (relative to the resolved real root).
 * A path like `<root>/GIT~1/config` or a symlink pointing into `.git/`
 * therefore cannot sneak past the sensitive-name checks.
 *
 * The real path is resolved fresh on EVERY call, deliberately without any
 * memoization: a symlink created or swapped after an earlier check must be
 * honored immediately, and a cached resolution could otherwise poison every
 * later verdict for that path.
 */
function checkLexicalAndRealGate(
  gate: "sensitive_write" | "sensitive_read",
  absPath: string,
  rootDir: string,
  check: (segments: string[]) => string | null,
): GateDecision {
  const lexical = check(relSegments(rootDir, absPath));
  if (lexical) {
    return {
      state: "deny",
      gate,
      code: "sensitive_path_lexical",
      reason: lexical,
    };
  }

  let realAbs: string;
  let realRoot: string;
  try {
    realRoot = resolveRealPathThroughLinks(rootDir);
    realAbs = resolveRealPathThroughLinks(absPath);
  } catch (err) {
    // Fail closed: an unresolvable path (permissions, symlink loop, I/O error)
    // must NEVER downgrade to "allow" via lexical-only verdict.
    const msg = err instanceof Error ? err.message : String(err);
    return {
      state: "indeterminate",
      gate,
      code: "path_resolution_failed",
      reason: `実パスの検証に失敗したためアクセスを拒否しました: ${absPath}`,
      error: msg,
    };
  }
  if (
    path.resolve(realAbs) === path.resolve(absPath) &&
    path.resolve(realRoot) === path.resolve(rootDir)
  ) {
    return { state: "allow", gate };
  }
  const realVerdict = check(relSegments(realRoot, realAbs));
  if (realVerdict) {
    return {
      state: "deny",
      gate,
      code: "sensitive_path_resolved",
      reason: realVerdict,
    };
  }
  return { state: "allow", gate };
}

/**
 * 3-value sensitive-path write gate (`allow` / `deny` / `indeterminate`).
 * Fails closed whenever realpath resolution throws (EACCES, ELOOP, etc.).
 */
export function evaluateWriteGate(
  absPath: string,
  rootDir: string,
): GateDecision {
  const checkWrite = (segments: string[]): string | null => {
    if (segments.length === 0) return null;
    for (const part of segments) {
      if (WRITE_DENIED_DIRS.has(part.toLowerCase())) {
        return `保護されたディレクトリ/ファイルへの書き込みは拒否されました (${part}): ${absPath}`;
      }
    }
    const base = segments[segments.length - 1]!;
    if (isEnvSecretFile(base)) {
      return `機密ファイルへの書き込みは拒否されました (${base}): ${absPath}`;
    }
    if (SENSITIVE_FILES.has(base.toLowerCase())) {
      return `機密ファイルへの書き込みは拒否されました (${base}): ${absPath}`;
    }
    return null;
  };
  return checkLexicalAndRealGate("sensitive_write", absPath, rootDir, checkWrite);
}

/**
 * 3-value sensitive-path read gate (`allow` / `deny` / `indeterminate`).
 * Fails closed whenever realpath resolution throws (EACCES, ELOOP, etc.).
 */
export function evaluateReadGate(
  absPath: string,
  rootDir: string,
): GateDecision {
  const checkRead = (segments: string[]): string | null => {
    if (segments.length === 0) return null;
    // Every segment — including the last — is checked so a top-level `.git`
    // pointer file (git worktree) is blocked too, not just `.git/` contents.
    for (const part of segments) {
      if (READ_DENIED_DIRS.has(part.toLowerCase())) {
        return `保護されたディレクトリ内の読み取りは拒否されました (${part}): ${absPath}`;
      }
    }
    const base = segments[segments.length - 1]!;
    if (isEnvSecretFile(base)) {
      return `機密ファイルの読み取りは拒否されました (${base}): ${absPath}`;
    }
    if (SENSITIVE_FILES.has(base.toLowerCase())) {
      return `機密ファイルの読み取りは拒否されました (${base}): ${absPath}`;
    }
    return null;
  };
  return checkLexicalAndRealGate("sensitive_read", absPath, rootDir, checkRead);
}

/**
 * Returns a user-facing reason when writing `absPath` must be refused, or null.
 * Blocks git internals (`.git/hooks/*` is an execution vector), the harness own
 * backup store, dependency trees, dotenv secrets, and the credential/config
 * files (`harness-config.json`, `.npmrc`, `.netrc`, `.git-credentials`,
 * `id_rsa`, `id_ed25519`) so a prompt-injected edit cannot overwrite the
 * credentials the harness itself relies on. Both the lexical path and its
 * symlink/8.3-resolved real location are checked. Indeterminate resolution
 * failures return a fail-closed refusal string.
 */
export function writeBlockedReason(
  absPath: string,
  rootDir: string,
): string | null {
  const decision = evaluateWriteGate(absPath, rootDir);
  if (decision.state === "allow") return null;
  return decision.state === "indeterminate"
    ? formatGateError(decision).replace(/^ERROR:\s*/, "")
    : decision.reason;
}

/**
 * Returns a user-facing reason when reading `absPath` must be refused, or null.
 * `.git` internals can embed remote credentials and `.env*` holds secrets, so
 * neither should ever enter the model context. Also blocks the harness config
 * (`.doppo`, `harness-config.json`), a top-level `.git` pointer file (git
 * worktrees), and common credential files. Both the lexical path and its
 * symlink/8.3-resolved real location are checked. Indeterminate resolution
 * failures return a fail-closed refusal string.
 */
export function readBlockedReason(
  absPath: string,
  rootDir: string,
): string | null {
  const decision = evaluateReadGate(absPath, rootDir);
  if (decision.state === "allow") return null;
  return decision.state === "indeterminate"
    ? formatGateError(decision).replace(/^ERROR:\s*/, "")
    : decision.reason;
}
