import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { isWithinRoot, normalizeFsPath } from "../tools/safety/path-utils.js";

/**
 * Names excluded from the staging copy, the diff, and accept/reject. Matched by
 * basename at any depth so nested build outputs / caches are skipped too.
 * `node_modules` is handled specially (linked, not copied).
 */
export const EXCLUDED_NAMES = new Set<string>([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "dist",
  "build",
  "out",
  ".next",
  ".nuxt",
  ".turbo",
  ".cache",
  ".parcel-cache",
  "coverage",
  "logs",
  ".harness-backups",
  ".doppo",
  ".doppo-staging",
  ".DS_Store",
  "Thumbs.db",
]);

/** Marker written into a staging directory so it is not listed as a project. */
export const STAGING_MARKER = ".doppo-staging";

/**
 * Case-insensitive twin of `EXCLUDED_NAMES`. Windows/macOS filesystems are
 * case-insensitive, so `.GIT`, `DIST`, or `NODE_MODULES` refer to the very same
 * directories a lower-case check would skip; matching only the exact casing
 * would copy build output / the whole dependency tree into staging.
 */
const EXCLUDED_NAMES_LOWER = new Set(
  [...EXCLUDED_NAMES].map((name) => name.toLowerCase()),
);

export function isExcludedName(name: string): boolean {
  const lower = name.toLowerCase();
  if (EXCLUDED_NAMES_LOWER.has(lower)) return true;
  return lower.endsWith(".log");
}

function isNodeModulesName(name: string): boolean {
  return name.toLowerCase() === "node_modules";
}

/**
 * True when `target` escapes `root`, or when any path segment from `root` down
 * to `target` is a symlink/junction. Writes through such a segment could be
 * redirected outside the workspace, so callers skip them instead.
 *
 * Fail-closed: only a definitively missing path (`ENOENT`) counts as "no
 * symlink". Any other I/O error (`EACCES`, `ELOOP`, ...) is reported as
 * unsafe so the check cannot be bypassed by an I/O failure.
 */
function hasSymlinkOnPath(root: string, target: string): boolean {
  const rootAbs = path.resolve(root);
  const targetAbs = path.resolve(target);
  if (!isWithinRoot(rootAbs, targetAbs)) return true;
  const rel = path.relative(rootAbs, targetAbs);
  if (rel === "") {
    try {
      return fs.lstatSync(rootAbs).isSymbolicLink();
    } catch (err) {
      return (err as NodeJS.ErrnoException).code !== "ENOENT";
    }
  }
  let current = rootAbs;
  for (const segment of rel.split(path.sep)) {
    current = path.join(current, segment);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(current);
    } catch (err) {
      // The segment does not exist yet, so nothing below it can either;
      // every other failure is treated as unsafe (fail closed).
      return (err as NodeJS.ErrnoException).code !== "ENOENT";
    }
    if (stat.isSymbolicLink()) return true;
  }
  return false;
}

function isUnderAny(absPath: string, roots: readonly string[] | undefined): boolean {
  if (!roots || roots.length === 0) return false;
  const resolved = normalizeFsPath(absPath);
  return roots.some((root) => {
    const r = normalizeFsPath(root);
    return resolved === r || resolved.startsWith(r + path.sep);
  });
}

/**
 * Unlinks a path, clearing a read-only attribute first. Windows refuses to
 * delete read-only files (EPERM), which used to silently leave stale files in
 * a staging copy and make `resync()` incorrect.
 */
function unlinkQuiet(target: string): void {
  try {
    fs.unlinkSync(target);
    return;
  } catch {
    // Fall through: the file may be read-only.
  }
  try {
    fs.chmodSync(target, 0o666);
    fs.unlinkSync(target);
  } catch {
    // ignore
  }
}

/** Removes a tree without following symlinks/junctions into their targets. */
export function safeRemoveTree(target: string): void {
  let stat: fs.Stats;
  try {
    stat = fs.lstatSync(target);
  } catch {
    return;
  }
  if (stat.isSymbolicLink()) {
    unlinkQuiet(target);
    return;
  }
  if (!stat.isDirectory()) {
    unlinkQuiet(target);
    return;
  }
  let entries: string[];
  try {
    entries = fs.readdirSync(target);
  } catch {
    return;
  }
  for (const name of entries) safeRemoveTree(path.join(target, name));
  try {
    fs.rmdirSync(target);
  } catch {
    // A leftover read-only child (or a missing directory) may still block this.
    try {
      fs.chmodSync(target, 0o777);
      fs.rmdirSync(target);
    } catch {
      // ignore
    }
  }
}

/**
 * Removes `dir` and its now-empty ancestors up to (but never including)
 * `stopRoot`. A directory that still has any entry (tracked, excluded, or a
 * symlink) is left alone, so this only clears the residue left behind after a
 * file deletion and never removes source content the sync does not own.
 */
export function pruneEmptyDirs(dir: string, stopRoot: string): void {
  const stop = path.resolve(stopRoot);
  let current = path.resolve(dir);
  while (isWithinRoot(stop, current) && current !== stop) {
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(current);
    } catch {
      current = path.dirname(current);
      continue;
    }
    // Never follow/remove a symlink/junction, and stop at a non-directory.
    if (!stat.isDirectory() || stat.isSymbolicLink()) break;
    let entries: string[];
    try {
      entries = fs.readdirSync(current);
    } catch {
      break;
    }
    if (entries.length > 0) break;
    try {
      fs.rmdirSync(current);
    } catch {
      break;
    }
    current = path.dirname(current);
  }
}

function lstatOrNull(target: string): fs.Stats | null {
  try {
    return fs.lstatSync(target);
  } catch {
    return null;
  }
}

/**
 * True only when `dir` is a directory containing no files, no symlinks, and no
 * excluded entries (such as `.git` or `*.log`) anywhere beneath it. Used to
 * ensure a dir->file replacement never silently destroys unselected, conflicted,
 * excluded, or symlinked content.
 */
function isSafeEmptyDirTree(dir: string): boolean {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return false;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) return false;
    if (isExcludedName(entry.name)) return false;
    if (entry.isDirectory()) {
      if (!isSafeEmptyDirTree(path.join(dir, entry.name))) return false;
    } else {
      return false;
    }
  }
  return true;
}

const CASE_INSENSITIVE_FS =
  process.platform === "win32" || process.platform === "darwin";

/**
 * Checks whether a different-case sibling already exists at `targetAbs` on a
 * case-insensitive filesystem (e.g. Source has `a.ts` when writing `A.ts`).
 */
function hasCaseConflictInDir(rootDir: string, relPosix: string): boolean {
  if (!CASE_INSENSITIVE_FS) return false;
  const parts = relPosix.split("/");
  let current = path.resolve(rootDir);
  for (let i = 0; i < parts.length; i++) {
    const segment = parts[i]!;
    let names: string[];
    try {
      names = fs.readdirSync(current);
    } catch {
      return false;
    }
    const lower = segment.toLowerCase();
    const match = names.find((n) => n.toLowerCase() === lower);
    if (!match) return false;
    if (match !== segment) return true;
    current = path.join(current, match);
  }
  return false;
}

export function sha256File(absPath: string): string {
  return crypto.createHash("sha256").update(fs.readFileSync(absPath)).digest("hex");
}

/** Unique sibling temp path for atomic writes/copies into `dst`'s directory. */
function uniqueTempPath(dst: string): string {
  const dir = path.dirname(dst);
  const base = path.basename(dst);
  return path.join(
    dir,
    `.${base}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString("hex")}.tmp`,
  );
}

/**
 * Copies `src` to `dst` via a unique temp file in the destination directory plus
 * `renameSync`, so an interrupted copy never leaves a partially-written file at
 * `dst` (the previous content stays intact until the rename succeeds). The
 * temp file is removed again when any step throws.
 */
function atomicCopyFileSync(src: string, dst: string): void {
  const tmpPath = uniqueTempPath(dst);
  try {
    fs.copyFileSync(src, tmpPath);
    fs.renameSync(tmpPath, dst);
  } catch (err) {
    try {
      fs.unlinkSync(tmpPath);
    } catch {
      // Best-effort cleanup; the temp name is unique so leftovers are inert.
    }
    throw err;
  }
}

export function computeProjectId(sourceDir: string): string {
  const normalized = normalizeFsPath(sourceDir);
  const base =
    path
      .basename(normalized)
      .replace(/[^a-zA-Z0-9._-]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, 40) || "project";
  const hash = crypto
    .createHash("sha1")
    .update(normalized)
    .digest("hex")
    .slice(0, 10);
  return `${base}-${hash}`;
}

export interface HashTreeCacheEntry {
  mtimeMs: number;
  ctimeMs: number;
  size: number;
  hash: string;
  /** Timestamp when this entry's hash was verified. */
  hashedAt: number;
}

export type HashTreeCache = Map<string, HashTreeCacheEntry>;

export interface HashTreeOptions {
  /** Absolute paths whose subtrees are ignored (e.g. the staging root itself). */
  excludeAbsRoots?: readonly string[];
  /**
   * Optional per-tree stat cache. Entries are only reused when mtime/ctime/size
   * match and the file has been stable for a short grace period, so rapid edits
   * within the filesystem timestamp granularity are still re-hashed.
   */
  cache?: HashTreeCache;
}

/** Files touched more recently than this are always re-hashed (racy-clean). */
const HASH_CACHE_MIN_AGE_MS = 250;

/**
 * Hashes every included regular file under `root`, keyed by POSIX relative path.
 * Symlinks (including node_modules junctions) are not followed, and excluded
 * names are skipped, so the result describes source content only.
 */
export function hashTree(
  root: string,
  options: HashTreeOptions = {},
): Map<string, string> {
  const out = new Map<string, string>();
  const cache = options.cache;
  const now = Date.now();
  const seen = cache ? new Set<string>() : null;
  const walk = (absDir: string, relDir: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code !== "ENOENT") {
        console.warn(
          `[doppo] workspace sync: failed to read directory ${absDir}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      return;
    }
    for (const entry of entries) {
      const abs = path.join(absDir, entry.name);
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
      if (isUnderAny(abs, options.excludeAbsRoots)) continue;
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (isExcludedName(entry.name)) continue;
        walk(abs, rel);
      } else if (entry.isFile()) {
        if (isExcludedName(entry.name)) continue;
        try {
          let hash: string | null = null;
          if (cache) {
            let stat: fs.Stats;
            try {
              stat = fs.statSync(abs);
            } catch {
              continue;
            }
            seen?.add(rel);
            const cached = cache.get(rel);
            if (
              cached &&
              cached.size === stat.size &&
              cached.mtimeMs === stat.mtimeMs &&
              cached.ctimeMs === stat.ctimeMs &&
              // Racy-clean guard: only trust the stat signature if the file was
              // already older than the timestamp granularity when we hashed it.
              // Freshly hashed files are re-verified once before caching.
              cached.hashedAt - cached.mtimeMs > HASH_CACHE_MIN_AGE_MS
            ) {
              hash = cached.hash;
            } else {
              hash = sha256File(abs);
              cache.set(rel, {
                mtimeMs: stat.mtimeMs,
                ctimeMs: stat.ctimeMs,
                size: stat.size,
                hash,
                hashedAt: now,
              });
            }
          } else {
            hash = sha256File(abs);
          }
          out.set(rel, hash);
        } catch (err) {
          // Surface real read failures instead of treating the file as if it
          // did not exist (which would make a later diff bogus).
          const code = (err as NodeJS.ErrnoException | null)?.code;
          if (code !== "ENOENT") {
            console.warn(
              `[doppo] workspace sync: failed to hash ${abs}: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
      }
    }
  };
  walk(root, "");
  if (cache && seen) {
    for (const key of cache.keys()) {
      if (!seen.has(key)) cache.delete(key);
    }
  }
  return out;
}

function linkNodeModules(srcAbs: string, dstAbs: string): void {
  try {
    fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
    fs.symlinkSync(
      path.resolve(srcAbs),
      dstAbs,
      process.platform === "win32" ? "junction" : "dir",
    );
  } catch {
    // A junction may already exist or creation may be unsupported; skip.
  }
}

/**
 * Recursively copies `src` into `dst`, skipping excluded names and linking any
 * `node_modules` directory with a junction (Windows, no admin required) or a
 * directory symlink elsewhere, so `npm test`/`tsc` run inside staging.
 */
export function copyTree(
  src: string,
  dst: string,
  options: HashTreeOptions = {},
): void {
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(src, { withFileTypes: true });
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      console.warn(
        `[doppo] workspace sync: failed to read directory ${src}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    return;
  }
  fs.mkdirSync(dst, { recursive: true });
  for (const entry of entries) {
    const srcAbs = path.join(src, entry.name);
    const dstAbs = path.join(dst, entry.name);
    if (isUnderAny(srcAbs, options.excludeAbsRoots)) continue;
    if (entry.name.toLowerCase() === STAGING_MARKER.toLowerCase()) continue;

    // Symlinks are skipped BEFORE the node_modules special case so a symlinked
    // `node_modules` is never linked through (or followed) unsafely.
    if (entry.isSymbolicLink()) continue;
    if (isNodeModulesName(entry.name)) {
      linkNodeModules(srcAbs, dstAbs);
      continue;
    }
    if (isExcludedName(entry.name)) continue;

    if (entry.isDirectory()) {
      copyTree(srcAbs, dstAbs, options);
    } else if (entry.isFile()) {
      try {
        fs.copyFileSync(srcAbs, dstAbs);
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | null)?.code;
        if (code !== "ENOENT") {
          console.warn(
            `[doppo] workspace sync: failed to copy ${srcAbs}: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }
  }
}

export type ChangeStatus = "added" | "modified" | "deleted";

export type ExecutionRiskCategory =
  | "package_manifest"
  | "lockfile"
  | "package_manager_config"
  | "ci_workflow"
  | "shell_script"
  | "git_hook_or_config"
  | "editor_or_build_task";

export interface ExecutionRisk {
  category: ExecutionRiskCategory;
  reason: string;
}

const PACKAGE_MANIFEST_NAMES = new Set([
  "package.json",
  "pyproject.toml",
  "setup.py",
  "setup.cfg",
  "cargo.toml",
  "go.mod",
  "gemfile",
  "composer.json",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "cmakelists.txt",
  "meson.build",
]);

const LOCKFILE_NAMES = new Set([
  "package-lock.json",
  "npm-shrinkwrap.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lock",
  "bun.lockb",
  "poetry.lock",
  "uv.lock",
  "pipfile.lock",
  "cargo.lock",
  "composer.lock",
  "gemfile.lock",
]);

const PKG_MANAGER_CONFIG_NAMES = new Set([
  ".npmrc",
  ".yarnrc",
  ".yarnrc.yml",
  ".yarnrc.yaml",
  ".pnpmfile.cjs",
  "pnpm-workspace.yaml",
  ".pypirc",
  "pip.conf",
  ".pip.conf",
  ".envrc",
]);

const SHELL_SCRIPT_EXTS = new Set([
  ".sh",
  ".bash",
  ".zsh",
  ".ksh",
  ".csh",
  ".fish",
  ".ps1",
  ".psm1",
  ".psd1",
  ".bat",
  ".cmd",
  ".vbs",
  ".wsf",
]);

const BUILD_SCRIPT_NAMES = new Set([
  "makefile",
  "gnumakefile",
  "justfile",
  "taskfile.yml",
  "taskfile.yaml",
]);

/**
 * Classifies whether a staged relative path carries host execution risk when
 * copied into Source (lifecycle scripts, lockfiles, package-manager registries,
 * CI workflows, shell/PowerShell scripts, git hooks, or IDE task runners).
 */
export function classifyExecutionRisk(relPosixPath: string): ExecutionRisk | null {
  const normalized = relPosixPath.replace(/\\/g, "/").replace(/^\/+/, "");
  const lower = normalized.toLowerCase();
  const base = path.posix.basename(lower);
  const ext = path.posix.extname(base);

  if (PACKAGE_MANIFEST_NAMES.has(base)) {
    return {
      category: "package_manifest",
      reason: `Package manifest (${base}) can define install/build lifecycle hooks`,
    };
  }
  if (LOCKFILE_NAMES.has(base)) {
    return {
      category: "lockfile",
      reason: `Dependency lockfile (${base}) controls resolved package integrity and sources`,
    };
  }
  if (
    PKG_MANAGER_CONFIG_NAMES.has(base) ||
    lower === ".cargo/config" ||
    lower === ".cargo/config.toml" ||
    lower.endsWith("/.cargo/config") ||
    lower.endsWith("/.cargo/config.toml")
  ) {
    return {
      category: "package_manager_config",
      reason: `Package manager or environment config (${base}) can redirect registries or run hooks`,
    };
  }
  if (
    lower.startsWith(".github/workflows/") ||
    lower.startsWith(".github/actions/") ||
    lower.startsWith(".circleci/") ||
    lower === ".gitlab-ci.yml" ||
    base === "jenkinsfile" ||
    base === "dockerfile" ||
    base.startsWith("dockerfile.") ||
    base === "docker-compose.yml" ||
    base === "docker-compose.yaml" ||
    base === "compose.yml" ||
    base === "compose.yaml"
  ) {
    return {
      category: "ci_workflow",
      reason: `CI/container workflow definition (${normalized}) executes commands in automation`,
    };
  }
  if (
    lower.startsWith(".husky/") ||
    lower.startsWith(".githooks/") ||
    lower.includes("/.husky/") ||
    lower.includes("/.githooks/")
  ) {
    return {
      category: "git_hook_or_config",
      reason: `Git hook script (${normalized}) runs automatically on git operations`,
    };
  }
  if (
    lower === ".vscode/tasks.json" ||
    lower === ".vscode/launch.json" ||
    lower === ".vscode/settings.json"
  ) {
    return {
      category: "editor_or_build_task",
      reason: `Editor task/workspace configuration (${normalized}) can trigger host commands`,
    };
  }
  if (SHELL_SCRIPT_EXTS.has(ext) || BUILD_SCRIPT_NAMES.has(base)) {
    return {
      category: "shell_script",
      reason: `Executable shell or build script (${base}) runs host commands directly`,
    };
  }
  return null;
}

export interface PendingChange {
  /** POSIX path relative to the project root. */
  path: string;
  status: ChangeStatus;
  /** Source changed since baseline (external edit) — accepting would clobber it. */
  conflict: boolean;
  binary: boolean;
  /** Unified diff (source → staging), or null for binary/oversized files. */
  diff: string | null;
  /** Present when copying this file to Source introduces host execution risk. */
  executionRisk?: ExecutionRisk;
}

export interface AcceptChangesOptions {
  /**
   * Controls whether host execution-risk files may be accepted.
   * Defaults to `false` when `paths` is omitted (bulk / auto-apply) and
   * `true` when explicit per-file `paths` are provided by user approval.
   */
  allowExecutionRisk?: boolean;
}

export interface SyncConflict {
  path: string;
  reason: string;
}

export interface SyncResult {
  changed: string[];
  conflicts: SyncConflict[];
}

interface WorkspaceSyncOptions {
  sourceDir: string;
  stagingDir: string;
  excludeAbsRoots?: readonly string[];
  baseline?: Map<string, string>;
}

function splitLines(text: string): string[] {
  if (text === "") return [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  return lines;
}

/**
 * Hard cap on a single file read for diffing. Larger files are treated as
 * binary (no diff) so a huge file cannot exhaust memory or block the event loop.
 */
export const MAX_DIFF_FILE_BYTES = 2 * 1024 * 1024;

function readText(absPath: string): { text: string; binary: boolean } {
  // Check the size before reading so an oversized file is never loaded at all.
  let stat: fs.Stats;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return { text: "", binary: true };
  }
  if (!stat.isFile() || stat.size > MAX_DIFF_FILE_BYTES) {
    return { text: "", binary: true };
  }
  let buf: Buffer;
  try {
    buf = fs.readFileSync(absPath);
  } catch {
    return { text: "", binary: true };
  }
  if (buf.includes(0)) return { text: "", binary: true };
  return { text: buf.toString("utf8"), binary: false };
}

type Op = { type: " " | "-" | "+"; text: string };
const MAX_DIFF_LINES = 100_000;

function computeOps(a: string[], b: string[], maxCells: number): Op[] | null {
  if (a.length === 0 && b.length === 0) return [];
  if (a.length * b.length > maxCells) return null;
  const n = a.length;
  const m = b.length;
  // dp[i][j] = LCS length of a[i:] and b[j:].
  const dp: number[][] = Array.from({ length: n + 1 }, () =>
    new Array<number>(m + 1).fill(0),
  );
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      dp[i]![j] =
        a[i] === b[j] ? dp[i + 1]![j + 1]! + 1 : Math.max(dp[i + 1]![j]!, dp[i]![j + 1]!);
    }
  }
  const ops: Op[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      ops.push({ type: " ", text: a[i]! });
      i++;
      j++;
    } else if (dp[i + 1]![j]! >= dp[i]![j + 1]!) {
      ops.push({ type: "-", text: a[i]! });
      i++;
    } else {
      ops.push({ type: "+", text: b[j]! });
      j++;
    }
  }
  while (i < n) ops.push({ type: "-", text: a[i++]! });
  while (j < m) ops.push({ type: "+", text: b[j++]! });
  return ops;
}

/**
 * Produces a standard unified diff between `oldText` (source) and `newText`
 * (staging). Returns "" when identical. For very large inputs it degrades to a
 * placeholder rather than an O(n*m) hang.
 */
export function createUnifiedDiff(
  oldText: string,
  newText: string,
  filePath: string,
  options: { context?: number; maxCells?: number } = {},
): string {
  if (oldText === newText) return "";
  const context = options.context ?? 3;
  const maxCells = options.maxCells ?? 4_000_000;
  const a = splitLines(oldText);
  const b = splitLines(newText);
  // Only the changed middle requires LCS. Keep enough matching lines on
  // either side for hunk context, even when the original file is very long.
  let prefix = 0;
  while (prefix < a.length && prefix < b.length && a[prefix] === b[prefix]) prefix++;
  let oldEnd = a.length;
  let newEnd = b.length;
  while (oldEnd > prefix && newEnd > prefix && a[oldEnd - 1] === b[newEnd - 1]) {
    oldEnd--;
    newEnd--;
  }

  const header = `--- a/${filePath}\n+++ b/${filePath}`;
  const middle = oldEnd - prefix + newEnd - prefix <= MAX_DIFF_LINES
    ? computeOps(a.slice(prefix, oldEnd), b.slice(prefix, newEnd), maxCells)
    : null;
  if (!middle) {
    return `${header}\n@@ -1,${a.length} +1,${b.length} @@\n(diff omitted: file too large)`;
  }
  const offset = Math.max(0, prefix - context);
  const ops: Op[] = [
    ...a.slice(offset, prefix).map((line): Op => ({ type: " ", text: line })),
    ...middle,
    ...a.slice(oldEnd, oldEnd + context).map((line): Op => ({ type: " ", text: line })),
  ];

  const changedIdx = ops
    .map((op, idx) => (op.type === " " ? -1 : idx))
    .filter((idx) => idx >= 0);
  if (changedIdx.length === 0) return "";

  // Build context ranges and merge overlaps.
  const ranges: Array<[number, number]> = [];
  for (const idx of changedIdx) {
    const start = Math.max(0, idx - context);
    const end = Math.min(ops.length - 1, idx + context);
    const last = ranges[ranges.length - 1];
    if (last && start <= last[1] + 1) {
      last[1] = Math.max(last[1], end);
    } else {
      ranges.push([start, end]);
    }
  }

  const hunkLines: string[] = [header];
  let oldBefore = offset;
  let newBefore = offset;
  let cursor = 0;
  for (const [start, end] of ranges) {
    while (cursor < start) {
      const op = ops[cursor++]!;
      if (op.type !== "+") oldBefore++;
      if (op.type !== "-") newBefore++;
    }
    let oldCount = 0;
    let newCount = 0;
    const body: string[] = [];
    for (let k = start; k <= end; k++) {
      const op = ops[k]!;
      if (op.type !== "+") oldCount++;
      if (op.type !== "-") newCount++;
      body.push(`${op.type}${op.text}`);
    }
    const oldStart = oldCount === 0 ? oldBefore : oldBefore + 1;
    const newStart = newCount === 0 ? newBefore : newBefore + 1;
    hunkLines.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`, body.join("\n"));
    oldBefore += oldCount;
    newBefore += newCount;
    cursor = end + 1;
  }
  return `${hunkLines.join("\n")}\n`;
}

/**
 * Shadow staging workspace: a disposable copy of a Source folder that the agent
 * edits, with an explicit accept/reject flow back into Source. Never writes to
 * Source except during accept/resync.
 */
export class WorkspaceSync {
  readonly sourceDir: string;
  readonly stagingDir: string;
  readonly projectId: string;
  private readonly excludeAbsRoots: readonly string[];
  private baseline: Map<string, string>;
  private sourceHashCache: HashTreeCache = new Map();
  private stagingHashCache: HashTreeCache = new Map();

  constructor(options: WorkspaceSyncOptions) {
    this.sourceDir = path.resolve(options.sourceDir);
    this.stagingDir = path.resolve(options.stagingDir);
    this.excludeAbsRoots = (options.excludeAbsRoots ?? []).map((p) => path.resolve(p));
    this.baseline = options.baseline ?? new Map();
    this.projectId = path.basename(this.stagingDir);
  }

  /**
   * Strict verification of the staging marker written by `build()`/`resync()`:
   * it must exist as a regular file inside `stagingDir` and reference this
   * sync's `sourceDir`. A missing, replaced, or foreign marker means the staging
   * copy was emptied, swapped, or never initialized by us; trusting the
   * staging->source diff in that state would report every Source file as
   * "deleted" and `accept()` would mass-delete Source. Returns an `Error`
   * describing the failure, or `null` when the staging copy is verified.
   */
  private verifyStagingMarker(): Error | null {
    const markerPath = path.join(this.stagingDir, STAGING_MARKER);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(markerPath);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code ?? "unknown";
      return new Error(
        `staging marker is missing (code=${code}); staging workspace is emptied, replaced, or uninitialized`,
      );
    }
    if (!stat.isFile()) {
      return new Error(
        "staging marker is not a regular file; staging workspace is not trustworthy",
      );
    }
    if (stat.size > 64 * 1024) {
      return new Error("staging marker is implausibly large; refusing to trust it");
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(fs.readFileSync(markerPath, "utf8"));
    } catch {
      return new Error("staging marker is corrupt; staging workspace is not trustworthy");
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return new Error("staging marker is corrupt; staging workspace is not trustworthy");
    }
    const markerSource = (parsed as Record<string, unknown>).sourcePath;
    if (typeof markerSource !== "string") {
      return new Error("staging marker has no sourcePath; staging workspace is not trustworthy");
    }
    const markerResolved = path.resolve(markerSource);
    if (
      markerResolved !== this.sourceDir &&
      normalizeFsPath(markerResolved) !== normalizeFsPath(this.sourceDir)
    ) {
      return new Error(
        `staging marker source ${markerResolved} does not match this source directory (${this.sourceDir})`,
      );
    }
    return null;
  }

  /**
   * Builds a fresh staging copy under `stagingRoot/<project-id>` and records the
   * baseline hashes of Source at this instant.
   */
  static build(sourceDir: string, stagingRoot: string): WorkspaceSync {
    const source = path.resolve(sourceDir);
    const root = path.resolve(stagingRoot);
    const projectId = computeProjectId(source);
    const stagingDir = path.join(root, projectId);
    const excludeAbsRoots = [root];

    safeRemoveTree(stagingDir);
    fs.mkdirSync(stagingDir, { recursive: true });
    copyTree(source, stagingDir, { excludeAbsRoots });
    fs.writeFileSync(
      path.join(stagingDir, STAGING_MARKER),
      JSON.stringify({ sourcePath: source, projectId }, null, 2),
      "utf8",
    );

    // Hash the staging copy (not Source directly) so the baseline exactly
    // matches the content the agent starts from.
    const stagingHashCache: HashTreeCache = new Map();
    const baseline = hashTree(stagingDir, { cache: stagingHashCache });
    const sync = new WorkspaceSync({ sourceDir: source, stagingDir, excludeAbsRoots, baseline });
    sync.stagingHashCache = stagingHashCache;
    return sync;
  }

  getBaseline(): Record<string, string> {
    return Object.fromEntries(this.baseline);
  }

  /**
   * Computes pending changes between staging (agent) and source (production).
   * Pass `{ includeDiff: false }` to skip reading file bodies and building unified
   * diffs; accept/reject only need the change list and conflict flags.
   */
  getChanges(options: { includeDiff?: boolean } = {}): PendingChange[] {
    // Fail closed: without a verified staging marker the staging->source diff
    // would be garbage (typically "every Source file deleted"), so refuse to
    // report it instead of listing bogus deletions.
    const markerError = this.verifyStagingMarker();
    if (markerError) throw markerError;
    const includeDiff = options.includeDiff !== false;
    const sourceMap = hashTree(this.sourceDir, {
      excludeAbsRoots: this.excludeAbsRoots,
      cache: this.sourceHashCache,
    });
    const stagingMap = hashTree(this.stagingDir, { cache: this.stagingHashCache });
    const all = new Set<string>([...sourceMap.keys(), ...stagingMap.keys()]);
    const changes: PendingChange[] = [];

    for (const rel of [...all].sort()) {
      const sourceHash = sourceMap.get(rel);
      const stagingHash = stagingMap.get(rel);
      if (sourceHash === stagingHash) continue;

      let status: ChangeStatus;
      if (stagingHash !== undefined && sourceHash === undefined) status = "added";
      else if (sourceHash !== undefined && stagingHash === undefined) status = "deleted";
      else status = "modified";

      // External edit guard: has Source changed since we recorded the baseline?
      const baseHash = this.baseline.get(rel);
      const conflict = (sourceHash ?? null) !== (baseHash ?? null);

      let binary = false;
      let diff: string | null = null;
      if (includeDiff) {
        const srcAbs = path.join(this.sourceDir, rel);
        const dstAbs = path.join(this.stagingDir, rel);
        const oldSide = sourceHash !== undefined ? readText(srcAbs) : { text: "", binary: false };
        const newSide = stagingHash !== undefined ? readText(dstAbs) : { text: "", binary: false };
        binary = oldSide.binary || newSide.binary;
        diff = binary ? null : createUnifiedDiff(oldSide.text, newSide.text, rel);
      }

      const executionRisk = classifyExecutionRisk(rel);
      changes.push({
        path: rel,
        status,
        conflict,
        binary,
        diff: diff || null,
        ...(executionRisk ? { executionRisk } : {}),
      });
    }
    return changes;
  }

  private stagingExists(): boolean {
    try {
      return fs.statSync(this.stagingDir).isDirectory();
    } catch {
      return false;
    }
  }

  private sourceExists(): boolean {
    try {
      return fs.statSync(this.sourceDir).isDirectory();
    } catch {
      return false;
    }
  }

  private selectChanges(paths?: readonly string[]): PendingChange[] {
    // Diffs are irrelevant for accept/reject; skip the O(n*m) LCS work.
    if (paths !== undefined && paths.length === 0) return [];
    const changes = this.getChanges({ includeDiff: false });
    if (paths === undefined) return changes;
    const normalizeRel = (p: string): string => {
      const posix = p.replace(/\\/g, "/");
      return process.platform === "win32" ? posix.toLowerCase() : posix;
    };
    const wanted = new Set(paths.map(normalizeRel));
    return changes.filter((c) => wanted.has(normalizeRel(c.path)));
  }

  /**
   * Applies selected pending changes from staging to Source. Refuses files whose
   * Source content changed since the baseline (external edits) and reports them
   * as conflicts instead of overwriting. Bulk/auto-apply (`paths === undefined`)
   * also holds back host execution-risk files unless `allowExecutionRisk: true`
   * is explicitly supplied.
   */
  accept(paths?: readonly string[], options?: AcceptChangesOptions): SyncResult {
    const allowExecutionRisk = options?.allowExecutionRisk ?? (paths !== undefined);
    const changed: string[] = [];
    const conflicts: SyncConflict[] = [];
    // Safety: with the staging copy gone, every Source file looks "deleted".
    // Applying that would wipe Source, so refuse instead of trusting the diff.
    if (!this.stagingExists()) {
      return {
        changed,
        conflicts: [
          {
            path: ".",
            reason: "staging workspace is missing; refusing to apply changes",
          },
        ],
      };
    }
    // Fail closed: the staging directory exists but is not a verified copy of
    // this Source (emptied, replaced, or uninitialized). Applying the diff now
    // would mass-delete Source, so throw instead.
    const markerError = this.verifyStagingMarker();
    if (markerError) throw markerError;
    // A marker file can survive the staging copy being emptied (or be
    // recreated by hand), which would report EVERY baseline file as deleted.
    // Bulk accept must refuse that mass deletion instead of wiping Source;
    // an explicit per-file `accept(paths)` selection stays allowed.
    if (paths === undefined) {
      const stagingHashes = hashTree(this.stagingDir, { cache: this.stagingHashCache });
      if (this.baseline.size >= 2 && stagingHashes.size === 0) {
        throw new Error(
          "Staging directory appears emptied (all baseline files missing); refusing mass deletion.",
        );
      }
    }
    if (!this.sourceExists()) {
      return {
        changed,
        conflicts: [
          {
            path: ".",
            reason: "source directory is missing; refusing to apply changes",
          },
        ],
      };
    }
    const selected = this.selectChanges(paths);
    // Process deletions BEFORE additions/modifications so:
    //  1. Case-only renames (`a.ts` -> `A.ts`) on case-insensitive filesystems
    //     delete the old entry before creating the new casing (preventing data loss).
    //  2. Dir->File and File->Dir replacements cleanly remove selected children
    //     first, leaving behind only unselected/excluded/conflicted entries.
    const ordered = [
      ...selected.filter((c) => c.status === "deleted"),
      ...selected.filter((c) => c.status !== "deleted"),
    ];
    for (const change of ordered) {
      if (!allowExecutionRisk && change.executionRisk) {
        conflicts.push({
          path: change.path,
          reason: `execution-risk file held back from auto/bulk apply (${change.executionRisk.category}: ${change.executionRisk.reason})`,
        });
        continue;
      }
      if (change.conflict) {
        conflicts.push({
          path: change.path,
          reason: "source changed since last sync; refusing to overwrite",
        });
        continue;
      }
      const srcAbs = path.join(this.sourceDir, change.path);
      const dstAbs = path.join(this.stagingDir, change.path);
      // Never write/delete through a symlink/junction in Source.
      if (hasSymlinkOnPath(this.sourceDir, srcAbs)) {
        conflicts.push({
          path: change.path,
          reason: "refusing to write through a symlink/junction",
        });
        continue;
      }
      // Never treat a staging symlink as a real file or clean deletion.
      if (hasSymlinkOnPath(this.stagingDir, dstAbs)) {
        conflicts.push({
          path: change.path,
          reason: "refusing to sync a symlink/junction from staging",
        });
        continue;
      }
      // TOCTOU guard: re-check the Source hash immediately before mutating so
      // an external edit made after getChanges() (between the diff and this
      // write) is reported as a conflict instead of silently overwritten.
      let currentSourceHash: string | null;
      try {
        currentSourceHash = sha256File(srcAbs);
      } catch {
        currentSourceHash = null;
      }
      if (currentSourceHash !== (this.baseline.get(change.path) ?? null)) {
        conflicts.push({
          path: change.path,
          reason: "source changed since changes were computed; refusing to overwrite",
        });
        continue;
      }
      try {
        if (change.status === "deleted") {
          fs.rmSync(srcAbs, { force: true });
          this.baseline.delete(change.path);
          // A deleted nested file can leave its (now empty) parent directories
          // behind in Source; prune them so accept truly mirrors staging.
          pruneEmptyDirs(path.dirname(srcAbs), this.sourceDir);
        } else {
          if (change.status === "added" && hasCaseConflictInDir(this.sourceDir, change.path)) {
            conflicts.push({
              path: change.path,
              reason: "case-conflicting file already exists in source; refusing to overwrite",
            });
            continue;
          }
          // The staging side may be a file where Source still has a directory
          // (file <-> directory type change). Only remove the directory if no
          // unselected, conflicted, excluded, or symlinked entries remain inside.
          const srcStat = lstatOrNull(srcAbs);
          if (srcStat && srcStat.isDirectory() && !srcStat.isSymbolicLink()) {
            if (!isSafeEmptyDirTree(srcAbs)) {
              conflicts.push({
                path: change.path,
                reason:
                  "source directory still contains unselected, conflicted, excluded, or symlinked files; refusing to replace with a file",
              });
              continue;
            }
            safeRemoveTree(srcAbs);
          }
          fs.mkdirSync(path.dirname(srcAbs), { recursive: true });
          atomicCopyFileSync(dstAbs, srcAbs);
          this.baseline.set(change.path, sha256File(srcAbs));
        }
        changed.push(change.path);
      } catch (err) {
        conflicts.push({
          path: change.path,
          reason: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return { changed, conflicts };
  }

  /** Discards selected staging edits by restoring them from Source. */
  reject(paths?: readonly string[]): SyncResult {
    const changed: string[] = [];
    const conflicts: SyncConflict[] = [];
    // Nothing to discard when staging is gone; recreating it here would produce
    // a partial copy (and resurrect the node_modules link as a plain dir).
    if (!this.stagingExists()) {
      return { changed, conflicts: [] };
    }
    // With Source gone, every staged file looks "added" and reject would delete
    // them all. There is nothing to restore from, so leave staging untouched.
    if (!this.sourceExists()) {
      return {
        changed,
        conflicts: [
          {
            path: ".",
            reason: "source directory is missing; refusing to discard staging",
          },
        ],
      };
    }
    const selected = this.selectChanges(paths);
    // Remove staged-only additions before restoring files from Source so
    // case-only renames and file<->dir reverts resolve without clobbering.
    const ordered = [
      ...selected.filter((c) => c.status === "added"),
      ...selected.filter((c) => c.status !== "added"),
    ];
    for (const change of ordered) {
      const srcAbs = path.join(this.sourceDir, change.path);
      const dstAbs = path.join(this.stagingDir, change.path);
      // Never restore/delete through a symlink/junction in staging or Source.
      if (hasSymlinkOnPath(this.stagingDir, dstAbs)) {
        conflicts.push({
          path: change.path,
          reason: "refusing to write through a symlink/junction",
        });
        continue;
      }
      if (hasSymlinkOnPath(this.sourceDir, srcAbs)) {
        conflicts.push({
          path: change.path,
          reason: "refusing to read through a source symlink/junction",
        });
        continue;
      }
      try {
        const srcStat = lstatOrNull(srcAbs);
        if (srcStat && srcStat.isFile() && !srcStat.isSymbolicLink()) {
          // The staging side may be a directory where Source has a file (type
          // change); only remove it when no unselected/excluded/symlinked entries remain.
          const dstStat = lstatOrNull(dstAbs);
          if (dstStat && dstStat.isDirectory() && !dstStat.isSymbolicLink()) {
            if (!isSafeEmptyDirTree(dstAbs)) {
              conflicts.push({
                path: change.path,
                reason:
                  "staging directory still contains unselected, excluded, or symlinked files; refusing to replace with a file",
              });
              continue;
            }
            safeRemoveTree(dstAbs);
          }
          fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
          atomicCopyFileSync(srcAbs, dstAbs);
          this.baseline.set(change.path, sha256File(srcAbs));
        } else {
          // Source has no file here (it may instead be a directory). Remove the
          // staged file; a Source directory's children are restored by their
          // own "deleted" entries.
          const dstStat = lstatOrNull(dstAbs);
          if (dstStat && dstStat.isDirectory() && !dstStat.isSymbolicLink()) {
            if (!isSafeEmptyDirTree(dstAbs)) {
              conflicts.push({
                path: change.path,
                reason:
                  "staging directory still contains files; refusing to delete directory",
              });
              continue;
            }
            safeRemoveTree(dstAbs);
          } else {
            fs.rmSync(dstAbs, { force: true });
          }
          this.baseline.delete(change.path);
          pruneEmptyDirs(path.dirname(dstAbs), this.stagingDir);
        }
        changed.push(change.path);
      } catch (err) {
        conflicts.push({
          path: change.path,
          reason: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return { changed, conflicts };
  }

  /** Rebuilds staging from the latest Source and refreshes the baseline. */
  resync(): void {
    // If Source vanished, wiping staging would destroy the only remaining copy
    // of the agent's work; leave it untouched instead.
    try {
      if (!fs.statSync(this.sourceDir).isDirectory()) return;
    } catch {
      return;
    }
    safeRemoveTree(this.stagingDir);
    fs.mkdirSync(this.stagingDir, { recursive: true });
    copyTree(this.sourceDir, this.stagingDir, { excludeAbsRoots: this.excludeAbsRoots });
    fs.writeFileSync(
      path.join(this.stagingDir, STAGING_MARKER),
      JSON.stringify({ sourcePath: this.sourceDir, projectId: this.projectId }, null, 2),
      "utf8",
    );
    const stagingHashCache: HashTreeCache = new Map();
    this.baseline = hashTree(this.stagingDir, { cache: stagingHashCache });
    this.stagingHashCache = stagingHashCache;
    this.sourceHashCache.clear();
  }
}
