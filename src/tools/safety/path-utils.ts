import fs from "node:fs";
import path from "node:path";

/**
 * Canonicalizes a filesystem path for use as a session-cache key. Resolves to an
 * absolute path and, on case-insensitive platforms (Windows), lowercases it so
 * `C:\Foo\a.ts` and `c:\foo\A.TS` map to the same entry.
 */
export function normalizeFsPath(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

/**
 * Whether `target` is the workspace root itself or nested inside it. Uses
 * `path.relative` so `root/../sibling` and absolute escapes are both rejected,
 * while a sibling whose name merely starts with `..` (e.g. `root/..foo`) is not.
 */
export function isWithinRoot(rootDir: string, target: string): boolean {
  const root = path.resolve(rootDir);
  const rel = path.relative(root, path.resolve(target));
  if (rel === "") return true;
  if (path.isAbsolute(rel)) return false;
  return rel !== ".." && !rel.startsWith(`..${path.sep}`);
}

const MAX_SYMLINK_HOPS = 32;

/**
 * Resolves `targetPath` to its true filesystem location while following every
 * symlink/junction along the path — including dangling leaf symlinks whose
 * target does not exist yet (which `fs.realpathSync` fails on with ENOENT).
 * Also expands Windows 8.3 short names (`REALPA~1` → `RealPath`) through
 * `fs.realpathSync`. Throws on symlink loops so they cannot bypass workspace
 * containment.
 */
export function resolveRealPathThroughLinks(
  targetPath: string,
  remainingHops = MAX_SYMLINK_HOPS,
): string {
  const abs = path.resolve(targetPath);
  const parsed = path.parse(abs);
  const relFromRoot = abs.slice(parsed.root.length);
  const segments = relFromRoot.split(/[\\/]+/).filter((s) => s.length > 0);

  let current = parsed.root;
  try {
    current = fs.realpathSync(current);
  } catch (err) {
    // Only tolerate ENOENT on the root itself; permission/loop/IO errors must
    // fail closed so callers cannot fall back to lexical-only checks.
    const code =
      typeof err === "object" && err !== null
        ? (err as { code?: unknown }).code
        : undefined;
    if (code !== "ENOENT") {
      throw err;
    }
  }

  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i]!;
    const candidate = path.join(current, seg);
    let stat: fs.Stats;
    try {
      stat = fs.lstatSync(candidate);
    } catch (err) {
      const code =
        typeof err === "object" && err !== null
          ? (err as { code?: unknown }).code
          : undefined;
      if (code === "ENOENT" || code === "ENOTDIR") {
        // `candidate` does not exist yet (or parent is a non-symlink file),
        // so nothing below it can be a symlink.
        return path.join(current, ...segments.slice(i));
      }
      // Fail closed on EACCES, EPERM, ELOOP, EIO, etc.
      throw err;
    }
    if (stat.isSymbolicLink()) {
      if (remainingHops <= 0) {
        throw new Error(
          `path traversal blocked: too many symbolic links while resolving ${targetPath}`,
        );
      }
      const linkTarget = fs.readlinkSync(candidate);
      const nextBase = path.isAbsolute(linkTarget)
        ? linkTarget
        : path.resolve(current, linkTarget);
      const nextPath =
        i + 1 < segments.length
          ? path.join(nextBase, ...segments.slice(i + 1))
          : nextBase;
      return resolveRealPathThroughLinks(nextPath, remainingHops - 1);
    }
    try {
      current = fs.realpathSync(candidate);
    } catch (err) {
      const code =
        typeof err === "object" && err !== null
          ? (err as { code?: unknown }).code
          : undefined;
      if (code === "ENOENT") {
        return path.join(current, ...segments.slice(i));
      }
      throw err;
    }
  }

  return current;
}

/**
 * Resolves `targetPath` against `rootDir` and refuses any path that escapes the
 * active workspace root, including escapes reached through a symlink or
 * junction (even a dangling leaf symlink). Relative paths resolve under the
 * root; absolute paths are allowed only when they stay inside it. Throws on
 * traversal so the tool registry surfaces a clear `ERROR:` to the model.
 */
export function resolveSafePath(rootDir: string, targetPath: string): string {
  const trimmed = targetPath.trim();
  const resolved = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(rootDir, trimmed);
  if (!isWithinRoot(rootDir, resolved)) {
    throw new Error(
      `path traversal blocked: ${resolved} is outside the workspace root ${path.resolve(rootDir)}`,
    );
  }

  // Re-validate against the real filesystem path. `rootDir` may itself be a
  // symlink (e.g. /tmp on macOS), so resolve its real path first, then confirm
  // the resolved target's real location stays inside it.
  const realRoot = resolveRealPathThroughLinks(rootDir);
  const realTarget = resolveRealPathThroughLinks(resolved);
  if (!isWithinRoot(realRoot, realTarget)) {
    throw new Error(
      `path traversal blocked: ${resolved} resolves outside the workspace root ${path.resolve(rootDir)}`,
    );
  }
  return resolved;
}
