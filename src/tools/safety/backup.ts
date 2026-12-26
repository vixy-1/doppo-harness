import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import {
  isWithinRoot,
  resolveRealPathThroughLinks,
  resolveSafePath,
} from "./path-utils.js";

const BACKUP_DIR_NAME = ".harness-backups";

export { resolveSafePath };

function sanitizeRelPath(rootDir: string, filePath: string): string {
  const rel = path.relative(rootDir, filePath) || path.basename(filePath);
  return rel.replace(/[^a-zA-Z0-9._-]+/g, "_");
}

/**
 * Saves a timestamped snapshot of `filePath` under `<rootDir>/.harness-backups/`.
 */
export async function createBackup(
  filePath: string,
  rootDir: string,
): Promise<string> {
  const backupDir = path.join(rootDir, BACKUP_DIR_NAME);
  // Fail closed if `.harness-backups` is a symlink/junction or resolves outside rootDir.
  const realRoot = resolveRealPathThroughLinks(rootDir);
  const realBackupDir = resolveRealPathThroughLinks(backupDir);
  if (!isWithinRoot(realRoot, realBackupDir)) {
    throw new Error(
      `backup path blocked: ${backupDir} resolves outside the workspace root`,
    );
  }
  try {
    const dirStat = await fs.lstat(backupDir);
    if (dirStat.isSymbolicLink()) {
      throw new Error(
        `backup path blocked: ${backupDir} must not be a symbolic link`,
      );
    }
  } catch (err) {
    const code =
      typeof err === "object" && err !== null
        ? (err as { code?: unknown }).code
        : undefined;
    if (code !== "ENOENT") {
      throw err;
    }
  }
  await fs.mkdir(backupDir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[:.]/g, "-");
  const nonce = crypto.randomBytes(3).toString("hex");
  const safeName = sanitizeRelPath(rootDir, filePath);
  const backupPath = path.join(backupDir, `${stamp}-${nonce}-${safeName}.bak`);
  const content = await fs.readFile(filePath);
  await fs.writeFile(backupPath, content);
  return backupPath;
}

/**
 * Restores `filePath` from a previously created `backupPath`.
 */
export async function restoreBackup(
  backupPath: string,
  filePath: string,
): Promise<void> {
  const content = await fs.readFile(backupPath);
  await fs.writeFile(filePath, content);
}
