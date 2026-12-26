import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { HarnessTool } from "./registry.js";
import { createBackup, resolveSafePath, restoreBackup } from "./safety/backup.js";
import { evaluateWriteGate } from "./safety/sensitive-paths.js";
import {
  extractErrnoCode,
  formatGateError,
  recordGateDecision,
  type GateDecision,
} from "./safety/pre-tool-gate.js";
import { overwriteReadGuardError } from "./safety/read-guard.js";
import { checkSyntax } from "./safety/syntax-check.js";
import {
  formatDiagnosticsBlock,
  getTypeScriptDiagnostics,
} from "./safety/diagnostics.js";

const WriteFileInputSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  // NOTE: content is raw file data — never trimmed; only bounded.
  content: z.string().max(2_000_000),
});

type WriteFileInput = z.infer<typeof WriteFileInputSchema>;

type FileExistenceCheck =
  | { state: "exists" }
  | { state: "missing" }
  | { state: "indeterminate"; error: string };

async function checkFileExists(filePath: string): Promise<FileExistenceCheck> {
  try {
    await fs.access(filePath);
    return { state: "exists" };
  } catch (err) {
    if (extractErrnoCode(err) === "ENOENT") {
      return { state: "missing" };
    }
    const msg = err instanceof Error ? err.message : String(err);
    return { state: "indeterminate", error: msg };
  }
}

/**
 * Writes text to a file (creating parent directories as needed).
 * Existing files are backed up before writing and rolled back if syntax check fails.
 */
export function createWriteFileTool(): HarnessTool<WriteFileInput> {
  return {
    name: "write_file",
    description:
      "ファイル新規作成・全文上書きの既定ツール（書き込みは bash より常にこちら）。親ディレクトリを自動作成し、既存時はバックアップ作成・構文エラー自動ロールバックを行う。",
    inputSchema: WriteFileInputSchema,
    async execute(args, ctx) {
      const dest = resolveSafePath(ctx.rootDir, args.path);

      const writeGate = evaluateWriteGate(dest, ctx.rootDir);
      if (writeGate.state !== "allow") {
        recordGateDecision(ctx.onGateDecision, "write_file", writeGate);
        return {
          ok: false,
          output:
            writeGate.state === "indeterminate"
              ? formatGateError(writeGate)
              : `ERROR: ${writeGate.reason}`,
        };
      }

      // Overwriting an existing file is a whole-file mutation, so it needs the
      // same read-before-edit guarantee as edit_file (new files need none).
      // Fail closed if existence cannot be determined (EACCES, ELOOP, EIO, ...).
      const existence = await checkFileExists(dest);
      if (existence.state === "indeterminate") {
        const indDecision: GateDecision = {
          state: "indeterminate",
          gate: "read_before_write",
          code: "existence_check_failed",
          reason: `既存ファイル確認に失敗したため書き込みを拒否しました: ${dest}`,
          error: existence.error,
        };
        recordGateDecision(ctx.onGateDecision, "write_file", indDecision);
        return {
          ok: false,
          output: formatGateError(indDecision),
        };
      }
      const existed = existence.state === "exists";
      if (existed) {
        const guard = overwriteReadGuardError(ctx.session, dest, "write_file");
        if (guard) {
          recordGateDecision(ctx.onGateDecision, "write_file", {
            state: "deny",
            gate: "read_before_write",
            code: "unread_existing_file",
            reason: guard,
          });
          return { ok: false, output: guard };
        }
      }

      // Validate in memory BEFORE touching the filesystem so a syntax error
      // never leaves a stray .bak file or an empty parent directory behind.
      const syntax = checkSyntax(dest, args.content);
      if (!syntax.ok) {
        return {
          ok: false,
          output: `ERROR: syntax check failed (rolled back; nothing was written): ${syntax.error}`,
        };
      }
      const skippedNote =
        syntax.skipped === true
          ? `\n(注: 構文チェックはスキップされました${syntax.reason ? `: ${syntax.reason}` : ""})`
          : "";

      await fs.mkdir(path.dirname(dest), { recursive: true });

      const backupPath = existed ? await createBackup(dest, ctx.rootDir) : null;

      try {
        await fs.writeFile(dest, args.content, "utf8");
      } catch (err) {
        // Roll back, and surface a restore failure instead of swallowing it:
        // a file left in a half-written state must be visible to the model.
        const writeMsg = err instanceof Error ? err.message : String(err);
        let restoreNote = "";
        if (backupPath) {
          try {
            await restoreBackup(backupPath, dest);
          } catch (restoreErr) {
            restoreNote = ` [警告: バックアップからの復元にも失敗しました: ${
              restoreErr instanceof Error ? restoreErr.message : String(restoreErr)
            }]`;
          }
        }
        throw new Error(`${writeMsg}${restoreNote}`);
      }

      const bytes = Buffer.byteLength(args.content, "utf8");
      const diagnostics = getTypeScriptDiagnostics(dest, ctx.rootDir);
      const diagnosticBlock = formatDiagnosticsBlock(
        dest,
        ctx.rootDir,
        diagnostics,
      );
      return {
        ok: true,
        output:
          `wrote ${bytes} bytes to ${dest}${backupPath ? ` (backup: ${backupPath})` : ""}` +
          skippedNote +
          diagnosticBlock,
      };
    },
  };
}
