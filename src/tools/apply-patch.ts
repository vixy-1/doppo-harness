import fs from "node:fs/promises";
import { z } from "zod";
import type { HarnessTool } from "./registry.js";
import { createBackup, resolveSafePath, restoreBackup } from "./safety/backup.js";
import { normalizeFsPath } from "./safety/path-utils.js";
import { evaluateWriteGate } from "./safety/sensitive-paths.js";
import { formatGateError, recordGateDecision } from "./safety/pre-tool-gate.js";
import {
  editReadGuardError,
  searchOccurrenceRanges,
} from "./safety/read-guard.js";
import { checkSyntax } from "./safety/syntax-check.js";
import {
  formatDiagnosticsBlock,
  getTypeScriptDiagnostics,
} from "./safety/diagnostics.js";
import {
  applySearchReplace,
  findMatchLineNumbers,
  findNearestMatchSnippet,
} from "./safety/search-replace.js";

const EditSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  // Raw content strings — never trimmed; only bounded.
  search: z.string().min(1).max(200_000),
  replace: z.string().max(500_000),
  replace_all: z.boolean().optional(),
});

const ApplyPatchInputSchema = z.object({
  edits: z.array(EditSchema).min(1).max(200),
});

type ApplyPatchInput = z.infer<typeof ApplyPatchInputSchema>;

interface FileState {
  path: string;
  target: string;
  original: string;
  hasCRLF: boolean;
  contentLf: string;
  replacements: number;
  /** True when any hunk only matched by ignoring trailing whitespace. */
  trimmedFallback: boolean;
  /** True when any hunk only matched by absorbing indentation differences. */
  indentFallback: boolean;
}

interface PreparedWrite {
  state: FileState;
  updated: string;
  backupPath: string;
}

/**
 * Applies many search_replace hunks across one or more files in a single call.
 *
 * Safety mirrors `edit_file`, extended to a transaction across all files:
 * every target must already be read, all hunks are applied in memory first,
 * each changed file is backed up before writing, and a syntax error in any
 * file rolls every file in the batch back to its original contents.
 */
export function createApplyPatchTool(): HarnessTool<ApplyPatchInput> {
  return {
    name: "apply_patch",
    description:
      "複数ファイル・複数箇所編集の既定ツール（編集は bash より常にこちら）。edits 配列で一括適用し、read_file 済み前提・CRLF維持・構文エラー一括ロールバックを行う。単一箇所は edit_file。",
    inputSchema: ApplyPatchInputSchema,
    async execute(args, ctx) {
      const states = new Map<string, FileState>();

      // Phase 1: load + validate every touched file, then apply hunks in memory.
      for (const edit of args.edits) {
        const target = resolveSafePath(ctx.rootDir, edit.path);
        const key = normalizeFsPath(target);

        const writeGate = evaluateWriteGate(target, ctx.rootDir);
        if (writeGate.state !== "allow") {
          recordGateDecision(ctx.onGateDecision, "apply_patch", writeGate);
          const msg =
            writeGate.state === "indeterminate"
              ? formatGateError(writeGate)
              : `ERROR: ${writeGate.reason}`;
          return {
            ok: false,
            output: `${msg}\n(apply_patch: no files were modified)`,
            meta: { failureCategory: "guard_rejected" },
          };
        }

        let state = states.get(key);
        if (!state) {
          let original: string;
          try {
            original = await fs.readFile(target, "utf8");
          } catch {
            return {
              ok: false,
              output: `ERROR: file not found: ${target}. Create it with write_file first.`,
            };
          }
          const hasCRLF = original.includes("\r\n");
          state = {
            path: edit.path,
            target,
            original,
            hasCRLF,
            contentLf: hasCRLF ? original.replace(/\r\n/g, "\n") : original,
            replacements: 0,
            trimmedFallback: false,
            indentFallback: false,
          };
          states.set(key, state);
        }

        const search = edit.search.replace(/\r\n/g, "\n");
        const replace = edit.replace.replace(/\r\n/g, "\n");
        const scan = searchOccurrenceRanges(state.contentLf, search);
        const result = applySearchReplace(
          state.contentLf,
          search,
          replace,
          Boolean(edit.replace_all),
        );
        if (!result.ok) {
          const hintText =
            result.hints.length > 0
              ? `\n近い行:\n${result.hints.join("\n")}`
              : "";
          let extra = "";
          let failureCategory: "not_found" | "ambiguous" | "indent_only" =
            result.failureReason === "ambiguous" ? "ambiguous" : "not_found";
          if (result.error.includes("not found")) {
            const snippet = findNearestMatchSnippet(state.contentLf, search);
            if (snippet) {
              if (snippet.includes("空白・インデントの差異のみ")) {
                failureCategory = "indent_only";
              }
              extra =
                `\n\n${snippet}\n` +
                "上記の実ファイル行をそのまま search にコピーして再試行してください。";
            }
          } else if (result.error.includes("複数箇所")) {
            const matchLines =
              result.matchLines && result.matchLines.length > 0
                ? result.matchLines
                : findMatchLineNumbers(state.contentLf, search);
            if (matchLines.length > 0) {
              extra = `\n一致した行: ${matchLines
                .map((n) => `L${n}`)
                .join(", ")}`;
            }
          }
          return {
            ok: false,
            output: `ERROR: ${result.error} (${target})${hintText}${extra}\n(apply_patch: no files were modified)`,
            meta: { failureCategory },
          };
        }
        // Read-before-edit: the target file, or every hunk's line range, must
        // have been read this session.
        const effectiveRanges = scan.truncated
          ? []
          : result.matchedRanges && result.matchedRanges.length > 0
            ? result.matchedRanges
            : scan.ranges;
        const readGuard = editReadGuardError(
          ctx.session,
          target,
          "apply_patch",
          effectiveRanges,
          scan.truncated
            ? "一致箇所が多すぎて編集対象行を特定できない"
            : result.indentFallback
              ? "インデント差異を吸収した編集対象行が未読"
              : result.trimmedFallback
                ? "末尾空白を無視した編集対象行が未読"
                : "編集対象の行範囲が未読",
        );
        if (readGuard) {
          return {
            ok: false,
            output: `${readGuard}\n(apply_patch: no files were modified)`,
            meta: { failureCategory: "guard_rejected" },
          };
        }

        if (result.trimmedFallback) state.trimmedFallback = true;
        if (result.indentFallback) state.indentFallback = true;
        state.contentLf = result.updated;
        state.replacements += result.replaced;
      }

      // Phase 2: syntax-check every file that actually changes BEFORE writing
      // anything. Files whose hunks leave the content byte-identical are skipped
      // entirely so we never create a pointless backup or touch their mtime.
      const writes: PreparedWrite[] = [];
      const unchanged: FileState[] = [];
      for (const state of states.values()) {
        const updated = state.hasCRLF
          ? state.contentLf.replace(/\n/g, "\r\n")
          : state.contentLf;
        if (updated === state.original) {
          unchanged.push(state);
          continue;
        }
        const syntax = checkSyntax(state.target, updated);
        if (!syntax.ok) {
          return {
            ok: false,
            output: `ERROR: syntax check failed: ${syntax.error} (${state.target})\n(apply_patch: no files were modified)`,
          };
        }
        writes.push({ state, updated, backupPath: "" });
      }

      // Back up only the files we are about to modify.
      for (const write of writes) {
        write.backupPath = await createBackup(write.state.target, ctx.rootDir);
      }

      const rollbackWrites = async (targets: readonly PreparedWrite[]): Promise<string[]> => {
        const failures: string[] = [];
        for (const w of targets) {
          try {
            await restoreBackup(w.backupPath, w.state.target);
          } catch (restoreErr) {
            const detail =
              restoreErr instanceof Error ? restoreErr.message : String(restoreErr);
            failures.push(`${w.state.target}: ${detail}`);
          }
        }
        return failures;
      };

      const rollbackNote = (failures: string[]): string =>
        failures.length === 0
          ? "rolled back all files"
          : `rollback incomplete for ${failures.length} file(s): ${failures.join("; ")}`;

      // Phase 3: write changed files; roll back every attempted file on failure.
      const attempted: PreparedWrite[] = [];
      const written: PreparedWrite[] = [];
      for (const write of writes) {
        attempted.push(write);
        try {
          await fs.writeFile(write.state.target, write.updated, "utf8");
          written.push(write);
        } catch (err) {
          const rollbackFailures = await rollbackWrites(attempted);
          const msg = err instanceof Error ? err.message : String(err);
          return {
            ok: false,
            output: `ERROR: write failed (${rollbackNote(rollbackFailures)}): ${msg}`,
          };
        }
      }

      // Re-run the syntax check against what actually landed on disk; a failure
      // here (e.g. encoding surprise, or the file vanished mid-verify) rolls
      // every written file back.
      for (const write of written) {
        let onDisk: string;
        try {
          onDisk = await fs.readFile(write.state.target, "utf8");
        } catch (err) {
          const rollbackFailures = await rollbackWrites(written);
          const msg = err instanceof Error ? err.message : String(err);
          return {
            ok: false,
            output: `ERROR: verify failed after write (${rollbackNote(rollbackFailures)}): ${msg}`,
          };
        }
        const syntax = checkSyntax(write.state.target, onDisk);
        if (!syntax.ok) {
          const rollbackFailures = await rollbackWrites(written);
          return {
            ok: false,
            output: `ERROR: syntax check failed after write (${rollbackNote(rollbackFailures)}): ${syntax.error}`,
          };
        }
      }

      const lines = writes.map(
        (w) =>
          `patched ${w.state.target} (${w.state.replacements} replacement(s); backup: ${w.backupPath})` +
          (w.state.indentFallback
            ? " [インデント差異を吸収して適用しました]"
            : w.state.trimmedFallback
              ? " [末尾空白を無視した近似一致で適用]"
              : ""),
      );
      for (const state of unchanged) {
        lines.push(`unchanged ${state.target} (no diff; skipped backup/write)`);
      }
      const anyIndent = writes.some((w) => w.state.indentFallback);
      const anyTrimmed = writes.some((w) => w.state.trimmedFallback);
      const matchMode = anyIndent
        ? ("indent" as const)
        : anyTrimmed
          ? ("trimmed" as const)
          : ("exact" as const);
      if (writes.length === 0) {
        return {
          ok: true,
          output: lines.join("\n") || "apply_patch: no files were modified",
          meta: { matchMode: "exact" },
        };
      }
      let output = lines.join("\n");
      for (const write of writes) {
        const diagnostics = getTypeScriptDiagnostics(
          write.state.target,
          ctx.rootDir,
        );
        output += formatDiagnosticsBlock(
          write.state.target,
          ctx.rootDir,
          diagnostics,
        );
      }
      return { ok: true, output, meta: { matchMode } };
    },
  };
}
