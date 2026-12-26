import crypto from "node:crypto";
import fs from "node:fs/promises";
import { z } from "zod";
import { VerifyOnSuccessSchema } from "../core/decision-reuse.js";
import type { HarnessTool } from "./registry.js";
import { createBackup, resolveSafePath, restoreBackup } from "./safety/backup.js";
import { evaluateWriteGate } from "./safety/sensitive-paths.js";
import { formatGateError, recordGateDecision } from "./safety/pre-tool-gate.js";
import {
  editReadGuardError,
  offsetRanges,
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

const EditFileInputSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  // NOTE: search/replace are raw content — never trimmed, whitespace is
  // semantically significant for matching.
  search: z.string().min(1).max(200_000),
  replace: z.string().max(500_000),
  replace_all: z.boolean().optional(),
  start_line: z.number().int().min(1).max(10_000_000).optional(),
  end_line: z.number().int().min(1).max(10_000_000).optional(),
  verify_on_success: VerifyOnSuccessSchema.optional(),
});

type EditFileInput = z.infer<typeof EditFileInputSchema>;

/**
 * Safe search_replace editor. Enforces read-before-edit, preserves the original
 * line endings, tries exact then trailing-whitespace-insensitive matching, and
 * keeps the backup + syntax-check + auto-rollback safety net.
 */
export function createEditFileTool(): HarnessTool<EditFileInput> {
  return {
    name: "edit_file",
    description:
      "ファイル編集の既定ツール（編集は bash より常にこちら）。read_file 済みファイルを search_replace で安全に編集し、CRLF維持・曖昧一致拒否・構文エラー自動ロールバックを行う。重複時は start_line / end_line で絞り込み、検証先出しは任意の verify_on_success を添えられる。大ファイル・長い置換は edit_range、複数箇所・複数ファイルは apply_patch。",
    inputSchema: EditFileInputSchema,
    async execute(args, ctx) {
      const target = resolveSafePath(ctx.rootDir, args.path);

      const writeGate = evaluateWriteGate(target, ctx.rootDir);
      if (writeGate.state !== "allow") {
        recordGateDecision(ctx.onGateDecision, "edit_file", writeGate);
        return {
          ok: false,
          output:
            writeGate.state === "indeterminate"
              ? formatGateError(writeGate)
              : `ERROR: ${writeGate.reason}`,
          meta: { failureCategory: "guard_rejected" },
        };
      }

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
      const content = hasCRLF ? original.replace(/\r\n/g, "\n") : original;
      const search = args.search.replace(/\r\n/g, "\n");
      const replace = args.replace.replace(/\r\n/g, "\n");

      const lines = content.split("\n");
      const hasRange =
        args.start_line !== undefined || args.end_line !== undefined;
      let fromIdx = 0;
      let toIdx = lines.length;
      let result: ReturnType<typeof applySearchReplace>;
      let affectedRanges: Array<[number, number]> = [];
      let rangesTruncated = false;

      if (hasRange) {
        if (
          args.start_line !== undefined &&
          args.end_line !== undefined &&
          args.start_line > args.end_line
        ) {
          return {
            ok: false,
            output: `ERROR: invalid line range: start_line (${args.start_line}) > end_line (${args.end_line})`,
          };
        }
        if (
          args.start_line !== undefined &&
          args.start_line > lines.length
        ) {
          return {
            ok: false,
            output: `ERROR: start_line (${args.start_line}) is past the end of file (${lines.length} lines)`,
          };
        }
        fromIdx = (args.start_line ?? 1) - 1;
        toIdx = Math.min(lines.length, args.end_line ?? lines.length);
        const sliceText = lines.slice(fromIdx, toIdx).join("\n");
        const scan = searchOccurrenceRanges(sliceText, search);
        affectedRanges = offsetRanges(scan.ranges, fromIdx);
        rangesTruncated = scan.truncated;
        result = applySearchReplace(
          sliceText,
          search,
          replace,
          Boolean(args.replace_all),
        );
      } else {
        const scan = searchOccurrenceRanges(content, search);
        affectedRanges = scan.ranges;
        rangesTruncated = scan.truncated;
        result = applySearchReplace(
          content,
          search,
          replace,
          Boolean(args.replace_all),
        );
      }

      if (!result.ok) {
        const hintText =
          result.hints.length > 0 ? `\n近い行:\n${result.hints.join("\n")}` : "";
        const rangeNote = hasRange
          ? ` [range L${fromIdx + 1}-L${toIdx}]`
          : "";
        let extra = "";
        let failureCategory: "not_found" | "ambiguous" | "indent_only" =
          result.failureReason === "ambiguous" ? "ambiguous" : "not_found";
        if (result.error.includes("not found")) {
          const searchSurface = hasRange
            ? lines.slice(fromIdx, toIdx).join("\n")
            : content;
          const rangeSnippet = findNearestMatchSnippet(searchSurface, search);
          if (rangeSnippet && rangeSnippet.includes("空白・インデントの差異のみ")) {
            failureCategory = "indent_only";
          }
          const snippet = findNearestMatchSnippet(content, search);
          if (snippet) {
            extra =
              `\n\n${snippet}\n` +
              "上記の実ファイル行をそのまま search にコピーして再試行してください。";
          }
        } else if (result.error.includes("複数箇所")) {
          const baseMatchLines =
            result.matchLines && result.matchLines.length > 0
              ? result.matchLines
              : hasRange
                ? findMatchLineNumbers(lines.slice(fromIdx, toIdx).join("\n"), search)
                : findMatchLineNumbers(content, search);
          const matchLines = hasRange
            ? baseMatchLines.map((n) => n + fromIdx)
            : baseMatchLines;
          if (matchLines.length > 0) {
            extra =
              `\n一致した行: ${matchLines.map((n) => `L${n}`).join(", ")}` +
              (hasRange
                ? "\nstart_line / end_line で範囲を絞るか、前後の文脈行を含めて一意に指定してください。"
                : "\n前後の文脈行を含めるか、start_line / end_line で範囲を絞って一意に指定してください。");
          }
        }
        return {
          ok: false,
          output: `ERROR: ${result.error}${rangeNote} (${target})${hintText}${extra}`,
          meta: { failureCategory },
        };
      }

      // Read-before-edit: the whole file, or every line range this edit touches,
      // must have been read this session. Fallback line matchers return their
      // exact matched line ranges so read-before-edit stays strictly enforced.
      const effectiveRanges =
        rangesTruncated
          ? []
          : result.matchedRanges && result.matchedRanges.length > 0
            ? hasRange
              ? offsetRanges(result.matchedRanges, fromIdx)
              : result.matchedRanges
            : affectedRanges;
      const readGuard = editReadGuardError(
        ctx.session,
        target,
        "edit_file",
        effectiveRanges,
        rangesTruncated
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
          output: readGuard,
          meta: { failureCategory: "guard_rejected" },
        };
      }

      const updatedContent = hasRange
        ? [
            ...lines.slice(0, fromIdx),
            ...result.updated.split("\n"),
            ...lines.slice(toIdx),
          ].join("\n")
        : result.updated;
      const updated = hasCRLF
        ? updatedContent.replace(/\n/g, "\r\n")
        : updatedContent;

      // Validate in memory BEFORE writing or backing up so a syntax error never
      // leaves a stray .bak file behind.
      const syntax = checkSyntax(target, updated);
      if (!syntax.ok) {
        return {
          ok: false,
          output: `ERROR: syntax check failed (rolled back; nothing was written): ${syntax.error}`,
          meta: { failureCategory: "syntax_error" },
        };
      }
      const skippedNote =
        syntax.skipped === true
          ? `\n(注: 構文チェックはスキップされました${syntax.reason ? `: ${syntax.reason}` : ""})`
          : "";

      const backupPath = await createBackup(target, ctx.rootDir);
      try {
        await fs.writeFile(target, updated, "utf8");
      } catch (err) {
        // Roll back, and surface a restore failure instead of swallowing it:
        // a file left in a half-written state must be visible to the model.
        const writeMsg = err instanceof Error ? err.message : String(err);
        let restoreNote = "";
        try {
          await restoreBackup(backupPath, target);
        } catch (restoreErr) {
          restoreNote = ` [警告: バックアップからの復元にも失敗しました: ${
            restoreErr instanceof Error ? restoreErr.message : String(restoreErr)
          }]`;
        }
        throw new Error(`${writeMsg}${restoreNote}`);
      }

      const diagnostics = getTypeScriptDiagnostics(target, ctx.rootDir);
      const diagnosticBlock = formatDiagnosticsBlock(
        target,
        ctx.rootDir,
        diagnostics,
      );
      const matchMode = result.indentFallback
        ? ("indent" as const)
        : result.trimmedFallback
          ? ("trimmed" as const)
          : ("exact" as const);
      const fallbackNote = result.indentFallback
        ? " [インデント差異を吸収して適用しました]"
        : result.trimmedFallback
          ? " [末尾空白を無視した近似一致で適用]"
          : "";
      const editedFileSha256 = crypto
        .createHash("sha256")
        .update(Buffer.from(updated, "utf8"))
        .digest("hex");
      const hasDiagnosticErrors = diagnostics.some(
        (d) => d.severity === "error",
      );
      return {
        ok: true,
        output:
          `edited ${target} (${result.replaced} replacement(s); backup: ${backupPath})` +
          fallbackNote +
          skippedNote +
          diagnosticBlock,
        meta: {
          matchMode,
          editedFilePath: target,
          editedFileSha256,
          hasDiagnosticErrors,
        },
      };
    },
  };
}
