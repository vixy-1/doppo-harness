import crypto from "node:crypto";
import fs from "node:fs/promises";
import { z } from "zod";
import { VerifyOnSuccessSchema } from "../core/decision-reuse.js";
import type { ToolExecutionMeta } from "../observability/adaptive-metrics.js";
import type { HarnessTool, ToolContext } from "./registry.js";
import { createBackup, resolveSafePath, restoreBackup } from "./safety/backup.js";
import {
  formatDiagnosticsBlock,
  getTypeScriptDiagnostics,
} from "./safety/diagnostics.js";
import { normalizeFsPath } from "./safety/path-utils.js";
import { editReadGuardError } from "./safety/read-guard.js";
import { evaluateWriteGate } from "./safety/sensitive-paths.js";
import { formatGateError, recordGateDecision } from "./safety/pre-tool-gate.js";
import { checkSyntax } from "./safety/syntax-check.js";
import {
  applyResolvedRangeEdits,
  checkNonOverlappingEdits,
  joinFileLines,
  normalizeReplacementLines,
  resolveVerifiedSelection,
  splitFileLines,
  VERIFIED_SELECTION_MAX_SHIFT,
  type ParsedFileLines,
  type ResolvedRangeEdit,
  type VerifiedSelectionResult,
} from "./safety/verified-selection.js";

const SingleLineQuoteSchema = z
  .string()
  .max(10_000)
  .refine((v) => !/[\r\n]/.test(v), "single-line quote required (no newlines)");

const RangeHunkSchema = z
  .object({
    path: z.string().trim().min(1).max(1024).optional(),
    start_line: z.number().int().min(1).max(10_000_000),
    end_line: z.number().int().min(1).max(10_000_000),
    start_text: SingleLineQuoteSchema,
    end_text: SingleLineQuoteSchema,
    new_content: z.string().max(500_000),
  })
  .strict();

const EditRangeInputSchema = z
  .object({
    path: z.string().trim().min(1).max(1024).optional(),
    start_line: z.number().int().min(1).max(10_000_000).optional(),
    end_line: z.number().int().min(1).max(10_000_000).optional(),
    start_text: SingleLineQuoteSchema.optional(),
    end_text: SingleLineQuoteSchema.optional(),
    new_content: z.string().max(500_000).optional(),
    edits: z.array(RangeHunkSchema).min(1).max(200).optional(),
    verify_on_success: VerifyOnSuccessSchema.optional(),
  })
  .strict()
  .superRefine((val, ctx) => {
    const hasBatch = val.edits !== undefined;
    const singleFieldNames = [
      "start_line",
      "end_line",
      "start_text",
      "end_text",
      "new_content",
    ] as const;
    const hasAnySingleField = singleFieldNames.some(
      (k) => val[k] !== undefined,
    );

    if (hasBatch) {
      if (hasAnySingleField) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message:
            "cannot mix `edits` batch array with top-level start_line/end_line/start_text/end_text/new_content",
        });
      }
      for (let i = 0; i < val.edits!.length; i++) {
        const item = val.edits![i]!;
        if (!item.path && !val.path) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["edits", i, "path"],
            message:
              "each batch edit requires `path` (or a top-level default `path`)",
          });
        }
        if (item.start_line > item.end_line) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ["edits", i, "start_line"],
            message: `start_line (${item.start_line}) must be <= end_line (${item.end_line})`,
          });
        }
      }
      return;
    }

    if (!val.path) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["path"],
        message: "path is required",
      });
    }
    for (const k of singleFieldNames) {
      if (val[k] === undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [k],
          message: `${k} is required when edits is omitted`,
        });
      }
    }
    if (
      val.start_line !== undefined &&
      val.end_line !== undefined &&
      val.start_line > val.end_line
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["start_line"],
        message: `start_line (${val.start_line}) must be <= end_line (${val.end_line})`,
      });
    }
  });

export type EditRangeInput = z.infer<typeof EditRangeInputSchema>;

interface NormalizedHunk {
  editIndex: number;
  rawPath: string;
  startLine: number;
  endLine: number;
  startText: string;
  endText: string;
  newContent: string;
}

interface LoadedFileState {
  target: string;
  original: string;
  parsed: ParsedFileLines;
  edits: ResolvedRangeEdit[];
}

interface PreparedFileWrite {
  state: LoadedFileState;
  updated: string;
  sha256: string;
  backupPath: string;
}

const LINE_PREFIX_RE = /^\s*\d+\s*\|\s/;

function isLineRead(
  ctx: ToolContext,
  target: string,
  lineNumber: number,
): boolean {
  const key = normalizeFsPath(target);
  if (ctx.session.hasRead(key)) return true;
  return ctx.session.hasReadRange(key, lineNumber, lineNumber);
}

/**
 * Formats a fail-closed rejection diagnostic that shows existing line numbers
 * and current boundary lines (strictly gated by read-before-edit so unread
 * file contents are never leaked).
 */
function formatRejectionDiagnostic(
  ctx: ToolContext,
  target: string,
  hunk: NormalizedHunk,
  result: Extract<VerifiedSelectionResult, { ok: false }>,
  isBatch: boolean,
): string {
  const key = normalizeFsPath(target);
  const fullRead = ctx.session.hasRead(key);

  const hasUnreadAmbiguousCandidate =
    !fullRead &&
    result.failureCategory === "ambiguous" &&
    (result.ambiguousRanges ?? []).some(
      ([s, e]) => !ctx.session.hasReadRange(key, s, e),
    );
  const headerError = hasUnreadAmbiguousCandidate
    ? `verified selection matched multiple shifted ranges within ±${VERIFIED_SELECTION_MAX_SHIFT} lines (some candidates extend outside read lines)`
    : result.error;

  const batchPrefix = isBatch ? `edit[${hunk.editIndex}] ` : "";
  const lines: string[] = [
    `ERROR: ${batchPrefix}${headerError} (${target}; totalLines=${result.totalLines})`,
  ];

  if (result.totalLines > 0) {
    const showStart =
      result.actualStartLine !== undefined &&
      isLineRead(ctx, target, hunk.startLine);
    const showEnd =
      result.actualEndLine !== undefined &&
      isLineRead(ctx, target, hunk.endLine);

    if (showStart || showEnd) {
      lines.push("現在の両端行:");
      if (showStart) {
        lines.push(`  L${hunk.startLine}: ${result.actualStartLine}`);
      } else if (hunk.startLine > result.totalLines) {
        lines.push(
          `  L${hunk.startLine}: (範囲外 — ファイルは L1-L${result.totalLines})`,
        );
      }
      if (hunk.endLine !== hunk.startLine) {
        if (showEnd) {
          lines.push(`  L${hunk.endLine}: ${result.actualEndLine}`);
        } else if (hunk.endLine > result.totalLines) {
          lines.push(
            `  L${hunk.endLine}: (範囲外 — ファイルは L1-L${result.totalLines})`,
          );
        }
      }
    }

    const visibleStartMatches = fullRead
      ? result.startTextMatches
      : result.startTextMatches.filter((ln) => isLineRead(ctx, target, ln));
    const visibleEndMatches = fullRead
      ? result.endTextMatches
      : result.endTextMatches.filter((ln) => isLineRead(ctx, target, ln));

    if (visibleStartMatches.length > 0) {
      lines.push(
        `start_text の実在行: ${visibleStartMatches.map((n) => `L${n}`).join(", ")}`,
      );
    } else {
      lines.push("start_text の実在行: なし（既読範囲内に完全一致行なし）");
    }

    if (hunk.endLine !== hunk.startLine || hunk.endText !== hunk.startText) {
      if (visibleEndMatches.length > 0) {
        lines.push(
          `end_text の実在行: ${visibleEndMatches.map((n) => `L${n}`).join(", ")}`,
        );
      } else {
        lines.push("end_text の実在行: なし（既読範囲内に完全一致行なし）");
      }
    }
  }

  if (LINE_PREFIX_RE.test(hunk.startText) || LINE_PREFIX_RE.test(hunk.endText)) {
    lines.push(
      '注: read_file の行番号プレフィックス（"12 | " 等）は start_text / end_text に含めず、行本文のみを指定してください。',
    );
  }

  lines.push(
    "実在する行番号と両端行の正確な全文を指定して再試行してください（片端不一致や±3行超のずれは適用しません）。",
  );
  if (isBatch) {
    lines.push("(edit_range: no files were modified)");
  }
  return lines.join("\n");
}

function normalizeHunks(args: EditRangeInput): NormalizedHunk[] {
  if (args.edits !== undefined) {
    return args.edits.map((item, idx) => ({
      editIndex: idx,
      rawPath: item.path ?? args.path!,
      startLine: item.start_line,
      endLine: item.end_line,
      startText: item.start_text,
      endText: item.end_text,
      newContent: item.new_content,
    }));
  }
  return [
    {
      editIndex: 0,
      rawPath: args.path!,
      startLine: args.start_line!,
      endLine: args.end_line!,
      startText: args.start_text!,
      endText: args.end_text!,
      newContent: args.new_content!,
    },
  ];
}

/**
 * Verified-selection range editor (`edit_range`).
 *
 * Edits files by `[start_line, end_line]` + verbatim boundary line quotes
 * (`start_text`, `end_text`) + `new_content` (single edit or atomic `edits`
 * batch). Absorbs rigid shifts up to ±3 lines ONLY when both boundaries match
 * uniquely; rejects all mismatches fail-closed with existing line numbers and
 * current boundary lines. Preserves read-before-edit, sensitive-path checks,
 * CRLF/BOM, backup, syntax-check + auto-rollback, TypeScript diagnostics, and
 * `verify_on_success` metadata.
 */
export function createEditRangeTool(): HarnessTool<EditRangeInput> {
  return {
    name: "edit_range",
    description:
      "大ファイル・長い置換・行範囲が明確な時に使う限定編集ツール（通常の編集は edit_file が既定、編集は bash より常にこちら）。path・start_line・end_line・start_text・end_text・new_content（または原子的一括適用の edits 配列）で両端行引用照合し、両端一致の±3行ずれのみ吸収・片端不一致は実在行番号を返して拒否・read_file済み前提・CRLF維持・構文エラー自動ロールバックを行う。検証先出しは任意の verify_on_success を添えられる。",
    inputSchema: EditRangeInputSchema,
    async execute(args, ctx) {
      const hunks = normalizeHunks(args);
      const isBatch = args.edits !== undefined;
      const batchNote = isBatch ? "\n(edit_range: no files were modified)" : "";

      const fileStates = new Map<string, LoadedFileState>();

      // Phase 1: validate EVERY hunk across EVERY file in memory before any write.
      for (const hunk of hunks) {
        let target: string;
        try {
          target = resolveSafePath(ctx.rootDir, hunk.rawPath);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          recordGateDecision(ctx.onGateDecision, "edit_range", {
            state: "indeterminate",
            gate: "path_safety",
            code: "path_resolution_failed",
            reason: `パス検証に失敗したため編集を拒否しました: ${hunk.rawPath}`,
            error: msg,
          });
          return {
            ok: false,
            output: `ERROR: ${msg}${batchNote}`,
            meta: { failureCategory: "guard_rejected" },
          };
        }

        const writeGate = evaluateWriteGate(target, ctx.rootDir);
        if (writeGate.state !== "allow") {
          recordGateDecision(ctx.onGateDecision, "edit_range", writeGate);
          const msg =
            writeGate.state === "indeterminate"
              ? formatGateError(writeGate)
              : `ERROR: ${writeGate.reason}`;
          return {
            ok: false,
            output: `${msg}${batchNote}`,
            meta: { failureCategory: "guard_rejected" },
          };
        }

        const key = normalizeFsPath(target);
        let state = fileStates.get(key);
        if (!state) {
          let original: string;
          try {
            original = await fs.readFile(target, "utf8");
          } catch (err) {
            const code =
              typeof err === "object" &&
              err !== null &&
              typeof (err as { code?: unknown }).code === "string"
                ? (err as { code: string }).code
                : undefined;
            if (code === "ENOENT") {
              return {
                ok: false,
                output: `ERROR: file not found: ${target}. Create it with write_file first.${batchNote}`,
                meta: { failureCategory: "not_found" },
              };
            }
            const msg = err instanceof Error ? err.message : String(err);
            return {
              ok: false,
              output: `ERROR: failed to read ${target}: ${msg}${batchNote}`,
              meta: { failureCategory: "other" },
            };
          }
          state = {
            target,
            original,
            parsed: splitFileLines(original),
            edits: [],
          };
          fileStates.set(key, state);
        }

        const totalLines = state.parsed.lines.length;
        const resolved = resolveVerifiedSelection(
          state.parsed.lines,
          {
            startLine: hunk.startLine,
            endLine: hunk.endLine,
            startText: hunk.startText,
            endText: hunk.endText,
          },
          VERIFIED_SELECTION_MAX_SHIFT,
        );

        if (!resolved.ok) {
          // Enforce read-before-edit BEFORE surfacing any file lines/line
          // numbers in the rejection message so unread files never leak.
          const guardRanges: Array<[number, number]> =
            totalLines > 0
              ? [
                  [
                    Math.min(Math.max(1, hunk.startLine), totalLines),
                    Math.min(Math.max(1, hunk.endLine), totalLines),
                  ],
                ]
              : [];
          const preReadGuard = editReadGuardError(
            ctx.session,
            target,
            "edit_range",
            guardRanges,
            "編集対象の行範囲が未読",
          );
          if (preReadGuard) {
            return {
              ok: false,
              output: `${preReadGuard}${batchNote}`,
              meta: { failureCategory: "guard_rejected" },
            };
          }
          return {
            ok: false,
            output: formatRejectionDiagnostic(
              ctx,
              target,
              hunk,
              resolved,
              isBatch,
            ),
            meta: { failureCategory: resolved.failureCategory },
          };
        }

        // Strict read-before-edit on the ACTUAL resolved range (including any
        // ±3 shift, so shifting past a partial read is still rejected).
        const readGuard = editReadGuardError(
          ctx.session,
          target,
          "edit_range",
          [[resolved.resolvedStartLine, resolved.resolvedEndLine]],
          resolved.shift !== 0
            ? `行番号ずれ補正後（L${resolved.resolvedStartLine}-L${resolved.resolvedEndLine}）の編集対象行が未読`
            : "編集対象の行範囲が未読",
        );
        if (readGuard) {
          return {
            ok: false,
            output: `${readGuard}${batchNote}`,
            meta: { failureCategory: "guard_rejected" },
          };
        }

        state.edits.push({
          editIndex: hunk.editIndex,
          resolvedStartLine: resolved.resolvedStartLine,
          resolvedEndLine: resolved.resolvedEndLine,
          shift: resolved.shift,
          matchMode: resolved.matchMode,
          replacementLines: normalizeReplacementLines(hunk.newContent),
        });
      }

      // Phase 2: reject overlapping edits within any file, apply in memory,
      // and run syntax checks BEFORE creating any backup or writing to disk.
      const writes: PreparedFileWrite[] = [];
      const unchangedTargets: string[] = [];
      let totalAppliedHunks = 0;
      let anyShifted = false;
      const shiftNotes: string[] = [];

      for (const state of fileStates.values()) {
        const overlap = checkNonOverlappingEdits(state.edits);
        if (!overlap.ok) {
          return {
            ok: false,
            output:
              `ERROR: overlapping edit ranges in ${state.target}: ` +
              `edit[${overlap.firstEditIndex}] (L${overlap.firstRange[0]}-L${overlap.firstRange[1]}) overlaps ` +
              `edit[${overlap.secondEditIndex}] (L${overlap.secondRange[0]}-L${overlap.secondRange[1]})` +
              batchNote,
            meta: { failureCategory: "invalid_args" },
          };
        }

        for (const e of state.edits) {
          totalAppliedHunks += 1;
          if (e.shift !== 0) {
            anyShifted = true;
            const sign = e.shift > 0 ? `+${e.shift}` : String(e.shift);
            shiftNotes.push(
              `L${e.resolvedStartLine}-L${e.resolvedEndLine} (${sign}行ずれ吸収)`,
            );
          }
        }

        const nextLines = applyResolvedRangeEdits(
          state.parsed.lines,
          state.edits,
        );
        const updated = joinFileLines(state.parsed, nextLines);
        if (updated === state.original) {
          unchangedTargets.push(state.target);
          continue;
        }

        const syntax = checkSyntax(state.target, updated);
        if (!syntax.ok) {
          return {
            ok: false,
            output: `ERROR: syntax check failed (rolled back; nothing was written): ${syntax.error} (${state.target})${batchNote}`,
            meta: { failureCategory: "syntax_error" },
          };
        }

        const sha256 = crypto
          .createHash("sha256")
          .update(Buffer.from(updated, "utf8"))
          .digest("hex");
        writes.push({ state, updated, sha256, backupPath: "" });
      }

      // Phase 3: backup, write, and post-write syntax verify atomically.
      for (const write of writes) {
        write.backupPath = await createBackup(write.state.target, ctx.rootDir);
      }

      const rollbackWrites = async (
        targets: readonly PreparedFileWrite[],
      ): Promise<string[]> => {
        const failures: string[] = [];
        for (const w of targets) {
          try {
            await restoreBackup(w.backupPath, w.state.target);
          } catch (restoreErr) {
            const detail =
              restoreErr instanceof Error
                ? restoreErr.message
                : String(restoreErr);
            failures.push(`${w.state.target}: ${detail}`);
          }
        }
        return failures;
      };

      const rollbackNote = (failures: string[]): string =>
        failures.length === 0
          ? "rolled back all files"
          : `rollback incomplete for ${failures.length} file(s): ${failures.join("; ")}`;

      const attempted: PreparedFileWrite[] = [];
      const written: PreparedFileWrite[] = [];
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
            meta: { failureCategory: "other" },
          };
        }
      }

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
            meta: { failureCategory: "other" },
          };
        }
        const syntax = checkSyntax(write.state.target, onDisk);
        if (!syntax.ok) {
          const rollbackFailures = await rollbackWrites(written);
          return {
            ok: false,
            output: `ERROR: syntax check failed after write (${rollbackNote(rollbackFailures)}): ${syntax.error}`,
            meta: { failureCategory: "syntax_error" },
          };
        }
      }

      const summaryLines = writes.map((w) => {
        const ranges = w.state.edits
          .map((e) => `L${e.resolvedStartLine}-L${e.resolvedEndLine}`)
          .join(", ");
        const count = w.state.edits.length;
        return `edited ${w.state.target} (${count} range${count === 1 ? "" : "s"}: ${ranges}; backup: ${w.backupPath})`;
      });
      for (const target of unchangedTargets) {
        summaryLines.push(
          `unchanged ${target} (no diff; skipped backup/write)`,
        );
      }

      const matchMode = anyShifted ? ("shifted" as const) : ("exact" as const);
      const shiftSuffix =
        shiftNotes.length > 0 ? ` [${shiftNotes.join("; ")}]` : "";

      let hasDiagnosticErrors = false;
      let diagnosticBlocks = "";
      for (const write of writes) {
        const diagnostics = getTypeScriptDiagnostics(
          write.state.target,
          ctx.rootDir,
        );
        if (diagnostics.some((d) => d.severity === "error")) {
          hasDiagnosticErrors = true;
        }
        diagnosticBlocks += formatDiagnosticsBlock(
          write.state.target,
          ctx.rootDir,
          diagnostics,
        );
      }

      const editedFiles = writes.map((w) => ({
        path: w.state.target,
        sha256: w.sha256,
      }));
      const meta: ToolExecutionMeta = {
        matchMode,
        hasDiagnosticErrors,
        ...(editedFiles.length === 1
          ? {
              editedFilePath: editedFiles[0]!.path,
              editedFileSha256: editedFiles[0]!.sha256,
            }
          : {}),
        ...(editedFiles.length > 0 ? { editedFiles } : {}),
      };

      const outputText =
        (summaryLines.join("\n") ||
          `edit_range: ${totalAppliedHunks} range(s) unchanged`) +
        shiftSuffix +
        diagnosticBlocks;

      return {
        ok: true,
        output: outputText,
        meta,
      };
    },
  };
}
