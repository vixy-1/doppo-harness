import fs from "node:fs/promises";
import { z } from "zod";
import type { HarnessTool } from "./registry.js";
import { resolveReadablePathWithRoot } from "./safety/read-paths.js";
import { normalizeFsPath } from "./safety/path-utils.js";
import { evaluateReadGate } from "./safety/sensitive-paths.js";
import { formatGateError, recordGateDecision } from "./safety/pre-tool-gate.js";
import {
  ResponseFormatSchema,
  resolveResponseFormat,
} from "../core/model-profile-variants.js";

const DEFAULT_MAX_LINES = 2000;
const CONCISE_DEFAULT_MAX_LINES = 200;
const CONCISE_MAX_OUTPUT_CHARS = 16_000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
/** Strict cap on the returned text so one call cannot flood the context. */
export const READ_FILE_MAX_OUTPUT_CHARS = 200_000;

const ReadFileInputSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  offset: z.number().int().min(1).max(10_000_000).optional(),
  limit: z.number().int().min(1).max(100_000).optional(),
  response_format: ResponseFormatSchema.optional(),
});

type ReadFileInput = z.infer<typeof ReadFileInputSchema>;

/**
 * Reads a UTF-8 file as `N | line` so the model can target edits precisely.
 * `offset` (1-based) and `limit` (line count) page large files.
 *
 * Oversized files and binary files (containing NUL bytes) are rejected before
 * their bytes are materialized as a string, so the model never pulls a huge or
 * non-text blob into its context by accident. The returned text is hard-capped
 * at `READ_FILE_MAX_OUTPUT_CHARS` characters; only the lines actually shown
 * count as "read" for the read-before-edit guard.
 */
export function createReadFileTool(): HarnessTool<ReadFileInput> {
  return {
    name: "read_file",
    description:
      "ファイル読み取りの既定ツール（読み取りは bash より常にこちら）。行番号付き（N | 内容）で返し、大きなファイルは offset / limit で範囲指定。",
    inputSchema: ReadFileInputSchema,
    async execute(args, ctx) {
      const { absPath: src, matchedRoot } = resolveReadablePathWithRoot(
        ctx,
        args.path,
      );

      const readGate = evaluateReadGate(src, matchedRoot);
      if (readGate.state !== "allow") {
        recordGateDecision(ctx.onGateDecision, "read_file", readGate);
        return {
          ok: false,
          output:
            readGate.state === "indeterminate"
              ? formatGateError(readGate)
              : `ERROR: ${readGate.reason}`,
        };
      }

      const stat = await fs.stat(src);
      if (stat.size > MAX_FILE_BYTES) {
        return {
          ok: false,
          output: `ERROR: file too large (${stat.size} bytes; limit ${MAX_FILE_BYTES}). Narrow the search with grep_search / find_files.`,
        };
      }

      const buf = await fs.readFile(src);
      if (buf.includes(0)) {
        return {
          ok: false,
          output: `ERROR: binary file (contains NUL bytes); read_file only supports text: ${src}`,
        };
      }

      // Strip a leading UTF-8 BOM so it never shows up as part of line 1 and the
      // agent can target the first line without the invisible \uFEFF prefix.
      const raw = buf.toString("utf8").replace(/^\uFEFF/, "");
      const lines = raw.split(/\r?\n/);
      if (lines.length > 0 && lines[lines.length - 1] === "") {
        lines.pop();
      }

      const total = lines.length;
      if (total === 0) {
        ctx.session.markRead(normalizeFsPath(src));
        return { ok: true, output: "(empty file)" };
      }

      const offset = args.offset ?? 1;
      const startIndex = offset - 1;
      if (startIndex >= total) {
        return {
          ok: true,
          output: `(file has ${total} line${total === 1 ? "" : "s"}; offset ${offset} is past the end)`,
        };
      }

      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const isConcise = format === "concise";
      const defaultLimit = isConcise
        ? CONCISE_DEFAULT_MAX_LINES
        : DEFAULT_MAX_LINES;
      const charBudget = isConcise
        ? CONCISE_MAX_OUTPUT_CHARS
        : READ_FILE_MAX_OUTPUT_CHARS;

      const maxLines = args.limit ?? defaultLimit;
      const hardEnd = Math.min(total, startIndex + maxLines);
      const key = normalizeFsPath(src);

      // Build the numbered output under the strict character cap. `endIndex`
      // tracks the last line that actually fits, so the read-before-edit guard
      // only unlocks the lines the model really saw.
      let endIndex = startIndex;
      let used = 0;
      let singleLineSliced = false;
      let outputLines: string[] = [];
      for (let i = startIndex; i < hardEnd; i++) {
        let numbered = `${i + 1} | ${lines[i]!}`;
        if (numbered.length > charBudget) {
          // A single line longer than the whole budget: show it sliced rather
          // than dropping the entire read, and mark truncated so read-before-edit
          // never treats hidden characters as fully read.
          numbered = numbered.slice(0, charBudget);
          singleLineSliced = true;
        }
        const cost = numbered.length + (outputLines.length > 0 ? 1 : 0);
        if (used + cost > charBudget && outputLines.length > 0) {
          break;
        }
        outputLines.push(numbered);
        used += cost;
        endIndex = i + 1;
      }
      const charCapped = endIndex < hardEnd || singleLineSliced;

      if (!singleLineSliced && startIndex === 0 && endIndex >= total) {
        ctx.session.markRead(key);
      } else if (!singleLineSliced) {
        // Partial reads only unlock edits inside the lines actually shown.
        ctx.session.markPartialRead(key, startIndex + 1, endIndex);
      } else if (endIndex - 1 > startIndex) {
        // Exclude the sliced line from unlocked edit range.
        ctx.session.markPartialRead(key, startIndex + 1, endIndex - 1);
      }

      let output = outputLines.join("\n");
      if (charCapped || endIndex < total) {
        output += `\n…(truncated: showing lines ${startIndex + 1}-${endIndex} of ${total}${charCapped ? " (output character cap reached)" : ""}; use offset/limit for more)`;
      }
      return { ok: true, output };
    },
  };
}
