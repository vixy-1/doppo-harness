import fs from "node:fs/promises";
import { z } from "zod";
import type { HarnessTool, ToolContext } from "./registry.js";
import { resolveReadablePathWithRoot } from "./safety/read-paths.js";
import { normalizeFsPath } from "./safety/path-utils.js";
import { readBlockedReason } from "./safety/sensitive-paths.js";
import {
  ResponseFormatSchema,
  resolveResponseFormat,
} from "../core/model-profile-variants.js";

const MAX_FILES = 10;
const DEFAULT_MAX_LINES_PER_FILE = 400;
const CONCISE_MAX_LINES_PER_FILE = 120;
const MAX_TOTAL_CHARS = 24_000;
const CONCISE_MAX_TOTAL_CHARS = 12_000;
const MAX_FILE_BYTES = 2 * 1024 * 1024;

const ReadFilesInputSchema = z.object({
  paths: z.array(z.string().trim().min(1).max(1024)).min(1).max(MAX_FILES),
  max_lines_per_file: z.number().int().min(1).max(2000).optional(),
  response_format: ResponseFormatSchema.optional(),
});

type ReadFilesInput = z.infer<typeof ReadFilesInputSchema>;

interface FileSection {
  path: string;
  absPath: string;
  body: string;
  /** Whether the file was actually read (false for read errors). */
  read: boolean;
  /** 1-based lines included in `body` (0 when nothing was shown). */
  shownStart: number;
  shownEnd: number;
  /** Total line count of the file (0 when unknown). */
  totalLines: number;
}

async function readSection(
  ctx: ToolContext,
  relPath: string,
  maxLines: number,
): Promise<FileSection> {
  let src: string;
  let matchedRoot: string;
  try {
    const resolved = resolveReadablePathWithRoot(ctx, relPath);
    src = resolved.absPath;
    matchedRoot = resolved.matchedRoot;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      path: relPath,
      absPath: relPath,
      body: `ERROR: ${msg}`,
      read: false,
      shownStart: 0,
      shownEnd: 0,
      totalLines: 0,
    };
  }
  // Sensitive files are blocked against the root that actually matched, so
  // `.env*` / `.git` inside `/add-dir` directories are refused too.
  const blocked = readBlockedReason(src, matchedRoot);
  if (blocked) {
    return {
      path: relPath,
      absPath: src,
      body: `ERROR: ${blocked}`,
      read: false,
      shownStart: 0,
      shownEnd: 0,
      totalLines: 0,
    };
  }
  let buf: Buffer;
  try {
    const stat = await fs.stat(src);
    if (stat.size > MAX_FILE_BYTES) {
      return {
        path: relPath,
        absPath: src,
        body: `ERROR: file too large (${stat.size} bytes; limit ${MAX_FILE_BYTES})`,
        read: false,
        shownStart: 0,
        shownEnd: 0,
        totalLines: 0,
      };
    }
    buf = await fs.readFile(src);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      path: relPath,
      absPath: src,
      body: `ERROR: ${msg}`,
      read: false,
      shownStart: 0,
      shownEnd: 0,
      totalLines: 0,
    };
  }
  if (buf.includes(0)) {
    return {
      path: relPath,
      absPath: src,
      body: "ERROR: binary file (contains NUL bytes); read_files only supports text",
      read: false,
      shownStart: 0,
      shownEnd: 0,
      totalLines: 0,
    };
  }

  const raw = buf.toString("utf8").replace(/^\uFEFF/, "");
  const lines = raw.split(/\r?\n/);
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  const total = lines.length;
  if (total === 0) {
    return {
      path: relPath,
      absPath: src,
      body: "(empty file)",
      read: true,
      shownStart: 1,
      shownEnd: 0,
      totalLines: 0,
    };
  }

  const end = Math.min(total, maxLines);
  const numbered = lines
    .slice(0, end)
    .map((line, i) => `${i + 1} | ${line}`)
    .join("\n");
  const footer =
    end < total
      ? `\n…(truncated: showing lines 1-${end} of ${total}; read_file の offset/limit で追加取得)`
      : "";
  return {
    path: relPath,
    absPath: src,
    body: numbered + footer,
    read: true,
    shownStart: 1,
    shownEnd: end,
    totalLines: total,
  };
}

/** Slices `text` to at most `max` UTF-16 units without splitting a surrogate pair. */
function sliceCodePointSafe(text: string, max: number): string {
  if (max <= 0) return "";
  const sliced = text.slice(0, max);
  if (sliced.length === 0) return sliced;
  const last = sliced.charCodeAt(sliced.length - 1);
  const next = text.charCodeAt(sliced.length);
  if (last >= 0xd800 && last <= 0xdbff && next >= 0xdc00 && next <= 0xdfff) {
    return sliced.slice(0, -1);
  }
  return sliced;
}

/**
 * Reads several files in one round-trip, each with `N | line` numbering, while
 * bounding per-file lines and total characters so the model's context is not
 * flooded. The single biggest lever for cutting turn count in investigations.
 * The total-character cap applies from the very first file: a single section
 * larger than the whole budget is truncated cleanly instead of bypassing it.
 */
export function createReadFilesTool(): HarnessTool<ReadFilesInput> {
  return {
    name: "read_files",
    description:
      "複数ファイル（最大10件）一括読み取りの既定ツール（bash より常にこちら）。行番号付きで最大400行/件まで取得し、超過分は offset/limit 付きの read_file で補完。",
    inputSchema: ReadFilesInputSchema,
    async execute(args, ctx) {
      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const isConcise = format === "concise";
      const totalCharsBudget = isConcise
        ? CONCISE_MAX_TOTAL_CHARS
        : MAX_TOTAL_CHARS;
      const maxLines =
        args.max_lines_per_file ??
        (isConcise ? CONCISE_MAX_LINES_PER_FILE : DEFAULT_MAX_LINES_PER_FILE);
      const sections: FileSection[] = [];

      for (const relPath of args.paths) {
        const section = await readSection(ctx, relPath, maxLines);
        sections.push(section);
      }

      const parts: string[] = [];
      let used = 0;
      let omitted = 0;
      for (const section of sections) {
        const header = `===== ${section.path} =====`;
        let block = `${header}\n${section.body}`;
        let fitBudget = true;
        const remaining = totalCharsBudget - used;
        if (block.length > remaining) {
          if (parts.length > 0) {
            // Later sections that do not fit are skipped entirely.
            omitted += 1;
            continue;
          }
          // Even the FIRST file obeys the budget: truncate it cleanly so a
          // single oversized file cannot flood the context on its own.
          const note = `\n…(truncated: 合計文字数上限 ${totalCharsBudget} に達しました。read_file で個別に取得してください)`;
          block =
            sliceCodePointSafe(block, Math.max(0, remaining - note.length)) +
            note;
          fitBudget = false;
        }
        parts.push(block);
        used += block.length;
        // Only mark files that were actually included in the returned output,
        // and only the lines that were really shown (partial reads stay
        // partial). A budget-truncated section is not marked read at all
        // because its cut point does not align with a line boundary.
        if (section.read && fitBudget) {
          const key = normalizeFsPath(section.absPath);
          const whole =
            section.totalLines === 0 || section.shownEnd >= section.totalLines;
          if (whole) {
            ctx.session.markRead(key);
          } else {
            ctx.session.markPartialRead(key, section.shownStart, section.shownEnd);
          }
        }
      }

      let output = parts.join("\n\n");
      if (omitted > 0) {
        output += `\n\n…(合計文字数上限 ${totalCharsBudget} に達したため ${omitted} ファイルを省略。read_file で個別に取得してください)`;
      }
      return { ok: true, output };
    },
  };
}
