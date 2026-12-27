import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { HarnessTool } from "./registry.js";
import { resolveReadPath } from "./safety/read-paths.js";
import { isWithinRoot } from "./safety/path-utils.js";
import { readBlockedReason } from "./safety/sensitive-paths.js";
import {
  ResponseFormatSchema,
  resolveResponseFormat,
} from "../core/model-profile-variants.js";

const DEFAULT_LIMIT = 50;
const CONCISE_DEFAULT_LIMIT = 20;
const MAX_FILE_BYTES = 1_000_000;
const MAX_LINE_CHARS = 300;
const CONCISE_MAX_LINE_CHARS = 140;
const MAX_PATTERN_CHARS = 500;
const MAX_SEARCH_MS = 5_000;
/**
 * Lines longer than this are sliced before being tested by the user pattern,
 * so a single giant line (e.g. a bundled/minified artifact) cannot hang the
 * event loop inside `RegExp.prototype.test`.
 */
const MAX_REGEX_LINE_CHARS = 16_384;

/**
 * Rejects patterns that backtrack catastrophically and would otherwise hang
 * the single-threaded agent while running synchronously:
 * - nested/repeated quantifiers (`(a+)+`, `(a*)*`, `(.*){2,}`)
 * - alternation under an outer quantifier whose branches can overlap or
 *   repeat (`(a|a)+`, `(a|aa)+`, `(\w|\d)+`, `(x|y){2,}`)
 * - backreferences with a quantifier (`(a|b)\1+`)
 * - excessive quantifier count or overly deep nesting
 */
function looksCatastrophic(pattern: string): boolean {
  if (/\((?:\\.|[^()\\])*[*+][^()]*\)\s*(?:[*+]|\{\d+(?:,\d*)?\})/.test(pattern)) {
    return true;
  }
  if (/\([^()]*\)\s*\{\d+(?:,\d*)?\}\s*(?:[*+]|\{\d)/.test(pattern)) return true;
  // Alternation whose branches can overlap or repeat under an outer
  // unbounded (or lower-bounded `{n,}`) quantifier.
  if (
    /\((?:\\.|[^()\\])*\|(?:\\.|[^()\\])*\)\s*(?:[*+]|\{\d+,})/.test(pattern)
  ) {
    return true;
  }
  // A backreference under a quantifier is the classic exponential vector.
  if (/\\[1-9]\d*\s*(?:[*+]|\{\d+(?:,\d*)?\})/.test(pattern)) return true;
  // Excessive quantifier density is a common obfuscated-ReDoS shape.
  let quantifiers = 0;
  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (ch === "\\" && i + 1 < pattern.length) {
      i += 1;
      continue;
    }
    if (ch === "*" || ch === "+" || ch === "{") {
      quantifiers += 1;
      if (quantifiers > 40) return true;
    }
  }
  // Overly deep nesting is a common sign of exponential backtracking.
  let depth = 0;
  for (const ch of pattern) {
    if (ch === "(") depth += 1;
    if (ch === ")") depth -= 1;
    if (depth > 25) return true;
  }
  return false;
}

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".harness-backups",
  "dist",
  "coverage",
]);

const GrepSearchInputSchema = z.object({
  pattern: z.string().min(1).max(MAX_PATTERN_CHARS),
  path: z.string().trim().max(1024).optional(),
  limit: z.number().int().min(1).max(1000).optional(),
  response_format: ResponseFormatSchema.optional(),
});

type GrepSearchInput = z.infer<typeof GrepSearchInputSchema>;

async function walkFiles(
  dir: string,
  visit: (abs: string) => Promise<void>,
  isStopped: () => boolean,
  depth = 0,
): Promise<void> {
  if (depth > 12 || isStopped()) return;
  let entries;
  try {
    entries = await fs.readdir(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (isStopped()) return;
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name) || entry.name.startsWith(".")) continue;
      await walkFiles(
        path.join(dir, entry.name),
        visit,
        isStopped,
        depth + 1,
      );
    } else if (entry.isFile()) {
      await visit(path.join(dir, entry.name));
    }
  }
}

/**
 * Line-oriented regex search returning `file:line:content`, capped by `limit`.
 * One call replaces many read_file round-trips over the same files.
 */
export function createGrepSearchTool(): HarnessTool<GrepSearchInput> {
  return {
    name: "grep_search",
    description:
      "ファイル内容検索の既定ツール（grep/rg 等の bash より常にこちら）。正規表現で「ファイル:行: 内容」を返し、node_modules/.git/dist は除外・行は300文字で省略。",
    inputSchema: GrepSearchInputSchema,
    async execute(args, ctx) {
      if (args.pattern.length > MAX_PATTERN_CHARS) {
        return {
          ok: false,
          output: `ERROR: pattern が長すぎます (${args.pattern.length} > ${MAX_PATTERN_CHARS} 文字)。検索語を短くしてください。`,
        };
      }
      if (looksCatastrophic(args.pattern)) {
        return {
          ok: false,
          output:
            "ERROR: 破壊的バックトラックを起こす可能性のある正規表現です（入れ子の量指定子 (a+)+ など）。単純なパターンに書き換えるか、複数回の検索に分けてください。",
        };
      }
      let regex: RegExp;
      try {
        regex = new RegExp(args.pattern);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { ok: false, output: `ERROR: invalid regex: ${msg}` };
      }

      let timedOut = false;
      const deadline = Date.now() + MAX_SEARCH_MS;
      const timeUp = (): boolean => Date.now() > deadline;

      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const isConcise = format === "concise";
      const lineCharCap = isConcise ? CONCISE_MAX_LINE_CHARS : MAX_LINE_CHARS;

      const baseDir = args.path
        ? resolveReadPath(ctx.rootDir, ctx.session.extraDirs, args.path)
        : ctx.rootDir;
      const limit =
        args.limit ?? (isConcise ? CONCISE_DEFAULT_LIMIT : DEFAULT_LIMIT);
      const results: string[] = [];
      let truncated = false;

      const baseStat = await fs.stat(baseDir).catch(() => null);
      const isFile = baseStat?.isFile() ?? false;
      // Workspace-internal hits stay root-relative (stable, testable);
      // extra-directory hits are relative to the registered extraDir so the
      // agent can read them back consistently.
      const matchingExtra = isFile
        ? (ctx.session.extraDirs ?? []).find((dir) => isWithinRoot(dir, baseDir))
        : undefined;
      const relBase = isWithinRoot(ctx.rootDir, baseDir)
        ? ctx.rootDir
        : isFile
          ? matchingExtra ?? path.dirname(baseDir)
          : baseDir;

      const processFile = async (abs: string): Promise<void> => {
        if (truncated || ctx.abortSignal.aborted || timeUp()) {
          if (timeUp()) timedOut = true;
          return;
        }
        // Never surface secrets (`.env*`) or internal/hidden git state. The
        // check runs against the root that actually contains the file, so
        // sensitive files inside `/add-dir` directories are blocked too.
        const governingRoot = isWithinRoot(ctx.rootDir, abs)
          ? ctx.rootDir
          : (ctx.session.extraDirs ?? []).find((dir) => isWithinRoot(dir, abs)) ??
            ctx.rootDir;
        if (readBlockedReason(abs, governingRoot)) return;
        let stat;
        try {
          stat = await fs.stat(abs);
        } catch {
          return;
        }
        if (stat.size > MAX_FILE_BYTES) return;

        let content: string;
        try {
          const buf = await fs.readFile(abs);
          if (buf.includes(0)) return; // skip binary
          // Drop a leading UTF-8 BOM so `^` anchors and line 1 match correctly.
          content = buf.toString("utf8").replace(/^\uFEFF/, "");
        } catch {
          return;
        }

        const rel = path
          .relative(relBase, abs)
          .split(path.sep)
          .join("/");
        const lines = content.split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
          if ((i & 63) === 0) {
            // Check abort + time budget inside the file loop too: a single large
            // file must not lock the event loop past the deadline.
            if (ctx.abortSignal.aborted) return;
            if (timeUp()) {
              timedOut = true;
              return;
            }
          }
          const line = lines[i]!;
          // Giant lines (bundled/minified artifacts) are sliced before the
          // user pattern runs so one line cannot stall the event loop.
          const testable =
            line.length > MAX_REGEX_LINE_CHARS
              ? line.slice(0, MAX_REGEX_LINE_CHARS)
              : line;
          if (regex.test(testable)) {
            if (results.length >= limit) {
              truncated = true;
              return;
            }
            // Slice by code points so an astral character (emoji) is never cut
            // in half, leaving a lone surrogate in the output.
            const lineChars = Array.from(line);
            const shown =
              lineChars.length > lineCharCap
                ? `${lineChars.slice(0, lineCharCap).join("")}…`
                : line;
            results.push(`${rel}:${i + 1}: ${shown}`);
          }
        }
      };

      const isStopped = () => truncated || ctx.abortSignal.aborted || timeUp();
      if (isFile) {
        // A single file path: search it directly instead of letting readdir
        // fail with ENOTDIR and silently return "(no matches)".
        await processFile(baseDir);
      } else {
        await walkFiles(baseDir, processFile, isStopped);
      }

      const timeoutNote = timedOut
        ? `…(検索時間が上限 ${MAX_SEARCH_MS}ms を超えたため中断しました。path で対象を絞るか、パターンを単純化してください)`
        : "";

      if (results.length === 0) {
        return { ok: true, output: timeoutNote || "(no matches)" };
      }

      const lines = [...results];
      if (truncated) {
        lines.push(`…(truncated at ${limit} matches)`);
      }
      if (timeoutNote) lines.push(timeoutNote);
      return { ok: true, output: lines.join("\n") };
    },
  };
}
