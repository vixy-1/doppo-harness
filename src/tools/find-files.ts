import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { HarnessTool } from "./registry.js";
import { resolveReadPath } from "./safety/read-paths.js";
import { isWithinRoot } from "./safety/path-utils.js";
import {
  ResponseFormatSchema,
  resolveResponseFormat,
} from "../core/model-profile-variants.js";

const DEFAULT_LIMIT = 100;
const CONCISE_DEFAULT_LIMIT = 30;

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  ".harness-backups",
  "dist",
  "coverage",
]);

const FindFilesInputSchema = z.object({
  pattern: z.string().trim().min(1).max(500),
  path: z.string().trim().max(1024).optional(),
  limit: z.number().int().min(1).max(2000).optional(),
  response_format: ResponseFormatSchema.optional(),
});

type FindFilesInput = z.infer<typeof FindFilesInputSchema>;

function globToRegExp(glob: string): RegExp {
  const normalized = glob.replace(/\\/g, "/");
  let out = "^";
  for (let i = 0; i < normalized.length; i++) {
    const ch = normalized[i]!;
    if (ch === "*") {
      if (normalized[i + 1] === "*") {
        out += ".*";
        i += 1;
        if (normalized[i + 1] === "/") i += 1;
      } else {
        out += "[^/]*";
      }
    } else if (ch === "?") {
      out += "[^/]";
    } else if (ch === "[") {
      // Translate a glob character class `[...]` (with `!`/`^` negation) into
      // an equivalent RegExp class instead of escaping the brackets literally.
      let j = i + 1;
      let negate = false;
      if (normalized[j] === "!" || normalized[j] === "^") {
        negate = true;
        j += 1;
      }
      let body = "";
      let closed = false;
      let first = true;
      for (; j < normalized.length; j++) {
        const c = normalized[j]!;
        if (c === "]" && !first) {
          closed = true;
          break;
        }
        first = false;
        if (c === "\\" || c === "]" || c === "[") body += `\\${c}`;
        else if (c === "^") body += "\\^";
        else body += c;
      }
      if (closed) {
        out += `[${negate ? "^" : ""}${body}]`;
        i = j;
      } else {
        // Unterminated class: treat the `[` literally rather than throwing.
        out += "\\[";
      }
    } else if ("/^$.+()|]{}".includes(ch)) {
      out += `\\${ch}`;
    } else {
      out += ch;
    }
  }
  return new RegExp(`${out}$`);
}

async function walk(
  dir: string,
  relBase: string,
  visit: (abs: string, rel: string) => void,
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
      await walk(
        path.join(dir, entry.name),
        relBase,
        visit,
        isStopped,
        depth + 1,
      );
    } else if (entry.isFile()) {
      const abs = path.join(dir, entry.name);
      visit(abs, path.relative(relBase, abs).split(path.sep).join("/"));
    }
  }
}

/**
 * Name/path search that replaces repeated list_dir + read_file round-trips.
 * Returns root-relative paths, newest workflow first, capped by `limit`.
 */
export function createFindFilesTool(): HarnessTool<FindFilesInput> {
  return {
    name: "find_files",
    description:
      "ファイル名・パス検索の既定ツール（検索は bash より常にこちら）。glob または部分一致で検索（例: **/*.ts, controller）し、node_modules/.git/dist/.harness-backups を除外。",
    inputSchema: FindFilesInputSchema,
    async execute(args, ctx) {
      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const baseDir = args.path
        ? resolveReadPath(ctx.rootDir, ctx.session.extraDirs, args.path)
        : ctx.rootDir;
      const limit =
        args.limit ??
        (format === "concise" ? CONCISE_DEFAULT_LIMIT : DEFAULT_LIMIT);
      const hasGlob = /[*?\[]/.test(args.pattern);
      let matcher: RegExp | null = null;
      if (hasGlob) {
        try {
          matcher = globToRegExp(args.pattern);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return {
            ok: false,
            output: `ERROR: Invalid glob pattern "${args.pattern}": ${msg}`,
          };
        }
      }
      const needle = args.pattern.toLowerCase();
      const matches: string[] = [];

      const isStopped = () =>
        ctx.abortSignal.aborted || matches.length >= limit + 1;
      const consider = (rel: string): void => {
        if (isStopped()) return;
        const hit = matcher
          ? matcher.test(rel)
          : rel.toLowerCase().includes(needle);
        if (hit) matches.push(rel);
      };

      const baseStat = await fs.stat(baseDir).catch(() => null);
      if (baseStat?.isFile()) {
        // A single file path: match it directly instead of letting readdir
        // fail with ENOTDIR and silently return "(no matches)".
        const matchingExtra = (ctx.session.extraDirs ?? []).find((dir) =>
          isWithinRoot(dir, baseDir),
        );
        const relBase = isWithinRoot(ctx.rootDir, baseDir)
          ? ctx.rootDir
          : matchingExtra ?? path.dirname(baseDir);
        consider(path.relative(relBase, baseDir).split(path.sep).join("/"));
      } else {
        // Root-relative paths inside the workspace (stable); base-relative for
        // extra read-only directories so hits read back through the same root.
        const relBase = isWithinRoot(ctx.rootDir, baseDir)
          ? ctx.rootDir
          : baseDir;
        await walk(baseDir, relBase, (_abs, rel) => consider(rel), isStopped);
      }

      if (matches.length === 0) {
        return { ok: true, output: "(no matches)" };
      }

      const truncated = matches.length > limit;
      const shown = matches.slice(0, limit);
      const lines = shown.map((m) => m);
      if (truncated) {
        lines.push(`…(truncated at ${limit} matches)`);
      }
      return { ok: true, output: lines.join("\n") };
    },
  };
}
