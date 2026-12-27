import fs from "node:fs/promises";
import path from "node:path";
import { z } from "zod";
import type { HarnessTool } from "./registry.js";
import { resolveReadablePathWithRoot } from "./safety/read-paths.js";
import {
  formatGateError,
  recordGateDecision,
  type OnGateDecisionFn,
} from "./safety/pre-tool-gate.js";
import { evaluateReadGate } from "./safety/sensitive-paths.js";
import { getRepoSymbolIndex, isTypeScriptParserAvailable } from "./repo-map.js";
import {
  ResponseFormatSchema,
  resolveResponseFormat,
} from "../core/model-profile-variants.js";

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "coverage",
  ".harness-backups",
]);

const SCRIPT_EXTS = new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);

const EXPORT_PATTERN =
  /^\s*export\s+(?:default\s+)?(?:async\s+)?(?:abstract\s+)?(?:declare\s+)?(interface|type|class|function|const|let|var|enum|namespace)\s+([A-Za-z0-9_$]+)/;
const EXPORT_STAR_PATTERN = /^\s*export\s+(\{[^}]*\}|type\s+\{[^}]*\}|\*)/;
const ROUTE_PATTERN =
  /\b(?:app|router|server|route)\.(?:get|post|put|patch|delete|all|use)\s*\(\s*["'`]([^"'`]+)["'`]/;
const MAX_FILE_BYTES = 1_500_000;
const MAX_FILES = 800;
const MAX_EXPORTS_PER_FILE = 60;
const MAX_OUTPUT_CHARS = 16_000;

const RepoOverviewInputSchema = z.object({
  path: z.string().trim().max(1024).optional(),
  max_depth: z.number().int().min(1).max(20).optional(),
  focus_files: z.array(z.string().trim().min(1).max(512)).max(20).optional(),
  token_budget: z.number().int().min(1_024).max(2_048).optional(),
  response_format: ResponseFormatSchema.optional(),
});

type RepoOverviewInput = z.infer<typeof RepoOverviewInputSchema>;

interface FileNode {
  rel: string;
  lines: number;
  exports: string[];
}

function truncate(text: string, maxChars = MAX_OUTPUT_CHARS): string {
  const chars = Array.from(text);
  if (chars.length <= maxChars) return text;
  const headLen = Math.floor(maxChars * 0.7);
  const tailLen = maxChars - headLen;
  // Work in code points so a surrogate pair is never split across the cut.
  return `${chars.slice(0, headLen).join("")}\n…(${chars.length - maxChars} 文字省略)…\n${chars.slice(chars.length - tailLen).join("")}`;
}

function extractExports(content: string): string[] {
  const found: string[] = [];
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const decl = EXPORT_PATTERN.exec(line);
    if (decl) {
      const name = decl[2]!;
      found.push(`L${i + 1}: export ${decl[1]} ${name}`);
    } else if (EXPORT_STAR_PATTERN.test(line)) {
      found.push(`L${i + 1}: ${line.trim().slice(0, 120)}`);
    } else {
      const route = ROUTE_PATTERN.exec(line);
      if (route) {
        found.push(`L${i + 1}: route ${route[1]}`);
      }
    }
    if (found.length >= MAX_EXPORTS_PER_FILE) break;
  }
  return found;
}

async function collectFiles(
  rootDir: string,
  baseDir: string,
  maxDepth: number,
  abortSignal?: AbortSignal,
  onGateDecision?: OnGateDecisionFn,
): Promise<{ files: FileNode[]; truncated: boolean }> {
  const files: FileNode[] = [];
  let truncated = false;
  const stopped = () => truncated || abortSignal?.aborted === true;

  const walk = async (dir: string, depth: number): Promise<void> => {
    if (stopped()) return;
    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (stopped()) return;
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name) || entry.name.startsWith(".")) continue;
        if (depth >= maxDepth) continue;
        await walk(path.join(dir, entry.name), depth + 1);
      } else if (entry.isFile()) {
        if (files.length >= MAX_FILES) {
          truncated = true;
          return;
        }
        const abs = path.join(dir, entry.name);
        // Never read sensitive files (.env*, harness-config.json, credentials)
        // to compute line counts or extract exports/routes.
        const readGate = evaluateReadGate(abs, rootDir);
        if (readGate.state !== "allow") {
          recordGateDecision(onGateDecision, "repo_overview", readGate);
          continue;
        }
        let stat;
        try {
          stat = await fs.stat(abs);
        } catch {
          continue;
        }
        if (stat.size > MAX_FILE_BYTES) {
          const rel = path.relative(rootDir, abs).split(path.sep).join("/");
          files.push({ rel, lines: 0, exports: [] });
          continue;
        }
        const rel = path.relative(rootDir, abs).split(path.sep).join("/");
        let content: string;
        try {
          const buf = await fs.readFile(abs);
          if (buf.includes(0)) continue;
          content = buf.toString("utf8").replace(/^\uFEFF/, "");
        } catch {
          continue;
        }
        const contentLines = content.split(/\r?\n/);
        if (contentLines.length > 0 && contentLines[contentLines.length - 1] === "") {
          contentLines.pop();
        }
        const lines = contentLines.length;
        const exports = SCRIPT_EXTS.has(path.extname(entry.name).toLowerCase())
          ? extractExports(content)
          : [];
        files.push({ rel, lines, exports });
      }
    }
  };

  await walk(baseDir, 0);
  files.sort((a, b) => a.rel.localeCompare(b.rel));
  return { files, truncated };
}

function buildTree(files: readonly FileNode[]): string[] {
  interface DirNode {
    children: Map<string, DirNode>;
    files: FileNode[];
  }
  const root: DirNode = { children: new Map(), files: [] };

  for (const file of files) {
    const parts = file.rel.split("/");
    const fileName = parts.pop()!;
    let node = root;
    for (const part of parts) {
      let next = node.children.get(part);
      if (!next) {
        next = { children: new Map(), files: [] };
        node.children.set(part, next);
      }
      node = next;
    }
    node.files.push({ ...file, rel: fileName });
  }

  const lines: string[] = [];
  const render = (node: DirNode, prefix: string): void => {
    const dirs = Array.from(node.children.keys()).sort();
    const entries = [...dirs.map((d) => ({ kind: "dir" as const, name: d })), ...node.files.map((f) => ({ kind: "file" as const, name: f.rel, lines: f.lines }))];
    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i]!;
      const isLast = i === entries.length - 1;
      const branch = isLast ? "└─ " : "├─ ";
      if (entry.kind === "dir") {
        lines.push(`${prefix}${branch}${entry.name}/`);
        render(node.children.get(entry.name)!, prefix + (isLast ? "   " : "│  "));
      } else {
        const size = entry.lines > 0 ? ` (${entry.lines}行)` : "";
        lines.push(`${prefix}${branch}${entry.name}${size}`);
      }
    }
  };
  render(root, "");
  return lines;
}

/**
 * One-shot repository reconnaissance: directory tree with file line counts plus
 * the primary exports/routes of every TS/JS file. Replaces dozens of list_dir
 * and read_file round-trips at the start of a review or investigation.
 */
export function createRepoOverviewTool(): HarnessTool<RepoOverviewInput> {
  return {
    name: "repo_overview",
    description:
      "リポジトリ全体を1回で俯瞰する。ディレクトリツリー・各ファイル行数・TS/JSの主要export（関数/クラス/型/ルート）をまとめて返す。node_modules/.git/dist/.harness-backups は除外。コードレビューや大規模調査の最初に使う。",
    inputSchema: RepoOverviewInputSchema,
    async execute(args, ctx) {
      const resolved = args.path
        ? resolveReadablePathWithRoot(ctx, args.path)
        : { absPath: ctx.rootDir, matchedRoot: ctx.rootDir };
      const baseDir = resolved.absPath;
      const governingRoot = resolved.matchedRoot;
      const baseGate = evaluateReadGate(baseDir, governingRoot);
      if (baseGate.state !== "allow") {
        recordGateDecision(ctx.onGateDecision, "repo_overview", baseGate);
        return {
          ok: false,
          output:
            baseGate.state === "indeterminate"
              ? formatGateError(baseGate)
              : `ERROR: ${baseGate.reason}`,
        };
      }
      const maxDepth = args.max_depth ?? 8;

      const { files, truncated } = await collectFiles(
        governingRoot,
        baseDir,
        maxDepth,
        ctx.abortSignal,
        ctx.onGateDecision,
      );

      if (files.length === 0) {
        return { ok: true, output: "(no files found)" };
      }

      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const isConcise = format === "concise";
      const sections: string[] = ["=== ディレクトリツリー ===", ...buildTree(files)];

      const effectiveTokenBudget =
        args.token_budget ?? (isConcise ? 1_024 : undefined);
      const repoMap = isTypeScriptParserAvailable()
        ? getRepoSymbolIndex(governingRoot).buildRankedRepoMap({
            subDir: baseDir,
            ...(args.focus_files ? { focusFiles: args.focus_files } : {}),
            ...(effectiveTokenBudget !== undefined
              ? { tokenBudget: effectiveTokenBudget }
              : {}),
            ...(ctx.onGateDecision ? { onGateDecision: ctx.onGateDecision } : {}),
          })
        : { text: "", tokens: 0, entries: [] };
      if (repoMap.text) {
        sections.push(
          "",
          `=== Repo Map (TS/JS 参照ランク順 · ~${repoMap.tokens} tok) ===`,
          repoMap.text,
        );
      }

      const withExports = files.filter((f) => f.exports.length > 0);
      if (withExports.length > 0 && (!isConcise || !repoMap.text)) {
        sections.push("", "=== 主要エクスポート (TS/JS) ===");
        for (const file of withExports) {
          sections.push(`${file.rel}`);
          for (const exp of file.exports) {
            sections.push(`  - ${exp}`);
          }
        }
      }

      if (truncated) {
        sections.push(
          "",
          `…(ファイル数が上限 ${MAX_FILES} に達したため一部省略。path / max_depth で範囲を絞ってください)`,
        );
      }

      return { ok: true, output: truncate(sections.join("\n")) };
    },
  };
}
