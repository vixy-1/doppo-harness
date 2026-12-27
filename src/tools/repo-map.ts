import crypto from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import type ts from "typescript";
import { z } from "zod";
import { estimateStringTokens } from "../core/context-manager.js";
import type { HarnessTool } from "./registry.js";
import {
  formatGateError,
  recordGateDecision,
  type OnGateDecisionFn,
} from "./safety/pre-tool-gate.js";
import { resolveReadablePathWithRoot } from "./safety/read-paths.js";
import { evaluateReadGate } from "./safety/sensitive-paths.js";
import {
  ResponseFormatSchema,
  resolveResponseFormat,
} from "../core/model-profile-variants.js";

const require = createRequire(import.meta.url);
let cachedTs: typeof ts | null | undefined;

function tryLoadTypeScript(): typeof ts | null {
  if (cachedTs !== undefined) {
    return cachedTs;
  }
  try {
    cachedTs = require("typescript") as typeof ts;
    return cachedTs;
  } catch {
    cachedTs = null;
    return null;
  }
}

function loadTypeScript(): typeof ts {
  const lib = tryLoadTypeScript();
  if (!lib) {
    throw new Error("typescript compiler API is unavailable");
  }
  return lib;
}

export function isTypeScriptParserAvailable(): boolean {
  return tryLoadTypeScript() !== null;
}

const TS_JS_EXTS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "coverage",
  ".harness-backups",
  ".doppo",
]);

const MAX_FILE_BYTES = 1_500_000;
const MAX_INDEXED_FILES = 1_000;
const MIN_MAP_TOKEN_BUDGET = 1_024;
const MAX_MAP_TOKEN_BUDGET = 2_048;
const DEFAULT_MAP_TOKEN_BUDGET = 1_536;
const FIND_SYMBOL_MAX_OUTPUT_CHARS = 4_000;
const REFERENCES_MAX_OUTPUT_CHARS = 4_000;
const OUTLINE_MAX_OUTPUT_CHARS = 6_000;

export type SymbolDefKind =
  | "function"
  | "class"
  | "interface"
  | "type"
  | "enum"
  | "const"
  | "method";

export interface IndexedSymbolDef {
  readonly name: string;
  readonly kind: SymbolDefKind;
  readonly exported: boolean;
  readonly line: number;
  readonly endLine: number;
  readonly signature: string;
}

export interface IndexedFileRecord {
  readonly relPath: string;
  readonly mtimeMs: number;
  readonly sha256: string;
  readonly lineCount: number;
  readonly definitions: readonly IndexedSymbolDef[];
  readonly rawImports: readonly string[];
  /** Map of identifier name -> sorted unique 1-based reference line numbers (excluding definition lines of that name). */
  readonly identifierLines: ReadonlyMap<string, readonly number[]>;
}

export interface RankedRepoMapEntry {
  readonly relPath: string;
  readonly score: number;
  readonly incomingRefs: number;
  readonly definitions: readonly IndexedSymbolDef[];
}

function scriptKindFor(tsLib: typeof ts, filePath: string): ts.ScriptKind {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".tsx") return tsLib.ScriptKind.TSX;
  if (ext === ".jsx") return tsLib.ScriptKind.JSX;
  if (ext === ".js" || ext === ".mjs" || ext === ".cjs") {
    return tsLib.ScriptKind.JS;
  }
  return tsLib.ScriptKind.TS;
}

function hasExportModifier(tsLib: typeof ts, node: ts.Node): boolean {
  if (!tsLib.canHaveModifiers(node)) return false;
  const mods = tsLib.getModifiers(node);
  return Boolean(mods?.some((m) => m.kind === tsLib.SyntaxKind.ExportKeyword));
}

function cleanSignature(raw: string, maxLen = 120): string {
  const collapsed = raw.replace(/\r?\n/g, " ").replace(/\s+/g, " ").trim();
  return collapsed.length > maxLen ? `${collapsed.slice(0, maxLen - 1)}…` : collapsed;
}

function extractSignatureHeader(
  sourceText: string,
  startPos: number,
  bodyPos: number | undefined,
  endPos: number,
): string {
  const sliceEnd =
    bodyPos !== undefined && bodyPos > startPos ? bodyPos : Math.min(endPos, startPos + 160);
  return cleanSignature(sourceText.slice(startPos, sliceEnd).replace(/[{;]\s*$/, ""));
}

function parseTsJsFile(
  relPath: string,
  content: string,
  mtimeMs: number,
  sha256: string,
): IndexedFileRecord {
  const tsLib = loadTypeScript();
  const sf = tsLib.createSourceFile(
    relPath,
    content,
    tsLib.ScriptTarget.Latest,
    true,
    scriptKindFor(tsLib, relPath),
  );

  const lineOf = (pos: number): number =>
    sf.getLineAndCharacterOfPosition(pos).line + 1;

  const definitions: IndexedSymbolDef[] = [];
  const defLinesByName = new Map<string, Set<number>>();
  const addDef = (def: IndexedSymbolDef) => {
    definitions.push(def);
    let set = defLinesByName.get(def.name);
    if (!set) {
      set = new Set<number>();
      defLinesByName.set(def.name, set);
    }
    set.add(def.line);
  };

  const rawImports: string[] = [];

  for (const stmt of sf.statements) {
    if (
      tsLib.isImportDeclaration(stmt) &&
      tsLib.isStringLiteral(stmt.moduleSpecifier)
    ) {
      rawImports.push(stmt.moduleSpecifier.text);
      continue;
    }
    if (
      tsLib.isExportDeclaration(stmt) &&
      stmt.moduleSpecifier &&
      tsLib.isStringLiteral(stmt.moduleSpecifier)
    ) {
      rawImports.push(stmt.moduleSpecifier.text);
      continue;
    }

    const exported = hasExportModifier(tsLib, stmt);
    const startPos = stmt.getStart(sf);
    const line = lineOf(startPos);
    const endLine = lineOf(stmt.getEnd());

    if (tsLib.isFunctionDeclaration(stmt) && stmt.name) {
      addDef({
        name: stmt.name.text,
        kind: "function",
        exported,
        line,
        endLine,
        signature: extractSignatureHeader(content, startPos, stmt.body?.getStart(sf), stmt.getEnd()),
      });
    } else if (tsLib.isClassDeclaration(stmt) && stmt.name) {
      const className = stmt.name.text;
      const bracePos = content.indexOf("{", startPos);
      addDef({
        name: className,
        kind: "class",
        exported,
        line,
        endLine,
        signature: extractSignatureHeader(
          content,
          startPos,
          bracePos > startPos ? bracePos : undefined,
          stmt.getEnd(),
        ),
      });
      for (const member of stmt.members) {
        if (tsLib.isMethodDeclaration(member) && member.name && tsLib.isIdentifier(member.name)) {
          const mStart = member.getStart(sf);
          addDef({
            name: `${className}.${member.name.text}`,
            kind: "method",
            exported,
            line: lineOf(mStart),
            endLine: lineOf(member.getEnd()),
            signature: extractSignatureHeader(
              content,
              mStart,
              member.body?.getStart(sf),
              member.getEnd(),
            ),
          });
        }
      }
    } else if (tsLib.isInterfaceDeclaration(stmt)) {
      const bracePos = content.indexOf("{", startPos);
      addDef({
        name: stmt.name.text,
        kind: "interface",
        exported,
        line,
        endLine,
        signature: extractSignatureHeader(
          content,
          startPos,
          bracePos > startPos ? bracePos : undefined,
          stmt.getEnd(),
        ),
      });
    } else if (tsLib.isTypeAliasDeclaration(stmt)) {
      addDef({
        name: stmt.name.text,
        kind: "type",
        exported,
        line,
        endLine: endLine,
        signature: cleanSignature(content.slice(startPos, stmt.getEnd()), 120),
      });
    } else if (tsLib.isEnumDeclaration(stmt)) {
      const bracePos = content.indexOf("{", startPos);
      addDef({
        name: stmt.name.text,
        kind: "enum",
        exported,
        line,
        endLine,
        signature: extractSignatureHeader(
          content,
          startPos,
          bracePos > startPos ? bracePos : undefined,
          stmt.getEnd(),
        ),
      });
    } else if (tsLib.isVariableStatement(stmt)) {
      for (const decl of stmt.declarationList.declarations) {
        if (!tsLib.isIdentifier(decl.name)) continue;
        const init = decl.initializer;
        const isFnExpr =
          init !== undefined &&
          (tsLib.isArrowFunction(init) || tsLib.isFunctionExpression(init));
        if (!exported && !isFnExpr) continue;
        const dStart = decl.getStart(sf);
        const typeText = decl.type
          ? `: ${cleanSignature(content.slice(decl.type.getStart(sf), decl.type.getEnd()), 80)}`
          : "";
        let sig: string;
        if (
          isFnExpr &&
          init &&
          (tsLib.isArrowFunction(init) || tsLib.isFunctionExpression(init))
        ) {
          sig = cleanSignature(
            `${exported ? "export " : ""}const ${extractSignatureHeader(content, dStart, init.body.getStart(sf), decl.getEnd())}`,
            120,
          );
        } else {
          // Non-function const/let/var: emit name + optional type annotation ONLY
          // (never slice initializer literals/values into signatures).
          sig = cleanSignature(
            `${exported ? "export " : ""}const ${decl.name.text}${typeText}`,
            120,
          );
        }
        addDef({
          name: decl.name.text,
          kind: isFnExpr ? "function" : "const",
          exported,
          line: lineOf(dStart),
          endLine: lineOf(decl.getEnd()),
          signature: sig,
        });
      }
    }
  }

  // Collect identifier occurrences across AST for fast `references_of` lookups.
  const identLines = new Map<string, Set<number>>();
  const visit = (node: ts.Node): void => {
    if (tsLib.isIdentifier(node)) {
      const name = node.text;
      const line = lineOf(node.getStart(sf));
      const defSet = defLinesByName.get(name);
      if (!defSet || !defSet.has(line)) {
        let set = identLines.get(name);
        if (!set) {
          set = new Set<number>();
          identLines.set(name, set);
        }
        set.add(line);
      }
    }
    tsLib.forEachChild(node, visit);
  };
  visit(sf);

  const identifierLines = new Map<string, readonly number[]>();
  for (const [name, lineSet] of identLines) {
    identifierLines.set(
      name,
      [...lineSet].sort((a, b) => a - b),
    );
  }

  return {
    relPath,
    mtimeMs,
    sha256,
    lineCount: content.split(/\r?\n/).length,
    definitions,
    rawImports: [...new Set(rawImports)],
    identifierLines,
  };
}

function resolveRelativeImport(
  fromRelPath: string,
  specifier: string,
  knownFiles: ReadonlySet<string>,
): string | null {
  if (!specifier.startsWith(".")) return null;
  const fromDir = path.posix.dirname(fromRelPath);
  const rawJoined = path.posix.normalize(path.posix.join(fromDir, specifier));
  if (rawJoined.startsWith("..")) return null;

  const candidates: string[] = [rawJoined];
  // TypeScript ESM imports often end with `.js` / `.mjs` / `.cjs` pointing to `.ts` / `.mts` / `.cts`.
  const ext = path.posix.extname(rawJoined);
  if (ext === ".js" || ext === ".jsx" || ext === ".mjs" || ext === ".cjs") {
    const stem = rawJoined.slice(0, -ext.length);
    const tsMap: Record<string, string[]> = {
      ".js": [".ts", ".tsx", ".js", ".jsx"],
      ".jsx": [".tsx", ".jsx"],
      ".mjs": [".mts", ".mjs"],
      ".cjs": [".cts", ".cjs"],
    };
    for (const alt of tsMap[ext] ?? []) {
      candidates.push(`${stem}${alt}`);
    }
  } else if (!ext) {
    for (const alt of [".ts", ".tsx", ".mts", ".js", ".jsx", ".mjs"]) {
      candidates.push(`${rawJoined}${alt}`);
      candidates.push(`${rawJoined}/index${alt}`);
    }
  }

  for (const c of candidates) {
    if (knownFiles.has(c)) return c;
  }
  return null;
}

/**
 * Per-workspace cached TS/JS symbol & reference-graph index with `mtimeMs + sha256`
 * invalidation. Zero native dependencies, zero vector embeddings.
 */
export class RepoSymbolIndex {
  private readonly fileCache = new Map<string, IndexedFileRecord>();
  private cacheHits = 0;
  private cacheMisses = 0;

  constructor(private readonly rootDir: string) {}

  getCacheStats(): { hits: number; misses: number; cachedFiles: number } {
    return {
      hits: this.cacheHits,
      misses: this.cacheMisses,
      cachedFiles: this.fileCache.size,
    };
  }

  refresh(
    subDir?: string,
    onGateDecision?: OnGateDecisionFn,
  ): IndexedFileRecord[] {
    const rootAbs = path.resolve(this.rootDir);
    const scanBase = subDir ? path.resolve(subDir) : rootAbs;
    const discovered = new Set<string>();
    const results: IndexedFileRecord[] = [];

    const isMissingEntryError = (err: unknown): boolean => {
      const code =
        typeof err === "object" && err !== null && "code" in err
          ? (err as { code?: unknown }).code
          : undefined;
      return code === "ENOENT" || code === "ENOTDIR";
    };

    const indexSingleFile = (abs: string): void => {
      const ext = path.extname(abs).toLowerCase();
      if (!TS_JS_EXTS.has(ext)) return;

      const gate = evaluateReadGate(abs, rootAbs);
      if (gate.state !== "allow") {
        recordGateDecision(onGateDecision, "repo_map", gate);
        return;
      }

      let stat: fs.Stats;
      try {
        stat = fs.lstatSync(abs);
      } catch (err) {
        if (isMissingEntryError(err)) return;
        throw err;
      }
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_FILE_BYTES) {
        return;
      }

      const rel = path.relative(rootAbs, abs).replace(/\\/g, "/");
      discovered.add(rel);

      let bytes: Buffer;
      try {
        bytes = fs.readFileSync(abs);
      } catch (err) {
        if (isMissingEntryError(err)) return;
        throw err;
      }
      const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
      const cached = this.fileCache.get(rel);
      if (cached && cached.mtimeMs === stat.mtimeMs && cached.sha256 === sha256) {
        this.cacheHits += 1;
        results.push(cached);
        return;
      }
      this.cacheMisses += 1;
      const parsed = parseTsJsFile(rel, bytes.toString("utf8"), stat.mtimeMs, sha256);
      this.fileCache.set(rel, parsed);
      results.push(parsed);
    };

    const walk = (dir: string, depth: number): void => {
      if (depth > 16 || discovered.size >= MAX_INDEXED_FILES) return;
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch (err) {
        if (isMissingEntryError(err)) return;
        throw err;
      }
      entries.sort((a, b) => a.name.localeCompare(b.name));
      for (const entry of entries) {
        if (discovered.size >= MAX_INDEXED_FILES) break;
        if (entry.isSymbolicLink()) continue;
        const abs = path.join(dir, entry.name);
        if (entry.isDirectory()) {
          if (IGNORED_DIRS.has(entry.name) || entry.name.startsWith(".")) continue;
          walk(abs, depth + 1);
          continue;
        }
        if (!entry.isFile()) continue;
        indexSingleFile(abs);
      }
    };

    let baseStat: fs.Stats | null = null;
    try {
      baseStat = fs.lstatSync(scanBase);
    } catch (err) {
      if (!isMissingEntryError(err)) throw err;
    }
    if (baseStat?.isFile() && !baseStat.isSymbolicLink()) {
      indexSingleFile(scanBase);
    } else if (baseStat?.isDirectory()) {
      walk(scanBase, 0);
    }

    // Evict removed files when scanning from root.
    if (scanBase === rootAbs) {
      for (const rel of [...this.fileCache.keys()]) {
        if (!discovered.has(rel)) {
          this.fileCache.delete(rel);
        }
      }
    }
    return results;
  }

  /**
   * Builds a ranked TS/JS Repo Map (incoming reference score + neighbor boost
   * for focus/edited files) strictly bounded to `tokenBudget` (1,024..2,048 tokens).
   */
  buildRankedRepoMap(opts: {
    subDir?: string;
    focusFiles?: readonly string[];
    tokenBudget?: number;
    onGateDecision?: OnGateDecisionFn;
  } = {}): {
    text: string;
    tokens: number;
    entries: RankedRepoMapEntry[];
  } {
    const budget = Math.max(
      MIN_MAP_TOKEN_BUDGET,
      Math.min(MAX_MAP_TOKEN_BUDGET, opts.tokenBudget ?? DEFAULT_MAP_TOKEN_BUDGET),
    );
    const records = this.refresh(opts.subDir, opts.onGateDecision);
    if (records.length === 0) {
      return { text: "", tokens: 0, entries: [] };
    }

    const known = new Set(records.map((r) => r.relPath));
    const outgoing = new Map<string, Set<string>>();
    const incoming = new Map<string, Set<string>>();
    for (const r of records) {
      outgoing.set(r.relPath, new Set());
      incoming.set(r.relPath, new Set());
    }
    for (const r of records) {
      for (const spec of r.rawImports) {
        const target = resolveRelativeImport(r.relPath, spec, known);
        if (target && target !== r.relPath) {
          outgoing.get(r.relPath)!.add(target);
          incoming.get(target)!.add(r.relPath);
        }
      }
    }

    const focusSet = new Set(
      (opts.focusFiles ?? [])
        .map((f) => f.trim().replace(/\\/g, "/").replace(/^(?:\.\/)+/, ""))
        .filter(Boolean),
    );
    const neighborSet = new Set<string>();
    for (const f of focusSet) {
      for (const imp of outgoing.get(f) ?? []) neighborSet.add(imp);
      for (const ref of incoming.get(f) ?? []) neighborSet.add(ref);
    }

    const ranked: RankedRepoMapEntry[] = records
      .map((r) => {
        const inCount = incoming.get(r.relPath)?.size ?? 0;
        const exportedDefs = r.definitions.filter((d) => d.exported);
        const defsToShow = exportedDefs.length > 0 ? exportedDefs : r.definitions;
        const focusBoost = focusSet.has(r.relPath)
          ? 8
          : neighborSet.has(r.relPath)
            ? 4
            : 0;
        const score = inCount * 2 + exportedDefs.length * 0.5 + focusBoost;
        return {
          relPath: r.relPath,
          score,
          incomingRefs: inCount,
          definitions: defsToShow,
        };
      })
      .sort((a, b) => b.score - a.score || a.relPath.localeCompare(b.relPath));

    const lines: string[] = [];
    let usedTokens = 0;
    const included: RankedRepoMapEntry[] = [];

    for (const entry of ranked) {
      const tag = focusSet.has(entry.relPath)
        ? " [focus]"
        : neighborSet.has(entry.relPath)
          ? " [neighbor]"
          : "";
      const fileLines: string[] = [
        `${entry.relPath} (refs:${entry.incomingRefs}${tag})`,
      ];
      for (const def of entry.definitions.slice(0, 12)) {
        const candidateLine = `  L${def.line}: ${def.signature}`;
        const tentativeBlock = [...fileLines, candidateLine].join("\n");
        const tentativeFull =
          lines.length > 0 ? `${lines.join("\n")}\n${tentativeBlock}` : tentativeBlock;
        if (estimateStringTokens(tentativeFull) > budget) {
          break;
        }
        fileLines.push(candidateLine);
      }
      const block = fileLines.join("\n");
      const candidateText = lines.length > 0 ? `${lines.join("\n")}\n${block}` : block;
      const candidateTokens = estimateStringTokens(candidateText);
      if (candidateTokens > budget) {
        if (lines.length === 0) {
          const trimmedHeader = `${entry.relPath} (refs:${entry.incomingRefs}${tag})`.slice(0, Math.max(64, budget * 2));
          lines.push(trimmedHeader);
          included.push({ ...entry, definitions: [] });
          usedTokens = estimateStringTokens(trimmedHeader);
        }
        break;
      }
      lines.push(block);
      included.push(entry);
      usedTokens = candidateTokens;
    }

    const text = lines.join("\n");
    return { text, tokens: usedTokens, entries: included };
  }
}

const INDEX_CACHE_BY_ROOT = new Map<string, RepoSymbolIndex>();
const MAX_CACHED_ROOTS = 8;

export function getRepoSymbolIndex(rootDir: string): RepoSymbolIndex {
  const key = path.resolve(rootDir);
  let idx = INDEX_CACHE_BY_ROOT.get(key);
  if (!idx) {
    if (INDEX_CACHE_BY_ROOT.size >= MAX_CACHED_ROOTS) {
      const oldest = INDEX_CACHE_BY_ROOT.keys().next().value;
      if (oldest !== undefined) INDEX_CACHE_BY_ROOT.delete(oldest);
    }
    idx = new RepoSymbolIndex(key);
    INDEX_CACHE_BY_ROOT.set(key, idx);
  }
  return idx;
}

function capText(text: string, maxChars: number): string {
  const chars = [...text];
  if (chars.length <= maxChars) return text;
  return `${chars.slice(0, maxChars - 1).join("")}…`;
}

const FindSymbolSchema = z.object({
  name: z.string().trim().min(1).max(200),
  path: z.string().trim().max(1024).optional(),
  limit: z.number().int().min(1).max(50).optional(),
  response_format: ResponseFormatSchema.optional(),
});
type FindSymbolInput = z.infer<typeof FindSymbolSchema>;

/**
 * `find_symbol(name)`: returns TS/JS definition locations and signatures ONLY
 * (never function bodies). Follow up with `read_file` for implementation lines.
 */
export function createFindSymbolTool(): HarnessTool<FindSymbolInput> {
  return {
    name: "find_symbol",
    description:
      "TS/JS シンボル名から定義位置（ファイル:行）とシグネチャのみを返す既定ツール（本文は返さない。詳細が必要な箇所だけ read_file へ進む。bash より常にこちら）。",
    inputSchema: FindSymbolSchema,
    async execute(args, ctx) {
      const resolved = args.path
        ? resolveReadablePathWithRoot(ctx, args.path)
        : { absPath: ctx.rootDir, matchedRoot: ctx.rootDir };
      const gate = evaluateReadGate(resolved.absPath, resolved.matchedRoot);
      if (gate.state !== "allow") {
        recordGateDecision(ctx.onGateDecision, "find_symbol", gate);
        return {
          ok: false,
          output: gate.state === "indeterminate" ? formatGateError(gate) : `ERROR: ${gate.reason}`,
        };
      }
      const index = getRepoSymbolIndex(resolved.matchedRoot);
      const records = index.refresh(resolved.absPath, ctx.onGateDecision);
      const queryLower = args.name.toLowerCase();
      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const limit = args.limit ?? (format === "concise" ? 10 : 25);

      const exact: string[] = [];
      const partial: string[] = [];
      for (const rec of records) {
        for (const def of rec.definitions) {
          const shortName = def.name.includes(".")
            ? def.name.slice(def.name.lastIndexOf(".") + 1)
            : def.name;
          const line = `${rec.relPath}:${def.line} [${def.exported ? "export " : ""}${def.kind}] ${def.signature}`;
          if (def.name === args.name || shortName === args.name) {
            exact.push(line);
          } else if (def.name.toLowerCase().includes(queryLower)) {
            partial.push(line);
          }
        }
      }

      const hits = [...exact, ...partial];
      if (hits.length === 0) {
        return { ok: true, output: `(no symbol definitions matching "${args.name}")` };
      }
      const shown = hits.slice(0, limit);
      const footer =
        hits.length > shown.length
          ? `\n…(${hits.length - shown.length} 件省略; 本文は read_file で取得)`
          : "\n(定義位置とシグネチャのみ。本文は read_file で取得してください)";
      return {
        ok: true,
        output: capText(`${shown.join("\n")}${footer}`, FIND_SYMBOL_MAX_OUTPUT_CHARS),
      };
    },
  };
}

const ReferencesOfSchema = z.object({
  symbol: z.string().trim().min(1).max(200),
  path: z.string().trim().max(1024).optional(),
  limit: z.number().int().min(1).max(100).optional(),
  response_format: ResponseFormatSchema.optional(),
});
type ReferencesOfInput = z.infer<typeof ReferencesOfSchema>;

/**
 * `references_of(symbol)`: returns referencing `file:line` coordinates ONLY
 * across TS/JS files (strictly bounded; use `read_file` to inspect context).
 */
export function createReferencesOfTool(): HarnessTool<ReferencesOfInput> {
  return {
    name: "references_of",
    description:
      "TS/JS シンボルの参照元ファイルと行番号のみを返す既定ツール（本文は返さない。必要な行範囲だけ read_file で読む。bash より常にこちら）。",
    inputSchema: ReferencesOfSchema,
    async execute(args, ctx) {
      const resolved = args.path
        ? resolveReadablePathWithRoot(ctx, args.path)
        : { absPath: ctx.rootDir, matchedRoot: ctx.rootDir };
      const gate = evaluateReadGate(resolved.absPath, resolved.matchedRoot);
      if (gate.state !== "allow") {
        recordGateDecision(ctx.onGateDecision, "references_of", gate);
        return {
          ok: false,
          output: gate.state === "indeterminate" ? formatGateError(gate) : `ERROR: ${gate.reason}`,
        };
      }
      const index = getRepoSymbolIndex(resolved.matchedRoot);
      const records = index.refresh(resolved.absPath, ctx.onGateDecision);
      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const limit = args.limit ?? (format === "concise" ? 15 : 40);
      const targetName = args.symbol.includes(".")
        ? args.symbol.slice(args.symbol.lastIndexOf(".") + 1)
        : args.symbol;

      const refs: string[] = [];
      for (const rec of records) {
        const lines = rec.identifierLines.get(targetName);
        if (!lines) continue;
        for (const ln of lines) {
          refs.push(`${rec.relPath}:${ln}`);
        }
      }
      if (refs.length === 0) {
        return { ok: true, output: `(no references found for "${args.symbol}")` };
      }
      const shown = refs.slice(0, limit);
      const footer =
        refs.length > shown.length
          ? `\n…(${refs.length - shown.length} 件省略; 必要な箇所のみ read_file で取得)`
          : "\n(参照元ファイル:行のみ。本文は read_file で取得してください)";
      return {
        ok: true,
        output: capText(`${shown.join("\n")}${footer}`, REFERENCES_MAX_OUTPUT_CHARS),
      };
    },
  };
}

const OutlineFileSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  max_symbols: z.number().int().min(1).max(200).optional(),
  response_format: ResponseFormatSchema.optional(),
});
type OutlineFileInput = z.infer<typeof OutlineFileSchema>;

/**
 * `outline_file(path)`: returns a concise TS/JS definitions list ONLY
 * (`L<start>-L<end> [export] <kind> <signature>`) without file body lines.
 */
export function createOutlineFileTool(): HarnessTool<OutlineFileInput> {
  return {
    name: "outline_file",
    description:
      "単一 TS/JS ファイルの定義一覧（行範囲とシグネチャのみ）を返す既定ツール。本文は返さず、読むべき行範囲の特定に使う（bash より常にこちら）。",
    inputSchema: OutlineFileSchema,
    async execute(args, ctx) {
      const resolved = resolveReadablePathWithRoot(ctx, args.path);
      const gate = evaluateReadGate(resolved.absPath, resolved.matchedRoot);
      if (gate.state !== "allow") {
        recordGateDecision(ctx.onGateDecision, "outline_file", gate);
        return {
          ok: false,
          output: gate.state === "indeterminate" ? formatGateError(gate) : `ERROR: ${gate.reason}`,
        };
      }
      const ext = path.extname(resolved.absPath).toLowerCase();
      if (!TS_JS_EXTS.has(ext)) {
        return {
          ok: false,
          output: `ERROR: outline_file supports TS/JS files only (got "${ext || "no extension"}"); use file_outline or read_file instead.`,
        };
      }
      let stat: fs.Stats;
      try {
        stat = fs.lstatSync(resolved.absPath);
      } catch (err) {
        return {
          ok: false,
          output: `ERROR: cannot access file: ${err instanceof Error ? err.message : String(err)}`,
        };
      }
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_FILE_BYTES) {
        return {
          ok: false,
          output: "ERROR: target must be a regular non-symlink file within size cap",
        };
      }
      const rel = path.relative(path.resolve(resolved.matchedRoot), resolved.absPath).replace(/\\/g, "/");
      const bytes = fs.readFileSync(resolved.absPath);
      const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
      const parsed = parseTsJsFile(rel, bytes.toString("utf8"), stat.mtimeMs, sha256);

      if (parsed.definitions.length === 0) {
        return { ok: true, output: `${rel} (${parsed.lineCount} lines): (no top-level definitions)` };
      }
      const format = resolveResponseFormat(
        args.response_format,
        ctx.defaultResponseFormat,
      );
      const maxSymbols = args.max_symbols ?? (format === "concise" ? 40 : 100);
      const shown = parsed.definitions.slice(0, maxSymbols);
      const lines = [
        `${rel} (${parsed.lineCount} lines, ${parsed.definitions.length} definitions)`,
        ...shown.map(
          (d) =>
            `L${d.line}-L${d.endLine} [${d.exported ? "export " : ""}${d.kind}] ${d.signature}`,
        ),
      ];
      if (parsed.definitions.length > shown.length) {
        lines.push(`…(${parsed.definitions.length - shown.length} 件省略)`);
      }
      lines.push("(定義一覧のみ。実装本文は read_file(offset/limit) で取得してください)");
      return {
        ok: true,
        output: capText(lines.join("\n"), OUTLINE_MAX_OUTPUT_CHARS),
      };
    },
  };
}
