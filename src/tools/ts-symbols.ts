import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { z } from "zod";
import type tsTypes from "typescript";
import type { HarnessTool } from "./registry.js";
import {
  isWithinRoot,
  normalizeFsPath,
  resolveSafePath,
} from "./safety/path-utils.js";
import { readBlockedReason } from "./safety/sensitive-paths.js";

type TsModule = typeof tsTypes;

let cachedTs: TsModule | null | undefined;

function loadTypeScript(): TsModule | null {
  if (cachedTs !== undefined) return cachedTs;
  try {
    const req = createRequire(import.meta.url);
    cachedTs = req("typescript") as TsModule;
  } catch {
    cachedTs = null;
  }
  return cachedTs;
}

const TS_JS_EXTENSIONS = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);

const TS_JS_SCRIPT_KIND: Record<string, "TS" | "TSX" | "JS" | "JSX"> = {
  ".ts": "TS",
  ".tsx": "TSX",
  ".mts": "TS",
  ".cts": "TS",
  ".js": "JS",
  ".jsx": "JSX",
  ".mjs": "JS",
  ".cjs": "JS",
};

const IGNORED_SCAN_DIRS = new Set(["node_modules", "dist", ".git"]);
const MAX_SCAN_FILES = 1500;
const MAX_SCAN_DEPTH = 16;
const MAX_FILE_BYTES = 2 * 1024 * 1024;
const MAX_CACHED_SERVICES = 8;
const DEFAULT_REFERENCES_LIMIT = 40;
const MAX_REFERENCES_LIMIT = 100;

function getScriptKind(ts: TsModule, fileName: string): tsTypes.ScriptKind {
  const key = TS_JS_SCRIPT_KIND[path.extname(fileName).toLowerCase()];
  return key ? ts.ScriptKind[key] : ts.ScriptKind.TS;
}

function workspaceRelative(
  rootDir: string,
  fileName: string,
): { absPath: string; relPath: string } | null {
  let absPath: string;
  try {
    absPath = resolveSafePath(rootDir, fileName);
  } catch {
    return null;
  }
  const root = path.resolve(rootDir);
  if (!isWithinRoot(root, absPath)) return null;
  const rel = path.relative(root, absPath);
  if (!rel || path.isAbsolute(rel) || rel === ".." || rel.startsWith(`..${path.sep}`)) {
    return null;
  }
  return {
    absPath,
    relPath: rel.split(path.sep).join("/"),
  };
}

function isNodeModulesPath(relPath: string): boolean {
  return relPath.split("/").includes("node_modules");
}

function scanWorkspaceFiles(rootDir: string): string[] {
  const root = path.resolve(rootDir);
  const files: string[] = [];
  const stack: Array<{ dir: string; depth: number }> = [
    { dir: root, depth: 0 },
  ];

  while (stack.length > 0 && files.length < MAX_SCAN_FILES) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current.dir, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      if (files.length >= MAX_SCAN_FILES) break;
      if (entry.isSymbolicLink()) continue;
      const fullPath = path.join(current.dir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_SCAN_DIRS.has(entry.name)) continue;
        if (current.depth + 1 > MAX_SCAN_DEPTH) continue;
        stack.push({ dir: fullPath, depth: current.depth + 1 });
      } else if (entry.isFile()) {
        if (TS_JS_EXTENSIONS.has(path.extname(entry.name).toLowerCase())) {
          files.push(fullPath);
        }
      }
    }
  }

  return files;
}

function loadCompilerOptions(ts: TsModule, rootDir: string): tsTypes.CompilerOptions {
  const defaults: tsTypes.CompilerOptions = {
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowJs: true,
    jsx: ts.JsxEmit.Preserve,
    esModuleInterop: true,
    resolveJsonModule: true,
    allowImportingTsExtensions: true,
    noEmit: true,
    noLib: true,
    skipLibCheck: true,
    types: [],
  };

  const tsconfigPath = path.join(path.resolve(rootDir), "tsconfig.json");
  try {
    if (!fs.statSync(tsconfigPath).isFile()) return defaults;
    const readworkspaceFile = (fileName: string): string | undefined => {
      try {
        return fs.readFileSync(resolveSafePath(rootDir, fileName), "utf8");
      } catch {
        return undefined;
      }
    };
    const readResult = ts.readConfigFile(tsconfigPath, readworkspaceFile);
    if (readResult.error || !readResult.config) return defaults;

    const parseHost: tsTypes.ParseConfigHost = {
      useCaseSensitiveFileNames: ts.sys.useCaseSensitiveFileNames,
      readDirectory: () => [],
      fileExists: (fileName) => {
        try {
          return fs.statSync(resolveSafePath(rootDir, fileName)).isFile();
        } catch {
          return false;
        }
      },
      readFile: readworkspaceFile,
    };
    const parsed = ts.parseJsonConfigFileContent(
      readResult.config,
      parseHost,
      path.resolve(rootDir),
      undefined,
      tsconfigPath,
    );
    return {
      ...defaults,
      ...parsed.options,
      allowJs: true,
      noEmit: true,
      noLib: true,
      skipLibCheck: true,
    };
  } catch {
    return defaults;
  }
}

class WorkspaceLanguageServiceHost implements tsTypes.LanguageServiceHost {
  private readonly rootDir: string;
  private readonly filePaths = new Map<string, string>();
  private readonly readCache = new Map<
    string,
    { absPath: string; version: string; text: string }
  >();

  constructor(
    private readonly ts: TsModule,
    rootDir: string,
    private readonly options: tsTypes.CompilerOptions,
  ) {
    this.rootDir = path.resolve(rootDir);
  }

  private safePath(fileName: string): string | null {
    // Deliberately never memoize safe-path resolution: a symlink created or
    // repointed after an earlier call must be re-validated immediately.
    try {
      const resolved = resolveSafePath(this.rootDir, fileName);
      if (isWithinRoot(this.rootDir, resolved)) return resolved;
    } catch {
      return null;
    }
    return null;
  }

  private readText(
    fileName: string,
  ): { absPath: string; version: string; text: string } | null {
    const safe = this.safePath(fileName);
    if (!safe) return null;
    if (readBlockedReason(safe, this.rootDir)) return null;
    let stat: fs.Stats;
    try {
      stat = fs.statSync(safe);
    } catch {
      return null;
    }
    if (!stat.isFile() || stat.size > MAX_FILE_BYTES) return null;
    const key = normalizeFsPath(safe);
    const version = `${stat.mtimeMs}:${stat.size}`;
    const cached = this.readCache.get(key);
    if (cached && cached.absPath === safe && cached.version === version) {
      return cached;
    }
    let text: string;
    try {
      text = fs.readFileSync(safe, "utf8").replace(/^\uFEFF/, "");
    } catch {
      return null;
    }
    if (text.includes("\0")) return null;
    const entry = { absPath: safe, version, text };
    this.readCache.set(key, entry);
    return entry;
  }

  addFile(fileName: string): string {
    const key = normalizeFsPath(fileName);
    const existing = this.filePaths.get(key);
    if (existing) return existing;
    const absPath = path.resolve(fileName);
    this.filePaths.set(key, absPath);
    return absPath;
  }

  refreshWorkspaceFiles(): void {
    const files = scanWorkspaceFiles(this.rootDir);
    const keys = new Set(files.map(normalizeFsPath));
    for (const key of this.filePaths.keys()) {
      if (keys.has(key)) continue;
      this.filePaths.delete(key);
      this.readCache.delete(key);
    }
    for (const fileName of files) {
      this.addFile(fileName);
    }
  }

  getCompilationSettings(): tsTypes.CompilerOptions {
    return this.options;
  }

  getScriptFileNames(): string[] {
    return Array.from(this.filePaths.values());
  }

  getScriptVersion(fileName: string): string {
    const safe = this.safePath(fileName);
    if (!safe) return "0";
    try {
      const stat = fs.statSync(safe);
      if (!stat.isFile()) return "0";
      return `${stat.mtimeMs}:${stat.size}`;
    } catch {
      return "0";
    }
  }

  getScriptSnapshot(fileName: string): tsTypes.IScriptSnapshot | undefined {
    const entry = this.readText(fileName);
    if (!entry) return undefined;
    return this.ts.ScriptSnapshot.fromString(entry.text);
  }

  getScriptKind(fileName: string): tsTypes.ScriptKind {
    return getScriptKind(this.ts, fileName);
  }

  getCurrentDirectory(): string {
    return this.rootDir;
  }

  getDefaultLibFileName(options: tsTypes.CompilerOptions): string {
    return this.ts.getDefaultLibFilePath(options);
  }

  getNewLine(): string {
    return "\n";
  }

  useCaseSensitiveFileNames(): boolean {
    return this.ts.sys.useCaseSensitiveFileNames;
  }

  fileExists(fileName: string): boolean {
    const safe = this.safePath(fileName);
    if (!safe) return false;
    try {
      return fs.statSync(safe).isFile();
    } catch {
      return false;
    }
  }

  readFile(fileName: string): string | undefined {
    return this.readText(fileName)?.text;
  }

  directoryExists(directoryName: string): boolean {
    const safe = this.safePath(directoryName);
    if (!safe) return false;
    try {
      return fs.statSync(safe).isDirectory();
    } catch {
      return false;
    }
  }

  getDirectories(directoryName: string): string[] {
    const safe = this.safePath(directoryName);
    if (!safe) return [];
    try {
      return fs
        .readdirSync(safe, { withFileTypes: true })
        .filter(
          (entry) =>
            entry.isDirectory() &&
            !entry.isSymbolicLink() &&
            !IGNORED_SCAN_DIRS.has(entry.name),
        )
        .map((entry) => entry.name);
    } catch {
      return [];
    }
  }
}

interface ServiceBundle {
  host: WorkspaceLanguageServiceHost;
  service: tsTypes.LanguageService;
}

const serviceCache = new Map<string, ServiceBundle>();

function getServiceBundle(
  ts: TsModule,
  rootDir: string,
  refreshFiles: boolean,
): ServiceBundle {
  const resolvedRoot = path.resolve(rootDir);
  const key = normalizeFsPath(resolvedRoot);
  const cached = serviceCache.get(key);
  if (cached) {
    if (refreshFiles) cached.host.refreshWorkspaceFiles();
    return cached;
  }

  const options = loadCompilerOptions(ts, resolvedRoot);
  const host = new WorkspaceLanguageServiceHost(ts, resolvedRoot, options);
  host.refreshWorkspaceFiles();
  const service = ts.createLanguageService(
    host,
    ts.createDocumentRegistry(ts.sys.useCaseSensitiveFileNames, resolvedRoot),
  );
  const bundle: ServiceBundle = { host, service };
  serviceCache.set(key, bundle);
  if (serviceCache.size > MAX_CACHED_SERVICES) {
    const oldest = serviceCache.keys().next().value;
    if (oldest !== undefined) serviceCache.delete(oldest);
  }
  return bundle;
}

function computeLineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (ch === 13) {
      if (text.charCodeAt(i + 1) === 10) i++;
      starts.push(i + 1);
    } else if (ch === 10) {
      starts.push(i + 1);
    }
  }
  return starts;
}

function lineTextAt(
  content: string,
  lineStarts: readonly number[],
  lineIndex: number,
): string {
  const start = lineStarts[lineIndex] ?? content.length;
  const end =
    lineIndex + 1 < lineStarts.length
      ? lineStarts[lineIndex + 1]!
      : content.length;
  return content.slice(start, end).replace(/[\r\n]+$/, "");
}

interface FileInfo {
  absPath: string;
  relPath: string;
  content: string;
  lineStarts: number[];
  lines: string[];
}

function buildFileInfo(
  absPath: string,
  relPath: string,
  content: string,
): FileInfo {
  const clean = content.replace(/^\uFEFF/, "");
  const lineStarts = computeLineStarts(clean);
  const lines: string[] = [];
  for (let i = 0; i < lineStarts.length; i++) {
    lines.push(lineTextAt(clean, lineStarts, i));
  }
  return { absPath, relPath, content: clean, lineStarts, lines };
}

type FileInfoLoader = (
  absPath: string,
  relPath: string,
) => FileInfo | null;

function createFileInfoLoader(rootDir: string): FileInfoLoader {
  const cache = new Map<string, FileInfo | null>();
  return (absPath, relPath) => {
    const key = normalizeFsPath(absPath);
    if (cache.has(key)) return cache.get(key) ?? null;
    if (readBlockedReason(absPath, rootDir)) {
      cache.set(key, null);
      return null;
    }
    // Enforce the size cap BEFORE readFileSync so a huge file referenced by
    // the TS service can never be materialized into memory in full.
    try {
      const st = fs.statSync(absPath);
      if (st.size > MAX_FILE_BYTES) {
        cache.set(key, null);
        return null;
      }
    } catch {
      cache.set(key, null);
      return null;
    }
    let content: string;
    try {
      content = fs.readFileSync(absPath, "utf8").replace(/^\uFEFF/, "");
    } catch {
      cache.set(key, null);
      return null;
    }
    if (content.includes("\0")) {
      cache.set(key, null);
      return null;
    }
    const info = buildFileInfo(absPath, relPath, content);
    cache.set(key, info);
    return info;
  };
}

function offsetToLineCol(
  lineStarts: readonly number[],
  offset: number,
): { line: number; col: number } {
  const clamped = Math.max(0, offset);
  let lo = 0;
  let hi = lineStarts.length - 1;
  let match = 0;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (lineStarts[mid]! <= clamped) {
      match = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  return {
    line: match + 1,
    col: Math.max(1, clamped - lineStarts[match]! + 1),
  };
}

interface LineIdentifier {
  text: string;
  start: number;
  end: number;
}

function collectIdentifiersOnLine(
  ts: TsModule,
  fileName: string,
  content: string,
  lineIndex: number,
): LineIdentifier[] {
  const sf = ts.createSourceFile(
    fileName,
    content,
    ts.ScriptTarget.Latest,
    true,
    getScriptKind(ts, fileName),
  );
  const found: LineIdentifier[] = [];
  const visit = (node: tsTypes.Node): void => {
    if (ts.isIdentifier(node) || ts.isPrivateIdentifier(node)) {
      const start = node.getStart(sf);
      const pos = sf.getLineAndCharacterOfPosition(start);
      if (pos.line === lineIndex) {
        found.push({
          text: node.getText(sf),
          start,
          end: node.getEnd(),
        });
      }
      return;
    }
    ts.forEachChild(node, visit);
  };
  ts.forEachChild(sf, visit);
  found.sort((a, b) => a.start - b.start);
  return found;
}

interface Candidate {
  offset: number;
  text: string;
}

interface LocateResult {
  candidates: Candidate[];
  lineText: string;
}

function distanceToRange(offset: number, id: LineIdentifier): number {
  if (offset < id.start) return id.start - offset;
  if (offset >= id.end) return offset - id.end + 1;
  return 0;
}

function locateCandidates(
  ts: TsModule,
  fileName: string,
  content: string,
  relPath: string,
  line: number,
  column: number | undefined,
  symbolInput: string | undefined,
): LocateResult | { error: string } {
  const lineStarts = computeLineStarts(content);
  const lineIndex = line - 1;
  if (lineIndex < 0 || lineIndex >= lineStarts.length) {
    return {
      error: `line ${line} is out of range (${relPath} has ${lineStarts.length} line${lineStarts.length === 1 ? "" : "s"})`,
    };
  }
  const lineText = lineTextAt(content, lineStarts, lineIndex);
  const lineStart = lineStarts[lineIndex]!;
  const columnOffset =
    column !== undefined ? lineStart + column - 1 : undefined;
  if (column !== undefined && (column < 1 || column > lineText.length + 1)) {
    return {
      error: `column ${column} is out of range on line ${line} of ${relPath} (line length ${lineText.length})`,
    };
  }

  const identifiers = collectIdentifiersOnLine(
    ts,
    fileName,
    content,
    lineIndex,
  );
  const symbol = symbolInput?.trim();

  if (symbol) {
    const matches = identifiers.filter(
      (id) =>
        id.text === symbol ||
        (id.text.startsWith("#") && id.text.slice(1) === symbol),
    );
    if (matches.length === 0) {
      return {
        error: `symbol "${symbol}" not found on line ${line} of ${relPath}`,
      };
    }
    const ordered =
      columnOffset !== undefined
        ? [...matches].sort(
            (a, b) =>
              distanceToRange(columnOffset, a) -
              distanceToRange(columnOffset, b),
          )
        : matches;
    return {
      candidates: ordered.map((id) => ({ offset: id.start, text: id.text })),
      lineText,
    };
  }

  if (columnOffset !== undefined) {
    const token = identifiers.find(
      (id) => columnOffset >= id.start && columnOffset < id.end,
    );
    return {
      candidates: [{ offset: columnOffset, text: token?.text ?? "" }],
      lineText,
    };
  }

  if (identifiers.length === 0) {
    return {
      error: `no identifier found on line ${line} of ${relPath}`,
    };
  }
  return {
    candidates: identifiers.map((id) => ({
      offset: id.start,
      text: id.text,
    })),
    lineText,
  };
}

function buildSnippet(info: FileInfo, line: number): string {
  const total = info.lines.length;
  if (total === 0) return "";
  let start = Math.max(1, line - 1);
  let end = Math.min(total, start + 2);
  if (end - start < 2) start = Math.max(1, end - 2);
  const out: string[] = [];
  for (let i = start; i <= end; i++) {
    out.push(`  ${i} | ${info.lines[i - 1] ?? ""}`);
  }
  return out.join("\n");
}

interface DefinitionEntry {
  relPath: string;
  absPath: string;
  line: number;
  col: number;
  snippet: string;
  isNodeModules: boolean;
}

interface ReferenceEntry {
  relPath: string;
  line: number;
  col: number;
  isDefinition: boolean;
  lineText: string;
  isNodeModules: boolean;
}

const GoToDefinitionInputSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  line: z.number().int().min(1).max(10_000_000),
  column: z.number().int().min(1).max(1_000_000).optional(),
  symbol: z.string().trim().min(1).max(256).optional(),
});

type GoToDefinitionInput = z.infer<typeof GoToDefinitionInputSchema>;

const FindReferencesInputSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  line: z.number().int().min(1).max(10_000_000),
  column: z.number().int().min(1).max(1_000_000).optional(),
  symbol: z.string().trim().min(1).max(256).optional(),
  limit: z.number().int().min(1).max(MAX_REFERENCES_LIMIT).optional(),
});

type FindReferencesInput = z.infer<typeof FindReferencesInputSchema>;

function prepareTarget(
  ts: TsModule,
  rootDir: string,
  targetPath: string,
  line: number,
  column: number | undefined,
  symbol: string | undefined,
  refreshFiles = false,
):
  | {
      absPath: string;
      relPath: string;
      content: string;
      bundle: ServiceBundle;
      serviceFileName: string;
      candidates: Candidate[];
    }
  | { error: string } {
  let absPath: string;
  try {
    absPath = resolveSafePath(rootDir, targetPath);
  } catch (err) {
    return {
      error: err instanceof Error ? err.message : String(err),
    };
  }
  // Check sensitive paths BEFORE stat/read/language-service registration so
  // existence, line count, or symbol info can never leak.
  const blocked = readBlockedReason(absPath, rootDir);
  if (blocked) {
    return { error: blocked };
  }

  let stat: fs.Stats;
  try {
    stat = fs.statSync(absPath);
  } catch {
    return { error: `file not found: ${targetPath}` };
  }
  if (!stat.isFile()) return { error: `not a file: ${targetPath}` };

  // Enforce the size cap BEFORE readFileSync so one huge file cannot be
  // pulled into memory in full just to locate a symbol.
  if (stat.size > MAX_FILE_BYTES) {
    return {
      error: `file too large (${stat.size} bytes; limit ${MAX_FILE_BYTES}): ${targetPath}`,
    };
  }

  const ext = path.extname(absPath).toLowerCase();
  if (!TS_JS_EXTENSIONS.has(ext)) {
    return {
      error: `unsupported file type for symbol navigation: ${ext || "(none)"} (expected a TypeScript/JavaScript file)`,
    };
  }

  const rel = path
    .relative(path.resolve(rootDir), absPath)
    .split(path.sep)
    .join("/");
  let content: string;
  try {
    content = fs.readFileSync(absPath, "utf8").replace(/^\uFEFF/, "");
  } catch {
    return { error: `failed to read file: ${targetPath}` };
  }
  if (content.includes("\0")) {
    return { error: `binary file is not supported: ${targetPath}` };
  }

  const located = locateCandidates(
    ts,
    absPath,
    content,
    rel || targetPath,
    line,
    column,
    symbol,
  );
  if ("error" in located) return { error: located.error };

  const bundle = getServiceBundle(ts, rootDir, refreshFiles);
  const serviceFileName = bundle.host.addFile(absPath);
  return {
    absPath,
    relPath: rel || targetPath,
    content,
    bundle,
    serviceFileName,
    candidates: located.candidates,
  };
}

export function createGoToDefinitionTool(): HarnessTool<GoToDefinitionInput> {
  return {
    name: "go_to_definition",
    description:
      "TS/JS シンボル定義解決の既定ツール（型定義追跡は grep/bash より常にこちら）。path・1始まり line（任意で column/symbol）から定義位置と3行スニペットを返す。",
    inputSchema: GoToDefinitionInputSchema,
    async execute(args, ctx) {
      try {
        const ts = loadTypeScript();
        if (!ts) {
          return {
            ok: false,
            output: "ERROR: typescript package is not available",
          };
        }
        const prepared = prepareTarget(
          ts,
          ctx.rootDir,
          args.path,
          args.line,
          args.column,
          args.symbol,
        );
        if ("error" in prepared) {
          return { ok: false, output: `ERROR: ${prepared.error}` };
        }
        // Sensitive targets (.git internals, dotenv secrets, ...) never
        // enter the model context, even through symbol navigation.
        const blocked = readBlockedReason(prepared.absPath, ctx.rootDir);
        if (blocked) {
          return { ok: false, output: `ERROR: ${blocked}` };
        }

        let rawDefinitions: readonly tsTypes.DefinitionInfo[] | undefined;
        let locatedText = "";
        for (const candidate of prepared.candidates) {
          const found = prepared.bundle.service.getDefinitionAtPosition(
            prepared.serviceFileName,
            candidate.offset,
          );
          if (found && found.length > 0) {
            rawDefinitions = found;
            locatedText = candidate.text;
            break;
          }
        }

        if (!rawDefinitions || rawDefinitions.length === 0) {
          const label = prepared.candidates[0]?.text;
          return {
            ok: false,
            output: `ERROR: no definition found for ${label ? `"${label}" ` : ""}at ${prepared.relPath}:${args.line}:${args.column ?? 1}`,
          };
        }

        const loader = createFileInfoLoader(ctx.rootDir);
        const seen = new Map<string, DefinitionEntry>();
        for (const def of rawDefinitions) {
          const location = workspaceRelative(ctx.rootDir, def.fileName);
          if (!location) continue;
          const info = loader(location.absPath, location.relPath);
          if (!info) continue;
          const pos = offsetToLineCol(info.lineStarts, def.textSpan.start);
          const key = `${location.relPath}:${pos.line}:${pos.col}`;
          if (seen.has(key)) continue;
          seen.set(key, {
            relPath: location.relPath,
            absPath: location.absPath,
            line: pos.line,
            col: pos.col,
            snippet: buildSnippet(info, pos.line),
            isNodeModules: isNodeModulesPath(location.relPath),
          });
        }

        const all = Array.from(seen.values());
        if (all.length === 0) {
          return {
            ok: false,
            output: `ERROR: no workspace definitions found for ${prepared.relPath}:${args.line}:${args.column ?? 1}`,
          };
        }
        const workspaceDefs = all.filter((d) => !d.isNodeModules);
        const chosen = workspaceDefs.length > 0 ? workspaceDefs : all;

        const label = locatedText || `${args.line}:${args.column ?? 1}`;
        const lines = [
          `Definition${chosen.length === 1 ? "" : "s"} for "${label}" (${chosen.length}):`,
        ];
        for (const def of chosen) {
          lines.push(`${def.relPath}:${def.line}:${def.col}`);
          if (def.snippet) lines.push(def.snippet);
        }
        return { ok: true, output: lines.join("\n") };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { ok: false, output: `ERROR: ${msg}` };
      }
    },
  };
}

export function createFindReferencesTool(): HarnessTool<FindReferencesInput> {
  return {
    name: "find_references",
    description:
      "TS/JS シンボル参照検索の既定ツール（呼び出し元追跡は grep/bash より常にこちら）。path・1始まり line（任意で column/symbol/limit）から参照一覧と [def] を返す。",
    inputSchema: FindReferencesInputSchema,
    async execute(args, ctx) {
      try {
        const ts = loadTypeScript();
        if (!ts) {
          return {
            ok: false,
            output: "ERROR: typescript package is not available",
          };
        }
        const prepared = prepareTarget(
          ts,
          ctx.rootDir,
          args.path,
          args.line,
          args.column,
          args.symbol,
          true,
        );
        if ("error" in prepared) {
          return { ok: false, output: `ERROR: ${prepared.error}` };
        }
        // Sensitive targets (.git internals, dotenv secrets, ...) never
        // enter the model context, even through symbol navigation.
        const blocked = readBlockedReason(prepared.absPath, ctx.rootDir);
        if (blocked) {
          return { ok: false, output: `ERROR: ${blocked}` };
        }

        let rawReferences: readonly tsTypes.ReferencedSymbol[] | undefined;
        let locatedText = "";
        for (const candidate of prepared.candidates) {
          const found = prepared.bundle.service.findReferences(
            prepared.serviceFileName,
            candidate.offset,
          );
          if (found && found.length > 0) {
            rawReferences = found;
            locatedText = candidate.text;
            break;
          }
        }

        if (!rawReferences || rawReferences.length === 0) {
          const label = prepared.candidates[0]?.text;
          return {
            ok: false,
            output: `ERROR: no references found for ${label ? `"${label}" ` : ""}at ${prepared.relPath}:${args.line}:${args.column ?? 1}`,
          };
        }

        const loader = createFileInfoLoader(ctx.rootDir);
        const seen = new Map<string, ReferenceEntry>();
        const addLocation = (
          fileName: string,
          offset: number,
          isDefinition: boolean,
        ): void => {
          const location = workspaceRelative(ctx.rootDir, fileName);
          if (!location) return;
          const info = loader(location.absPath, location.relPath);
          if (!info) return;
          const pos = offsetToLineCol(info.lineStarts, offset);
          const key = `${location.relPath}:${pos.line}:${pos.col}`;
          const existing = seen.get(key);
          if (existing) {
            if (isDefinition) existing.isDefinition = true;
            return;
          }
          seen.set(key, {
            relPath: location.relPath,
            line: pos.line,
            col: pos.col,
            isDefinition,
            lineText: (info.lines[pos.line - 1] ?? "").trim(),
            isNodeModules: isNodeModulesPath(location.relPath),
          });
        };

        for (const symbol of rawReferences) {
          addLocation(
            symbol.definition.fileName,
            symbol.definition.textSpan.start,
            true,
          );
          for (const ref of symbol.references) {
            addLocation(
              ref.fileName,
              ref.textSpan.start,
              ref.isDefinition === true,
            );
          }
        }

        const all = Array.from(seen.values());
        if (all.length === 0) {
          return {
            ok: false,
            output: `ERROR: no workspace references found for ${prepared.relPath}:${args.line}:${args.column ?? 1}`,
          };
        }
        const workspaceRefs = all.filter((r) => !r.isNodeModules);
        const chosen = workspaceRefs.length > 0 ? workspaceRefs : all;
        chosen.sort(
          (a, b) =>
            a.relPath.localeCompare(b.relPath) ||
            a.line - b.line ||
            a.col - b.col,
        );

        const limit = Math.min(
          Math.max(1, args.limit ?? DEFAULT_REFERENCES_LIMIT),
          MAX_REFERENCES_LIMIT,
        );
        const shown = chosen.slice(0, limit);
        const label = locatedText || `${args.line}:${args.column ?? 1}`;
        const lines = [
          `References for "${label}" (${chosen.length}):`,
        ];
        for (const ref of shown) {
          const marker = ref.isDefinition ? " [def]" : "";
          const text = ref.lineText ? ` ${ref.lineText}` : "";
          lines.push(`${ref.relPath}:${ref.line}:${ref.col}${marker}${text}`);
        }
        if (chosen.length > limit) {
          lines.push(
            `…(showing ${limit} of ${chosen.length} references; increase limit up to ${MAX_REFERENCES_LIMIT})`,
          );
        }
        return { ok: true, output: lines.join("\n") };
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return { ok: false, output: `ERROR: ${msg}` };
      }
    },
  };
}
