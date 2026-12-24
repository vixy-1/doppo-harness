import fs from "node:fs/promises";
import path from "node:path";
import { createRequire } from "node:module";
import { z } from "zod";
import type tsTypes from "typescript";
import type { HarnessTool } from "./registry.js";
import { resolveReadablePathWithRoot } from "./safety/read-paths.js";
import { readBlockedReason } from "./safety/sensitive-paths.js";

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_SYMBOLS = 200;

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

interface OutlineSymbol {
  startLine: number;
  endLine: number;
  label: string;
  children?: OutlineSymbol[];
}

interface ModifierInfo {
  exported: boolean;
  isDefault: boolean;
  isAsync: boolean;
  isAbstract: boolean;
}

function getModifierInfo(ts: TsModule, node: tsTypes.Node): ModifierInfo {
  const modifiers = ts.canHaveModifiers(node) ? ts.getModifiers(node) : undefined;
  const kinds = new Set<number>((modifiers ?? []).map((m) => m.kind));
  return {
    exported: kinds.has(ts.SyntaxKind.ExportKeyword),
    isDefault: kinds.has(ts.SyntaxKind.DefaultKeyword),
    isAsync: kinds.has(ts.SyntaxKind.AsyncKeyword),
    isAbstract: kinds.has(ts.SyntaxKind.AbstractKeyword),
  };
}

function exportPrefix(info: ModifierInfo): string {
  if (!info.exported) return "";
  return info.isDefault ? "export default " : "export ";
}

function lineAt(sf: tsTypes.SourceFile, pos: number): number {
  return sf.getLineAndCharacterOfPosition(pos).line + 1;
}

function startLineOf(sf: tsTypes.SourceFile, node: tsTypes.Node): number {
  return lineAt(sf, node.getStart(sf));
}

function endLineOf(sf: tsTypes.SourceFile, node: tsTypes.Node): number {
  const start = node.getStart(sf);
  const end = node.getEnd();
  return lineAt(sf, Math.max(start, end - 1));
}

function formatTsParams(
  params: readonly tsTypes.ParameterDeclaration[],
  sf: tsTypes.SourceFile,
): string {
  return params
    .map((p) => {
      const rest = p.dotDotDotToken ? "..." : "";
      const name = p.name.getText(sf).replace(/\s+/g, " ").trim();
      const optional = p.questionToken ? "?" : "";
      return `${rest}${name}${optional}`;
    })
    .join(", ");
}

function extractTsSymbols(
  ts: TsModule,
  filePath: string,
  content: string,
): OutlineSymbol[] {
  const kindKey = TS_JS_SCRIPT_KIND[path.extname(filePath).toLowerCase()];
  const scriptKind = kindKey ? ts.ScriptKind[kindKey] : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(
    filePath,
    content,
    ts.ScriptTarget.Latest,
    true,
    scriptKind,
  );
  const symbols: OutlineSymbol[] = [];

  for (const stmt of sf.statements) {
    if (ts.isFunctionDeclaration(stmt)) {
      const info = getModifierInfo(ts, stmt);
      const name = stmt.name?.text ?? "default";
      const params = formatTsParams(stmt.parameters, sf);
      symbols.push({
        startLine: startLineOf(sf, stmt),
        endLine: endLineOf(sf, stmt),
        label: `${exportPrefix(info)}${info.isAsync ? "async " : ""}function ${name}(${params})`,
      });
      continue;
    }

    if (ts.isClassDeclaration(stmt)) {
      const info = getModifierInfo(ts, stmt);
      const name = stmt.name?.text ?? "default";
      const children: OutlineSymbol[] = [];

      for (const member of stmt.members) {
        if (ts.isConstructorDeclaration(member)) {
          children.push({
            startLine: startLineOf(sf, member),
            endLine: endLineOf(sf, member),
            label: `constructor(${formatTsParams(member.parameters, sf)})`,
          });
        } else if (ts.isMethodDeclaration(member)) {
          const memberName = member.name.getText(sf).trim();
          children.push({
            startLine: startLineOf(sf, member),
            endLine: endLineOf(sf, member),
            label: `method ${memberName}(${formatTsParams(member.parameters, sf)})`,
          });
        } else if (ts.isGetAccessorDeclaration(member)) {
          const memberName = member.name.getText(sf).trim();
          children.push({
            startLine: startLineOf(sf, member),
            endLine: endLineOf(sf, member),
            label: `get ${memberName}()`,
          });
        } else if (ts.isSetAccessorDeclaration(member)) {
          const memberName = member.name.getText(sf).trim();
          children.push({
            startLine: startLineOf(sf, member),
            endLine: endLineOf(sf, member),
            label: `set ${memberName}(${formatTsParams(member.parameters, sf)})`,
          });
        }
      }

      symbols.push({
        startLine: startLineOf(sf, stmt),
        endLine: endLineOf(sf, stmt),
        label: `${exportPrefix(info)}${info.isAbstract ? "abstract " : ""}class ${name}`,
        ...(children.length > 0 ? { children } : {}),
      });
      continue;
    }

    if (ts.isInterfaceDeclaration(stmt)) {
      const info = getModifierInfo(ts, stmt);
      symbols.push({
        startLine: startLineOf(sf, stmt),
        endLine: endLineOf(sf, stmt),
        label: `${exportPrefix(info)}interface ${stmt.name.text}`,
      });
      continue;
    }

    if (ts.isTypeAliasDeclaration(stmt)) {
      const info = getModifierInfo(ts, stmt);
      symbols.push({
        startLine: startLineOf(sf, stmt),
        endLine: endLineOf(sf, stmt),
        label: `${exportPrefix(info)}type ${stmt.name.text}`,
      });
      continue;
    }

    if (ts.isEnumDeclaration(stmt)) {
      const info = getModifierInfo(ts, stmt);
      symbols.push({
        startLine: startLineOf(sf, stmt),
        endLine: endLineOf(sf, stmt),
        label: `${exportPrefix(info)}enum ${stmt.name.text}`,
      });
      continue;
    }

    if (ts.isVariableStatement(stmt)) {
      const info = getModifierInfo(ts, stmt);
      const flags = stmt.declarationList.flags;
      const kind = (flags & ts.NodeFlags.Const) !== 0 ? "const" : (flags & ts.NodeFlags.Let) !== 0 ? "let" : "var";

      for (const decl of stmt.declarationList.declarations) {
        const init = decl.initializer;
        const isArrow = init !== undefined && ts.isArrowFunction(init);
        const isFunctionExpr = init !== undefined && ts.isFunctionExpression(init);
        if (!info.exported && !isArrow && !isFunctionExpr) continue;

        const name = decl.name.getText(sf).replace(/\s+/g, " ").trim();
        let label = `${exportPrefix(info)}${kind} ${name}`;
        if (isArrow) {
          label += ` = (${formatTsParams(init.parameters, sf)}) =>`;
        } else if (isFunctionExpr) {
          label += ` = function${init.name ? ` ${init.name.text}` : ""}(${formatTsParams(init.parameters, sf)})`;
        }

        symbols.push({
          startLine: startLineOf(sf, decl),
          endLine: endLineOf(sf, decl),
          label,
        });
      }
    }
  }

  return symbols;
}

/**
 * Single-pass O(N) brace-matching index, built once per file, replacing the
 * former O(N²) per-line rescan (15,000 unclosed braces used to take ~18s).
 *
 * `result[i]` holds the 0-based line where the block of the FIRST brace
 * opening at (or after) line `i` closes, or -1 when no such brace exists —
 * mirroring the old `findBraceBlockEnd(lines, i)` conventions: unclosed
 * braces resolve to the last line, and a query with no following brace
 * resolves to the query line itself. Strings and comments are respected
 * (block comments span lines; quoted/template state is per-line).
 */
function buildBraceEndIndex(lines: readonly string[]): number[] {
  const n = lines.length;
  const firstBraceEndAt = new Array<number>(n).fill(-1);
  // Stack of open braces; a negative entry `-(i+1)` marks "first brace on
  // line i" whose close line must be recorded for queries hitting line i.
  const openStack: number[] = [];
  let inBlockComment = false;

  for (let i = 0; i < n; i++) {
    const line = lines[i]!;
    let inSingle = false;
    let inDouble = false;
    let inTemplate = false;
    let inLineComment = false;
    let openedThisLine = false;

    for (let j = 0; j < line.length; j++) {
      const ch = line[j]!;
      const next = line[j + 1];

      if (inBlockComment) {
        if (ch === "*" && next === "/") {
          inBlockComment = false;
          j++;
        }
        continue;
      }
      if (inLineComment) break;
      if (inSingle) {
        if (ch === "\\") j++;
        else if (ch === "'") inSingle = false;
        continue;
      }
      if (inDouble) {
        if (ch === "\\") j++;
        else if (ch === '"') inDouble = false;
        continue;
      }
      if (inTemplate) {
        if (ch === "\\") j++;
        else if (ch === "`") inTemplate = false;
        continue;
      }

      if (ch === "/" && next === "/") {
        inLineComment = true;
        j++;
        continue;
      }
      if (ch === "/" && next === "*") {
        inBlockComment = true;
        j++;
        continue;
      }
      if (ch === "'") {
        inSingle = true;
        continue;
      }
      if (ch === '"') {
        inDouble = true;
        continue;
      }
      if (ch === "`") {
        inTemplate = true;
        continue;
      }
      if (ch === "{") {
        openStack.push(openedThisLine ? i : -(i + 1));
        openedThisLine = true;
      } else if (ch === "}") {
        const top = openStack.pop();
        if (top !== undefined && top < 0) {
          firstBraceEndAt[-top - 1] = i;
        }
      }
    }
  }

  // Braces that never close extend to the last line.
  for (const top of openStack) {
    if (top < 0) {
      firstBraceEndAt[-top - 1] = n - 1;
    }
  }
  // Fill each line without its own brace with the next line's answer so any
  // query resolves to the first brace at or after it.
  for (let i = n - 2; i >= 0; i--) {
    if (firstBraceEndAt[i] === -1) {
      firstBraceEndAt[i] = firstBraceEndAt[i + 1] ?? -1;
    }
  }
  return firstBraceEndAt;
}

/** Query side of `buildBraceEndIndex`: end line (0-based) of the block from line `i`. */
function braceBlockEndAt(index: readonly number[], i: number): number {
  const end = index[i];
  return end === undefined || end === -1 ? i : end;
}

function extractTsFallback(lines: readonly string[]): OutlineSymbol[] {
  const symbols: OutlineSymbol[] = [];
  const braceIndex = buildBraceEndIndex(lines);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^\s/.test(line)) continue;
    const text = line.trim();
    if (!text || text.startsWith("//") || text.startsWith("/*")) continue;
    const endLine = braceBlockEndAt(braceIndex, i) + 1;

    const fn = /^(export\s+(?:default\s+)?)?(async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(([^)]*)\)/.exec(text);
    if (fn) {
      const params = fn[4]!.replace(/\s+/g, " ").trim();
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${fn[1] ?? ""}${fn[2] ?? ""}function ${fn[3]}(${params})`,
      });
      continue;
    }

    const cls = /^(export\s+(?:default\s+)?)?(abstract\s+)?class\s+([A-Za-z0-9_$]+)/.exec(text);
    if (cls) {
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${cls[1] ?? ""}${cls[2] ?? ""}class ${cls[3]}`,
      });
      continue;
    }

    const iface = /^(export\s+)?interface\s+([A-Za-z0-9_$]+)/.exec(text);
    if (iface) {
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${iface[1] ?? ""}interface ${iface[2]}`,
      });
      continue;
    }

    const alias = /^(export\s+)?type\s+([A-Za-z0-9_$]+)/.exec(text);
    if (alias) {
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${alias[1] ?? ""}type ${alias[2]}`,
      });
      continue;
    }

    const enm = /^(export\s+)?enum\s+([A-Za-z0-9_$]+)/.exec(text);
    if (enm) {
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${enm[1] ?? ""}enum ${enm[2]}`,
      });
      continue;
    }

    const arrow = /^(export\s+)?(const|let|var)\s+([A-Za-z0-9_$]+)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\(([^)]*)\)|[A-Za-z0-9_$]+)\s*=>/.exec(text);
    if (arrow) {
      const params = (arrow[4] ?? "").replace(/\s+/g, " ").trim();
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${arrow[1] ?? ""}${arrow[2]} ${arrow[3]} = (${params}) =>`,
      });
      continue;
    }

    const exportedVar = /^(export\s+)(const|let|var)\s+([A-Za-z0-9_$]+)/.exec(text);
    if (exportedVar) {
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${exportedVar[1]}${exportedVar[2]} ${exportedVar[3]}`,
      });
    }
  }

  return symbols;
}

function indentWidth(line: string): number {
  let width = 0;
  for (const ch of line) {
    if (ch === " ") width++;
    else if (ch === "\t") width += 4;
    else break;
  }
  return width;
}

function pythonBlockEnd(
  lines: readonly string[],
  startIndex: number,
  baseIndent: number,
): number {
  let end = startIndex;
  for (let i = startIndex + 1; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.trim() === "") continue;
    if (indentWidth(line) <= baseIndent) break;
    end = i;
  }
  return end;
}

function extractPythonMethods(
  lines: readonly string[],
  classStartIndex: number,
  classEndIndex: number,
  classIndent: number,
): OutlineSymbol[] {
  let memberIndent: number | null = null;
  for (let i = classStartIndex + 1; i <= classEndIndex; i++) {
    const line = lines[i]!;
    const match = /^(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/.exec(line.trim());
    if (!match) continue;
    const indent = indentWidth(line);
    if (indent > classIndent && (memberIndent === null || indent < memberIndent)) {
      memberIndent = indent;
    }
  }
  if (memberIndent === null) return [];

  const methods: OutlineSymbol[] = [];
  for (let i = classStartIndex + 1; i <= classEndIndex; i++) {
    const line = lines[i]!;
    if (indentWidth(line) !== memberIndent) continue;
    const match = /^(async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/.exec(line.trim());
    if (!match) continue;
    const params = match[3]!.replace(/\s+/g, " ").trim();
    const endIndex = pythonBlockEnd(lines, i, memberIndent);
    methods.push({
      startLine: i + 1,
      endLine: endIndex + 1,
      label: `${match[1] ? "async " : ""}def ${match[2]}(${params})`,
    });
  }
  return methods;
}

function extractPython(lines: readonly string[]): OutlineSymbol[] {
  const symbols: OutlineSymbol[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (indentWidth(line) !== 0) continue;
    const text = line.trim();

    const cls = /^class\s+([A-Za-z_]\w*)/.exec(text);
    if (cls) {
      const endIndex = pythonBlockEnd(lines, i, 0);
      const children = extractPythonMethods(lines, i, endIndex, 0);
      symbols.push({
        startLine: i + 1,
        endLine: endIndex + 1,
        label: `class ${cls[1]}`,
        ...(children.length > 0 ? { children } : {}),
      });
      continue;
    }

    const def = /^(async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/.exec(text);
    if (def) {
      const params = def[3]!.replace(/\s+/g, " ").trim();
      const endIndex = pythonBlockEnd(lines, i, 0);
      symbols.push({
        startLine: i + 1,
        endLine: endIndex + 1,
        label: `${def[1] ? "async " : ""}def ${def[2]}(${params})`,
      });
    }
  }

  return symbols;
}

function extractGo(lines: readonly string[]): OutlineSymbol[] {
  const symbols: OutlineSymbol[] = [];
  const braceIndex = buildBraceEndIndex(lines);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^\s/.test(line)) continue;
    const text = line.trim();
    const endLine = braceBlockEndAt(braceIndex, i) + 1;

    const fn = /^func\s*(?:\(([^)]*)\)\s*)?([A-Za-z_]\w*)\s*(\([^)]*\))?/.exec(text);
    if (fn) {
      const receiver = fn[1]?.trim();
      const name = fn[2]!;
      const params = fn[3] ?? "()";
      symbols.push({
        startLine: i + 1,
        endLine,
        label: receiver ? `method ${name}${params}` : `func ${name}${params}`,
      });
      continue;
    }

    const typeDecl = /^type\s+([A-Za-z_]\w*)\s+(struct|interface)\b/.exec(text);
    if (typeDecl) {
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `type ${typeDecl[1]} ${typeDecl[2]}`,
      });
      continue;
    }

    const typeAlias = /^type\s+([A-Za-z_]\w*)\b/.exec(text);
    if (typeAlias) {
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `type ${typeAlias[1]}`,
      });
    }
  }

  return symbols;
}

function extractRust(lines: readonly string[]): OutlineSymbol[] {
  const symbols: OutlineSymbol[] = [];
  const braceIndex = buildBraceEndIndex(lines);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^\s/.test(line)) continue;
    const text = line.trim();
    const pubMatch = /^(pub(?:\([^)]*\))?\s+)?/.exec(text);
    const pub = pubMatch?.[1] ?? "";
    const rest = text.slice(pub.length);
    const endLine = braceBlockEndAt(braceIndex, i) + 1;

    const fn = /^(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/.exec(rest);
    if (fn) {
      const params = fn[2]!.replace(/\s+/g, " ").trim();
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${pub}fn ${fn[1]}(${params})`,
      });
      continue;
    }

    const decl = /^(struct|enum|trait)\s+([A-Za-z_]\w*)/.exec(rest);
    if (decl) {
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `${decl[1] === "trait" ? "" : pub}${decl[1]} ${decl[2]}`,
      });
      continue;
    }

    const impl = /^impl(?:<[^>]*>)?\s+(.+?)\s*\{/.exec(rest);
    if (impl) {
      const target = impl[1]!.replace(/\s+/g, " ").trim();
      symbols.push({
        startLine: i + 1,
        endLine,
        label: `impl ${target}`,
      });
    }
  }

  return symbols;
}

function extractMarkdown(lines: readonly string[]): OutlineSymbol[] {
  const headings: { index: number; level: number; label: string }[] = [];
  let inFence = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^\s*```/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const match = /^(#{1,3})\s+(.+?)\s*#*\s*$/.exec(line);
    if (!match) continue;
    headings.push({
      index: i,
      level: match[1]!.length,
      label: line.trim(),
    });
  }

  return headings.map((heading, idx) => {
    let endIndex = lines.length - 1;
    for (let j = idx + 1; j < headings.length; j++) {
      if (headings[j]!.level <= heading.level) {
        endIndex = headings[j]!.index - 1;
        break;
      }
    }
    return {
      startLine: heading.index + 1,
      endLine: endIndex + 1,
      label: heading.label,
    };
  });
}

function splitLines(content: string): string[] {
  const lines = content.split(/\r?\n/);
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}

function extractSymbols(
  filePath: string,
  content: string,
  lines: readonly string[],
): OutlineSymbol[] {
  const ext = path.extname(filePath).toLowerCase();

  if (TS_JS_SCRIPT_KIND[ext] !== undefined) {
    const ts = loadTypeScript();
    if (ts) return extractTsSymbols(ts, filePath, content);
    return extractTsFallback(lines);
  }

  if (ext === ".py" || ext === ".pyi") return extractPython(lines);
  if (ext === ".go") return extractGo(lines);
  if (ext === ".rs") return extractRust(lines);
  if (ext === ".md" || ext === ".markdown" || ext === ".mdx") {
    return extractMarkdown(lines);
  }

  return [];
}

function appendSymbol(
  out: string[],
  symbol: OutlineSymbol,
  depth: number,
): void {
  const range = `L${symbol.startLine}-L${symbol.endLine}`;
  const indent = "  ".repeat(depth);
  out.push(`${indent}${range.padEnd(8)} ${symbol.label}`);
  for (const child of symbol.children ?? []) {
    appendSymbol(out, child, depth + 1);
  }
}

export function extractFileOutline(
  filePath: string,
  content: string,
  maxSymbols: number = DEFAULT_MAX_SYMBOLS,
): string {
  const clean = content.replace(/^\uFEFF/, "");
  const lines = splitLines(clean);
  const totalLines = lines.length;
  const symbols = extractSymbols(filePath, clean, lines);

  if (symbols.length === 0) {
    return `${filePath} (${totalLines} lines, 0 symbols)\n(no symbols found)`;
  }

  // Guard against NaN / non-finite inputs: Math.max(1, NaN) is NaN, which
  // would silently make `slice` return zero symbols.
  const rawLimit = Math.floor(maxSymbols);
  const limit =
    Number.isFinite(rawLimit) && rawLimit >= 1 ? rawLimit : DEFAULT_MAX_SYMBOLS;
  const shown = symbols.slice(0, limit);
  const output = [
    `${filePath} (${totalLines} lines, ${shown.length}/${symbols.length} symbols)`,
  ];
  for (const symbol of shown) {
    appendSymbol(output, symbol, 0);
  }
  return output.join("\n");
}

const FileOutlineInputSchema = z.object({
  path: z.string().trim().min(1).max(1024),
  max_symbols: z.number().int().min(1).max(500).optional(),
});

type FileOutlineInput = z.infer<typeof FileOutlineInputSchema>;

export function createFileOutlineTool(): HarnessTool<FileOutlineInput> {
  return {
    name: "file_outline",
    description:
      "ファイル構造把握の既定ツール（bash より常にこちら）。関数・クラス・型・export の1始まり行範囲を返し、read_file(offset, limit) へ直接ジャンプできる。",
    inputSchema: FileOutlineInputSchema,
    async execute(args, ctx) {
      const { absPath: src, matchedRoot } = resolveReadablePathWithRoot(
        ctx,
        args.path,
      );

      // Outlines of sensitive files (.git internals, dotenv secrets, ...)
      // must never surface, wherever the file lives.
      const blocked = readBlockedReason(src, matchedRoot);
      if (blocked) {
        return { ok: false, output: `ERROR: ${blocked}` };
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
          output: `ERROR: binary file (contains NUL bytes); file_outline only supports text: ${src}`,
        };
      }

      const content = buf.toString("utf8").replace(/^\uFEFF/, "");
      return {
        ok: true,
        output: extractFileOutline(src, content, args.max_symbols),
      };
    },
  };
}
