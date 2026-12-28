import fs from "node:fs";
import fsp from "node:fs/promises";
import { createRequire } from "node:module";
import path from "node:path";
import type * as tsTypes from "typescript";
import { resolveSafePath } from "../tools/safety/backup.js";

const require = createRequire(import.meta.url);

let cachedTs: typeof tsTypes | null | undefined;
function loadTypeScript(): typeof tsTypes | null {
  if (cachedTs !== undefined) return cachedTs;
  try {
    cachedTs = require("typescript") as typeof tsTypes;
  } catch {
    cachedTs = null;
  }
  return cachedTs;
}

const MAX_PRE_EDIT_SNAPSHOT_BYTES = 512 * 1024;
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
const SHELL_EXTS = new Set([".sh", ".bash", ".zsh", ".ksh"]);
const CONFIG_BASENAME_RE =
  /^(package\.json|tsconfig(\..+)?\.json|vitest\.config\..+|jest\.config\..+|\.eslintrc.*)$/i;
const TEST_FILE_RE =
  /(^|\/)(tests?|__tests__)\/|(\.(test|spec|witness)\.[a-z0-9]+$)/i;

export type SwallowedErrorKind =
  | "empty_catch"
  | "catch_fallback_swallow"
  | "catch_added_or_expanded"
  | "handler_narrowed"
  | "promise_catch_swallow"
  | "shell_failure_suppressed"
  | "ignored_error_return";

export interface SwallowedErrorFinding {
  readonly file: string;
  readonly line: number;
  readonly kind: SwallowedErrorKind;
  readonly snippet: string;
  readonly detail: string;
}

export interface SwallowedErrorScanResult {
  readonly detected: boolean;
  readonly findings: readonly SwallowedErrorFinding[];
}

export type ContractWitnessFailureCode =
  | "swallowed_error_missing_witness"
  | "witness_asset_unreadable"
  | "witness_lacks_error_path_check";

export interface ContractWitnessEvaluation {
  readonly satisfied: boolean;
  readonly code?: ContractWitnessFailureCode;
  readonly reason: string;
  readonly verifiedAssets: readonly string[];
  readonly matchedChecks: readonly string[];
}

interface SwallowingCatchInfo {
  readonly line: number;
  readonly kind: "empty_catch" | "catch_fallback_swallow";
  readonly snippet: string;
  readonly tryStmtCount: number;
  readonly key: string;
}

interface SimpleItemInfo {
  readonly line: number;
  readonly snippet: string;
  readonly key: string;
}

interface TsErrorProfile {
  readonly swallowingCatches: readonly SwallowingCatchInfo[];
  readonly propagatingCatches: number;
  readonly swallowingTryStmtTotal: number;
  readonly throwCount: number;
  readonly rejectOrFailCount: number;
  readonly promiseCatches: readonly SimpleItemInfo[];
  readonly ignoredErrCallbacks: readonly SimpleItemInfo[];
  readonly shellSuppressions: readonly SimpleItemInfo[];
}

const SHELL_SUPPRESSION_PATTERNS: readonly {
  readonly re: RegExp;
  readonly label: string;
}[] = [
  { re: /\|\|\s*true(?:\s|$|[;)\]}&'"])/, label: "|| true" },
  { re: /\|\|\s*:(?:\s|$|[;)\]}&'"])/, label: "|| :" },
  { re: /;\s*true(?:\s|$|[;)\]}&'"])/, label: "; true" },
  { re: /\bset\s+\+e(?:\s|$|[;)\]}&'"])/, label: "set +e" },
];

const SHELL_ONLY_SUPPRESSION_PATTERNS: readonly {
  readonly re: RegExp;
  readonly label: string;
}[] = [
  ...SHELL_SUPPRESSION_PATTERNS,
  { re: /2>\s*\/dev\/null\s*\|\|\s*(?:true|:)/, label: "2>/dev/null || true" },
];

const PYTHON_SWALLOW_RE =
  /^\s*except(?:\s+[^:]+)?\s*:\s*(?:pass|return(?:\s+(?:None|False|0|""|''|\[\]|\{\}))?)\s*(?:#.*)?$/;
const GO_IGNORED_ERR_RE =
  /^\s*(?:_\s*=\s*.*(?:Err|Error|err)|if\s+err\s*!=\s*nil\s*\{\s*\})/;

function getScriptKind(ts: typeof tsTypes, filePath: string): tsTypes.ScriptKind {
  const ext = path.extname(filePath).toLowerCase();
  if (ext === ".tsx") return ts.ScriptKind.TSX;
  if (ext === ".jsx") return ts.ScriptKind.JSX;
  if (ext === ".js" || ext === ".mjs" || ext === ".cjs") return ts.ScriptKind.JS;
  return ts.ScriptKind.TS;
}

function isTestLikePath(relPath: string): boolean {
  const posix = relPath.replace(/\\/g, "/");
  return TEST_FILE_RE.test(posix);
}

function normalizeWhitespace(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

function snippetOf(text: string, max = 110): string {
  const compact = normalizeWhitespace(text);
  return compact.length <= max ? compact : `${compact.slice(0, max - 1)}…`;
}

function isExplicitFailureReturnExpr(
  ts: typeof tsTypes,
  expr: tsTypes.Expression | undefined,
): boolean {
  if (!expr) return false;
  if (ts.isParenthesizedExpression(expr)) {
    return isExplicitFailureReturnExpr(ts, expr.expression);
  }
  if (ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr)) {
    return isExplicitFailureReturnExpr(ts, expr.expression);
  }
  if (ts.isNewExpression(expr)) {
    const target = expr.expression.getText();
    if (/Error$/.test(target)) return true;
  }
  if (ts.isObjectLiteralExpression(expr)) {
    for (const prop of expr.properties) {
      if (!ts.isPropertyAssignment(prop)) continue;
      const name = prop.name.getText().replace(/^["']|["']$/g, "");
      const initText = normalizeWhitespace(prop.initializer.getText());
      if (
        (name === "ok" || name === "passed" || name === "allowed" || name === "valid") &&
        initText === "false"
      ) {
        return true;
      }
      if (
        name === "state" &&
        (initText === '"deny"' ||
          initText === "'deny'" ||
          initText === '"indeterminate"' ||
          initText === "'indeterminate'")
      ) {
        return true;
      }
      if (name === "error" && initText !== "undefined" && initText !== "null" && initText !== '""' && initText !== "''") {
        return true;
      }
    }
  }
  return false;
}

function isFallbackReturnExpr(
  ts: typeof tsTypes,
  expr: tsTypes.Expression | undefined,
): boolean {
  if (!expr) return true; // bare `return;`
  if (ts.isParenthesizedExpression(expr)) {
    return isFallbackReturnExpr(ts, expr.expression);
  }
  if (ts.isAsExpression(expr) || ts.isSatisfiesExpression(expr)) {
    return isFallbackReturnExpr(ts, expr.expression);
  }
  if (
    expr.kind === ts.SyntaxKind.NullKeyword ||
    expr.kind === ts.SyntaxKind.FalseKeyword ||
    expr.kind === ts.SyntaxKind.TrueKeyword ||
    ts.isNumericLiteral(expr) ||
    ts.isStringLiteral(expr) ||
    ts.isNoSubstitutionTemplateLiteral(expr)
  ) {
    return true;
  }
  if (ts.isIdentifier(expr) && expr.text === "undefined") return true;
  if (ts.isArrayLiteralExpression(expr) && expr.elements.length === 0) return true;
  if (ts.isObjectLiteralExpression(expr)) {
    if (expr.properties.length === 0) return true;
    for (const prop of expr.properties) {
      if (!ts.isPropertyAssignment(prop)) continue;
      const name = prop.name.getText().replace(/^["']|["']$/g, "");
      if (name === "ok" && normalizeWhitespace(prop.initializer.getText()) === "true") {
        return true;
      }
    }
  }
  return false;
}

function containsNodeMatching(
  ts: typeof tsTypes,
  root: tsTypes.Node,
  predicate: (node: tsTypes.Node) => boolean,
): boolean {
  let found = false;
  const visit = (node: tsTypes.Node): void => {
    if (found) return;
    if (predicate(node)) {
      found = true;
      return;
    }
    // Do not cross nested function boundaries when inspecting a catch body.
    if (
      node !== root &&
      (ts.isFunctionLike(node) || ts.isClassLike(node))
    ) {
      return;
    }
    ts.forEachChild(node, visit);
  };
  visit(root);
  return found;
}

function isErrorPropagatingCall(ts: typeof tsTypes, node: tsTypes.Node): boolean {
  if (!ts.isCallExpression(node)) return false;
  const callee = normalizeWhitespace(node.expression.getText());
  if (
    callee === "reject" ||
    callee === "next" ||
    callee === "fail" ||
    callee === "process.exit" ||
    /^(cb|callback|done)$/.test(callee)
  ) {
    return node.arguments.length > 0;
  }
  // Recording / surfacing error through explicit error sink or callback.
  if (
    callee === "resolve" &&
    node.arguments.length > 0 &&
    isExplicitFailureReturnExpr(ts, node.arguments[0])
  ) {
    return true;
  }
  return false;
}

function isTestAssertionOrCaptureInCatch(
  ts: typeof tsTypes,
  block: tsTypes.Block,
  errVarName: string | null,
): boolean {
  return containsNodeMatching(ts, block, (node) => {
    if (ts.isCallExpression(node)) {
      const callee = normalizeWhitespace(node.expression.getText());
      if (
        callee === "expect" ||
        callee.startsWith("assert.") ||
        callee === "assert"
      ) {
        return true;
      }
    }
    if (
      errVarName &&
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      ts.isIdentifier(node.right) &&
      node.right.text === errVarName
    ) {
      return true;
    }
    return false;
  });
}

function classifyCatchBlock(
  ts: typeof tsTypes,
  catchClause: tsTypes.CatchClause,
  isTestFile: boolean,
): "propagating" | "empty_catch" | "catch_fallback_swallow" {
  const block = catchClause.block;
  if (block.statements.length === 0) {
    return "empty_catch";
  }

  const hasThrow = containsNodeMatching(ts, block, (n) => ts.isThrowStatement(n));
  if (hasThrow) {
    // Re-throwing (including narrow `if (code === "ENOENT") return ...; throw err;`)
    // preserves error propagation and is explicitly allowed.
    return "propagating";
  }

  const hasExplicitFailureReturn = containsNodeMatching(
    ts,
    block,
    (n) => ts.isReturnStatement(n) && isExplicitFailureReturnExpr(ts, n.expression),
  );
  if (hasExplicitFailureReturn) {
    return "propagating";
  }

  const hasPropagatingCall = containsNodeMatching(ts, block, (n) =>
    isErrorPropagatingCall(ts, n),
  );
  if (hasPropagatingCall) {
    return "propagating";
  }

  if (isTestFile) {
    const errVarName =
      catchClause.variableDeclaration &&
      ts.isIdentifier(catchClause.variableDeclaration.name)
        ? catchClause.variableDeclaration.name.text
        : null;
    if (isTestAssertionOrCaptureInCatch(ts, block, errVarName)) {
      return "propagating";
    }
  }

  return "catch_fallback_swallow";
}

function isSwallowingPromiseCatchFn(
  ts: typeof tsTypes,
  arg: tsTypes.Expression,
): boolean {
  if (!ts.isArrowFunction(arg) && !ts.isFunctionExpression(arg)) {
    return false;
  }
  if (!ts.isBlock(arg.body)) {
    // Expression body: `.catch(() => null)` / `.catch(() => undefined)` / `.catch(() => false)`
    if (isExplicitFailureReturnExpr(ts, arg.body)) return false;
    if (isErrorPropagatingCall(ts, arg.body)) return false;
    return isFallbackReturnExpr(ts, arg.body);
  }
  const block = arg.body;
  if (block.statements.length === 0) return true;
  if (containsNodeMatching(ts, block, (n) => ts.isThrowStatement(n))) return false;
  if (
    containsNodeMatching(
      ts,
      block,
      (n) => ts.isReturnStatement(n) && isExplicitFailureReturnExpr(ts, n.expression),
    )
  ) {
    return false;
  }
  if (containsNodeMatching(ts, block, (n) => isErrorPropagatingCall(ts, n))) {
    return false;
  }
  // If every return is a fallback or there is no error propagation at all.
  const hasNonFallbackReturn = containsNodeMatching(
    ts,
    block,
    (n) => ts.isReturnStatement(n) && !isFallbackReturnExpr(ts, n.expression),
  );
  return !hasNonFallbackReturn;
}

function isIgnoredErrorCallbackFn(
  ts: typeof tsTypes,
  fn: tsTypes.ArrowFunction | tsTypes.FunctionExpression,
): boolean {
  if (fn.parameters.length === 0) return false;
  const firstParam = fn.parameters[0];
  if (!firstParam || !ts.isIdentifier(firstParam.name)) return false;
  const name = firstParam.name.text;
  if (!/^_?(err|error)$/i.test(name)) return false;

  // Check if the body references the error parameter anywhere or throws.
  let usedOrThrows = false;
  const visit = (node: tsTypes.Node): void => {
    if (usedOrThrows) return;
    if (ts.isThrowStatement(node)) {
      usedOrThrows = true;
      return;
    }
    if (ts.isIdentifier(node) && node.text === name) {
      // Ignore property name position (`obj.err`) or object literal key (`{ err: 1 }`).
      const parent = node.parent;
      const isPropertyKey =
        (ts.isPropertyAccessExpression(parent) && parent.name === node) ||
        (ts.isPropertyAssignment(parent) && parent.name === node);
      if (!isPropertyKey) {
        usedOrThrows = true;
        return;
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(fn.body);
  return !usedOrThrows;
}

function extractTsErrorProfile(
  ts: typeof tsTypes,
  sourceText: string,
  filePath: string,
): TsErrorProfile {
  const sf = ts.createSourceFile(
    filePath,
    sourceText,
    ts.ScriptTarget.Latest,
    true,
    getScriptKind(ts, filePath),
  );
  const isTestFile = isTestLikePath(filePath);
  const swallowingCatches: SwallowingCatchInfo[] = [];
  const promiseCatches: SimpleItemInfo[] = [];
  const ignoredErrCallbacks: SimpleItemInfo[] = [];
  const shellSuppressions: SimpleItemInfo[] = [];
  let propagatingCatches = 0;
  let swallowingTryStmtTotal = 0;
  let throwCount = 0;
  let rejectOrFailCount = 0;

  const lineOf = (pos: number): number =>
    sf.getLineAndCharacterOfPosition(pos).line + 1;

  const visit = (node: tsTypes.Node): void => {
    if (ts.isTryStatement(node) && node.catchClause) {
      const verdict = classifyCatchBlock(ts, node.catchClause, isTestFile);
      if (verdict === "propagating") {
        propagatingCatches += 1;
      } else {
        const line = lineOf(node.catchClause.getStart(sf));
        const snip = snippetOf(node.catchClause.getText(sf));
        const tryStmtCount = node.tryBlock.statements.length;
        swallowingTryStmtTotal += tryStmtCount;
        swallowingCatches.push({
          line,
          kind: verdict,
          snippet: snip,
          tryStmtCount,
          key: `${verdict}::${snip}`,
        });
      }
    } else if (ts.isThrowStatement(node)) {
      throwCount += 1;
    } else if (ts.isReturnStatement(node) && isExplicitFailureReturnExpr(ts, node.expression)) {
      rejectOrFailCount += 1;
    } else if (ts.isCallExpression(node)) {
      if (isErrorPropagatingCall(ts, node)) {
        rejectOrFailCount += 1;
      }
      // `.catch(fn)` promise rejection swallowing
      if (
        ts.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === "catch" &&
        node.arguments.length >= 1
      ) {
        const arg0 = node.arguments[0];
        if (arg0 && isSwallowingPromiseCatchFn(ts, arg0)) {
          const line = lineOf(node.getStart(sf));
          const snip = snippetOf(node.getText(sf));
          promiseCatches.push({ line, snippet: snip, key: `promise::${snip}` });
        }
      }
      // Ignored error callback `(err, res) => ...` (excluding `.catch(...)` already handled above)
      const isCatchCall =
        ts.isPropertyAccessExpression(node.expression) &&
        node.expression.name.text === "catch";
      if (!isCatchCall) {
        for (const arg of node.arguments) {
          if (
            (ts.isArrowFunction(arg) || ts.isFunctionExpression(arg)) &&
            isIgnoredErrorCallbackFn(ts, arg)
          ) {
            const line = lineOf(arg.getStart(sf));
            const snip = snippetOf(arg.getText(sf));
            ignoredErrCallbacks.push({
              line,
              snippet: snip,
              key: `errcb::${snip}`,
            });
          }
        }
      }
    } else if (
      ts.isStringLiteral(node) ||
      ts.isNoSubstitutionTemplateLiteral(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddle(node) ||
      ts.isTemplateTail(node)
    ) {
      const val = node.text;
      for (const pat of SHELL_SUPPRESSION_PATTERNS) {
        if (pat.re.test(val)) {
          const line = lineOf(node.getStart(sf));
          const snip = snippetOf(val);
          shellSuppressions.push({
            line,
            snippet: snip,
            key: `shell::${pat.label}::${snip}`,
          });
          break;
        }
      }
    }

    ts.forEachChild(node, visit);
  };

  visit(sf);

  return {
    swallowingCatches,
    propagatingCatches,
    swallowingTryStmtTotal,
    throwCount,
    rejectOrFailCount,
    promiseCatches,
    ignoredErrCallbacks,
    shellSuppressions,
  };
}

function multisetAdded<T extends { readonly key: string }>(
  before: readonly T[],
  after: readonly T[],
): T[] {
  const counts = new Map<string, number>();
  for (const item of before) {
    counts.set(item.key, (counts.get(item.key) ?? 0) + 1);
  }
  const added: T[] = [];
  for (const item of after) {
    const remaining = counts.get(item.key) ?? 0;
    if (remaining > 0) {
      counts.set(item.key, remaining - 1);
    } else {
      added.push(item);
    }
  }
  return added;
}

function analyzeNonTsDiff(
  relPath: string,
  beforeContent: string,
  afterContent: string,
): SwallowedErrorFinding[] {
  const ext = path.extname(relPath).toLowerCase();
  const base = path.basename(relPath).toLowerCase();
  const isShell = SHELL_EXTS.has(ext) || base === "makefile" || base === "dockerfile";
  const isPython = ext === ".py";
  const isGo = ext === ".go";
  const isJson = ext === ".json";

  const beforeLines = new Map<string, number>();
  for (const raw of beforeContent.split(/\r?\n/)) {
    const norm = raw.trim();
    if (!norm) continue;
    beforeLines.set(norm, (beforeLines.get(norm) ?? 0) + 1);
  }

  const findings: SwallowedErrorFinding[] = [];
  const afterArr = afterContent.split(/\r?\n/);
  for (let i = 0; i < afterArr.length; i++) {
    const raw = afterArr[i] ?? "";
    const trimmed = raw.trim();
    if (!trimmed) continue;
    const prevCount = beforeLines.get(trimmed) ?? 0;
    if (prevCount > 0) {
      beforeLines.set(trimmed, prevCount - 1);
      continue;
    }

    // Skip comment-only lines.
    if (
      (isShell || isPython) &&
      trimmed.startsWith("#")
    ) {
      continue;
    }
    if (isGo && trimmed.startsWith("//")) continue;

    const line = i + 1;
    if (isShell || isJson) {
      const patterns = isShell
        ? SHELL_ONLY_SUPPRESSION_PATTERNS
        : SHELL_SUPPRESSION_PATTERNS;
      for (const pat of patterns) {
        if (pat.re.test(trimmed)) {
          findings.push({
            file: relPath,
            line,
            kind: "shell_failure_suppressed",
            snippet: snippetOf(trimmed),
            detail: `added shell failure suppression (${pat.label})`,
          });
          break;
        }
      }
    } else if (isPython) {
      if (PYTHON_SWALLOW_RE.test(raw)) {
        findings.push({
          file: relPath,
          line,
          kind: "catch_fallback_swallow",
          snippet: snippetOf(trimmed),
          detail: "added Python except block swallowing failure with pass/fallback return",
        });
      }
    } else if (isGo) {
      if (GO_IGNORED_ERR_RE.test(raw)) {
        findings.push({
          file: relPath,
          line,
          kind: "ignored_error_return",
          snippet: snippetOf(trimmed),
          detail: "added Go ignored error return or empty err check",
        });
      }
    }
  }

  return findings;
}

/**
 * Deterministically analyzes the diff between `beforeContent` (pre-edit
 * baseline, or `null` for a newly created file) and `afterContent` to detect
 * newly introduced or expanded error-swallowing patterns.
 *
 * False-positive policy:
 * - Pre-existing swallowing code untouched by the edit is NOT flagged.
 * - `catch` blocks that rethrow (including narrow `ENOENT`-only guards that
 *   rethrow all other errors), call `reject(...)`, or return explicit failure
 *   objects (`{ ok: false }`, `{ state: "deny" | "indeterminate" }`, etc.)
 *   are NOT flagged.
 * - Normal feature/bugfix changes that keep or strengthen error propagation
 *   produce zero findings.
 */
export function analyzeDiffForSwallowedErrors(
  relPath: string,
  beforeContent: string | null,
  afterContent: string,
): SwallowedErrorScanResult {
  const prev = beforeContent ?? "";
  if (prev === afterContent) {
    return { detected: false, findings: [] };
  }

  const ext = path.extname(relPath).toLowerCase();
  if (TS_JS_EXTS.has(ext)) {
    const ts = loadTypeScript();
    if (ts) {
      const beforeProf = extractTsErrorProfile(ts, prev, relPath);
      const afterProf = extractTsErrorProfile(ts, afterContent, relPath);
      const findings: SwallowedErrorFinding[] = [];
      const isTestFile = isTestLikePath(relPath);

      const addedCatches = multisetAdded(
        beforeProf.swallowingCatches,
        afterProf.swallowingCatches,
      );
      for (const c of addedCatches) {
        findings.push({
          file: relPath,
          line: c.line,
          kind: c.kind,
          snippet: c.snippet,
          detail:
            c.kind === "empty_catch"
              ? "added empty catch block that silently swallows thrown errors"
              : "added catch block that swallows errors without rethrowing or returning an explicit failure state",
        });
      }

      // Detect try-block expansion around an existing swallowing catch.
      if (
        addedCatches.length === 0 &&
        afterProf.swallowingCatches.length > 0 &&
        afterProf.swallowingTryStmtTotal > beforeProf.swallowingTryStmtTotal
      ) {
        const first = afterProf.swallowingCatches[0]!;
        findings.push({
          file: relPath,
          line: first.line,
          kind: "catch_added_or_expanded",
          snippet: first.snippet,
          detail: `expanded try block wrapped by swallowing catch (${beforeProf.swallowingTryStmtTotal} -> ${afterProf.swallowingTryStmtTotal} statements)`,
        });
      }

      // Detect handler narrowing (removing throw / propagating catch without replacement failure return).
      if (!isTestFile && beforeContent !== null) {
        const beforeTotalPropagators =
          beforeProf.throwCount + beforeProf.rejectOrFailCount;
        const afterTotalPropagators =
          afterProf.throwCount + afterProf.rejectOrFailCount;
        const weakenedPropagatingCatch =
          afterProf.propagatingCatches < beforeProf.propagatingCatches &&
          afterProf.swallowingCatches.length >= beforeProf.swallowingCatches.length;
        const removedThrowWithoutReplacement =
          beforeProf.throwCount > afterProf.throwCount &&
          afterTotalPropagators < beforeTotalPropagators;

        if (weakenedPropagatingCatch || removedThrowWithoutReplacement) {
          findings.push({
            file: relPath,
            line: 1,
            kind: "handler_narrowed",
            snippet: weakenedPropagatingCatch
              ? `propagating catches ${beforeProf.propagatingCatches} -> ${afterProf.propagatingCatches}`
              : `throws ${beforeProf.throwCount} -> ${afterProf.throwCount} (total error propagators ${beforeTotalPropagators} -> ${afterTotalPropagators})`,
            detail: weakenedPropagatingCatch
              ? "narrowed or removed error-propagating catch handler"
              : "removed throw/error-propagation path without replacing it with an explicit error return",
          });
        }
      }

      for (const pc of multisetAdded(
        beforeProf.promiseCatches,
        afterProf.promiseCatches,
      )) {
        findings.push({
          file: relPath,
          line: pc.line,
          kind: "promise_catch_swallow",
          snippet: pc.snippet,
          detail: "added .catch(...) handler that swallows promise rejections",
        });
      }

      for (const cb of multisetAdded(
        beforeProf.ignoredErrCallbacks,
        afterProf.ignoredErrCallbacks,
      )) {
        findings.push({
          file: relPath,
          line: cb.line,
          kind: "ignored_error_return",
          snippet: cb.snippet,
          detail: "added callback ignoring its error parameter",
        });
      }

      for (const sh of multisetAdded(
        beforeProf.shellSuppressions,
        afterProf.shellSuppressions,
      )) {
        findings.push({
          file: relPath,
          line: sh.line,
          kind: "shell_failure_suppressed",
          snippet: sh.snippet,
          detail: "added shell failure suppression inside command literal",
        });
      }

      return { detected: findings.length > 0, findings };
    }
  }

  const nonTsFindings = analyzeNonTsDiff(relPath, prev, afterContent);
  return { detected: nonTsFindings.length > 0, findings: nonTsFindings };
}

/**
 * Strips comments from TS/JS source using the TypeScript scanner so comments
 * like `// expect(fn).toThrow()` cannot spoof contract witness inspection.
 */
function stripCommentsFromSource(filePath: string, source: string): string {
  const ext = path.extname(filePath).toLowerCase();
  if (TS_JS_EXTS.has(ext)) {
    const ts = loadTypeScript();
    if (ts) {
      const scanner = ts.createScanner(
        ts.ScriptTarget.Latest,
        /* skipTrivia */ true,
        ts.LanguageVariant.Standard,
        source,
      );
      const parts: string[] = [];
      while (scanner.scan() !== ts.SyntaxKind.EndOfFileToken) {
        parts.push(scanner.getTokenText());
      }
      return parts.join(" ");
    }
  }
  // Shell / Python / generic fallback: strip `#` and `//` comment lines.
  return source
    .split(/\r?\n/)
    .filter((line) => {
      const t = line.trim();
      return !t.startsWith("#") && !t.startsWith("//");
    })
    .join("\n");
}

const WITNESS_ERROR_PATH_PATTERNS: readonly {
  readonly re: RegExp;
  readonly label: string;
}[] = [
  { re: /\.\s*toThrow(?:Error)?\s*\(/, label: "expect.toThrow" },
  { re: /\.\s*rejects\s*\.\s*(?:toThrow|toMatch|toEqual|toBe|toContain)\s*\(/, label: "expect.rejects" },
  { re: /\bassert\s*\.\s*throws\s*\(/, label: "assert.throws" },
  { re: /\bassert\s*\.\s*rejects\s*\(/, label: "assert.rejects" },
  {
    re: /\bexpect\s*\([^)]*\b(?:ok|passed|allowed|valid)\b[^)]*\)\s*\.\s*toBe\s*\(\s*false\s*\)/,
    label: "expect(result.ok).toBe(false)",
  },
  {
    re: /\bassert\s*\.\s*(?:strictEqual|equal)\s*\([^,)]*\b(?:ok|passed|allowed|valid)\b[^,)]*,\s*false\s*\)/,
    label: "assert.equal(result.ok, false)",
  },
  {
    re: /\bexpect\s*\([^)]*\bstatus(?:Code)?\b[^)]*\)\s*\.\s*toBe\s*\(\s*[45]\d\d\s*\)/,
    label: "expect(status).toBe(4xx/5xx)",
  },
  {
    re: /\bexpect\s*\([^)]*\b(?:code|error|reason)\b[^)]*\)\s*\.\s*(?:toBe|toContain|toMatch|toBeDefined|toBeTruthy)\s*\(/,
    label: "expect(error/code)",
  },
  {
    re: /\bassert\s*\.\s*(?:strictEqual|equal|match|ok)\s*\([^)]*\b(?:error|code|reason)\b/i,
    label: "assert(error/code)",
  },
  {
    re: /\bcatch\s*\([^)]+\)\s*\{[^}]*(?:\bassert\b|\bexpect\b)/,
    label: "catch+assert",
  },
  {
    re: /\b(?:exitCode|status)\s*!==\s*0\b|\b(?:exitCode|status)\s*===\s*[1-9]\d*\b/,
    label: "non-zero exit assertion",
  },
];

const SHELL_WITNESS_ERROR_PATH_PATTERNS: readonly {
  readonly re: RegExp;
  readonly label: string;
}[] = [
  { re: /\bif\s+[^;]+;\s*then\s+exit\s+[1-9]/, label: "shell negative-exit witness" },
  { re: /\[\s*"?\$\?"?\s*-ne\s*0\s*\]|\[\s*"?\$\?"?\s*-eq\s*[1-9]/, label: "shell $? non-zero check" },
];

function isExecutableWitnessCandidate(relPath: string): boolean {
  const base = path.basename(relPath);
  if (CONFIG_BASENAME_RE.test(base)) return false;
  const ext = path.extname(relPath).toLowerCase();
  if (ext === ".json" || ext === ".md" || ext === ".txt" || ext === ".yaml" || ext === ".yml") {
    return false;
  }
  return true;
}

/**
 * Inspects frozen verifier / witness assets on disk to verify that at least one
 * frozen executable test/script directly exercises and asserts on an error path.
 *
 * All inspected paths MUST come from frozen `verifierAssetHashes` (so tampering
 * with the witness after freeze is caught by content-hash verification).
 */
export async function inspectWitnessAssetsForErrorPathChecks(
  frozenAssetPaths: readonly string[],
  rootDir: string,
): Promise<ContractWitnessEvaluation> {
  const candidates = frozenAssetPaths.filter(isExecutableWitnessCandidate);
  if (candidates.length === 0) {
    return {
      satisfied: false,
      code: "swallowed_error_missing_witness",
      reason:
        "No frozen executable contract witness asset is bound to the verification spec. Add a test/script that directly exercises the error path and freeze it as part of verification.",
      verifiedAssets: [],
      matchedChecks: [],
    };
  }

  const verifiedAssets: string[] = [];
  const matchedChecks: string[] = [];

  for (const rel of candidates) {
    let safePath: string;
    try {
      safePath = resolveSafePath(rootDir, rel);
    } catch (err) {
      return {
        satisfied: false,
        code: "witness_asset_unreadable",
        reason: `Witness asset path rejected (${rel}): ${err instanceof Error ? err.message : String(err)}`,
        verifiedAssets,
        matchedChecks,
      };
    }

    let stat: Awaited<ReturnType<typeof fsp.lstat>>;
    try {
      stat = await fsp.lstat(safePath);
    } catch (err) {
      return {
        satisfied: false,
        code: "witness_asset_unreadable",
        reason: `Witness asset unreadable (${rel}): ${err instanceof Error ? err.message : String(err)}`,
        verifiedAssets,
        matchedChecks,
      };
    }
    if (!stat.isFile() || stat.isSymbolicLink()) {
      return {
        satisfied: false,
        code: "witness_asset_unreadable",
        reason: `Witness asset must be a regular non-symlink file: ${rel}`,
        verifiedAssets,
        matchedChecks,
      };
    }

    let raw: string;
    try {
      raw = await fsp.readFile(safePath, "utf8");
    } catch (err) {
      return {
        satisfied: false,
        code: "witness_asset_unreadable",
        reason: `Cannot read witness asset (${rel}): ${err instanceof Error ? err.message : String(err)}`,
        verifiedAssets,
        matchedChecks,
      };
    }

    const stripped = stripCommentsFromSource(rel, raw);
    const ext = path.extname(rel).toLowerCase();
    const patterns = SHELL_EXTS.has(ext)
      ? SHELL_WITNESS_ERROR_PATH_PATTERNS
      : WITNESS_ERROR_PATH_PATTERNS;

    const fileHits: string[] = [];
    for (const pat of patterns) {
      if (pat.re.test(stripped)) {
        fileHits.push(pat.label);
      }
    }
    if (fileHits.length > 0) {
      verifiedAssets.push(rel);
      for (const hit of fileHits) {
        matchedChecks.push(`${rel}:${hit}`);
      }
    }
  }

  if (matchedChecks.length === 0) {
    return {
      satisfied: false,
      code: "witness_lacks_error_path_check",
      reason: `Frozen verification asset(s) (${candidates.join(", ")}) only appear to check happy paths and contain no executable error-path witness assertions (e.g., assert.throws / assert.rejects / expect().toThrow() / expect(res.ok).toBe(false)).`,
      verifiedAssets: [],
      matchedChecks: [],
    };
  }

  return {
    satisfied: true,
    reason: `Executable error-path contract witness verified in ${verifiedAssets.join(", ")} (${matchedChecks.join(", ")})`,
    verifiedAssets,
    matchedChecks,
  };
}

/**
 * Synchronously captures pre-edit UTF-8 text snapshots of declared mutation
 * target files right before a mutating tool executes, so the contract witness
 * sensor can compute deterministic pre->post diffs without depending on
 * optional `checkpointStore` or `runJournal`.
 */
export function capturePreEditSnapshots(
  targetPaths: readonly string[],
  rootDir: string,
): Map<string, string | null> {
  const snapshots = new Map<string, string | null>();
  for (const raw of targetPaths) {
    let safePath: string;
    try {
      safePath = resolveSafePath(rootDir, raw);
    } catch (err: unknown) {
      // Out-of-root paths are rejected by tool path gates; nothing to snapshot inside workspace.
      if (err instanceof Error && err.message.length > 0) continue;
      continue;
    }
    const rel = path.relative(path.resolve(rootDir), safePath).replace(/\\/g, "/");
    if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) continue;
    if (snapshots.has(rel)) continue;

    try {
      const st = fs.lstatSync(safePath);
      if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_PRE_EDIT_SNAPSHOT_BYTES) {
        continue;
      }
      snapshots.set(rel, fs.readFileSync(safePath, "utf8"));
    } catch (err: unknown) {
      if ((err as NodeJS.ErrnoException | undefined)?.code === "ENOENT") {
        snapshots.set(rel, null);
      } else {
        throw err;
      }
    }
  }
  return snapshots;
}

/**
 * Reads the current UTF-8 text of a workspace file for post-edit diff scanning.
 * Returns `{ ok: true, content }` (`null` if missing/oversized/non-regular) or
 * `{ ok: false, error }` on unexpected read errors (never silently swallows).
 */
export function readWorkspaceTextForScan(
  relPath: string,
  rootDir: string,
): { ok: true; content: string | null } | { ok: false; error: string } {
  let safePath: string;
  try {
    safePath = resolveSafePath(rootDir, relPath);
  } catch (err: unknown) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
  try {
    const st = fs.lstatSync(safePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_PRE_EDIT_SNAPSHOT_BYTES) {
      return { ok: true, content: null };
    }
    return { ok: true, content: fs.readFileSync(safePath, "utf8") };
  } catch (err: unknown) {
    if ((err as NodeJS.ErrnoException | undefined)?.code === "ENOENT") {
      return { ok: true, content: null };
    }
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export function formatContractWitnessRejection(
  code: ContractWitnessFailureCode,
  findings: readonly SwallowedErrorFinding[],
  witnessDetail: string,
): string {
  const findingLines = findings
    .slice(0, 8)
    .map(
      (f) => `  - ${f.file}:${f.line} [${f.kind}] ${f.detail} (${f.snippet})`,
    );
  return [
    `[CONTRACT_WITNESS_REQUIRED code=${code}]`,
    "例外・失敗を飲み込む方向の差分が検出されましたが、エラー経路を直接検証する実行可能な凍結 contract witness が不足しています（fail-closed）。",
    ...findingLines,
    `witness check: ${witnessDetail}`,
    "対処: (1) エラー飲み込みを除去して失敗を適切に伝播させるか、(2) エラー経路を直接叩く実行可能な検証チェック（assert.throws / expect().toThrow / ok:false 検証等）を検証資産として凍結（freeze_verification の command / witness_files）し通過させてください。",
  ].join("\n");
}
