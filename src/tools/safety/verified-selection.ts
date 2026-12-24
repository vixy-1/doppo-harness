/**
 * Pure verified-selection line-range matcher ("Verified selection / Fit, Not
 * Format at the Edit Interface").
 *
 * Matches a 1-based inclusive line range `[startLine, endLine]` by verifying
 * exact quotes of BOTH boundary lines (`startText`, `endText`).
 * - Exact match at `delta = 0` is accepted immediately.
 * - Rigid shift `delta` in `[-3, +3]` is absorbed ONLY when BOTH boundary lines
 *   match at `[startLine + delta, endLine + delta]` AND the shifted match is
 *   unique within `[-3, +3]`.
 * - Any single-end mismatch, both-end mismatch, out-of-bounds range, ambiguous
 *   shift, or overlapping batch range fails closed without fuzzy rescue and
 *   reports existing line numbers and current boundary lines so the model can
 *   correct its call cleanly.
 */

export const VERIFIED_SELECTION_MAX_SHIFT = 3;

export interface ParsedFileLines {
  hasBom: boolean;
  hasCRLF: boolean;
  hasTrailingNewline: boolean;
  lines: string[];
}

/**
 * Splits UTF-8 file text into lines using the exact same line-numbering
 * convention as `read_file` (stripping leading UTF-8 BOM and final trailing
 * newline sentinel, normalizing CRLF to LF) while remembering the exact
 * encoding/newline metadata so unchanged bytes round-trip identically.
 */
export function splitFileLines(raw: string): ParsedFileLines {
  const hasBom = raw.startsWith("\uFEFF");
  const withoutBom = hasBom ? raw.slice(1) : raw;
  const hasCRLF = withoutBom.includes("\r\n");
  const lf = hasCRLF ? withoutBom.replace(/\r\n/g, "\n") : withoutBom;
  if (lf.length === 0) {
    return { hasBom, hasCRLF, hasTrailingNewline: false, lines: [] };
  }
  const hasTrailingNewline = lf.endsWith("\n");
  const body = hasTrailingNewline ? lf.slice(0, -1) : lf;
  return {
    hasBom,
    hasCRLF,
    hasTrailingNewline,
    lines: body.split("\n"),
  };
}

/** Reassembles edited lines back into the file's original BOM / EOL format. */
export function joinFileLines(
  parsed: Pick<ParsedFileLines, "hasBom" | "hasCRLF" | "hasTrailingNewline">,
  nextLines: readonly string[],
): string {
  const body =
    nextLines.length === 0
      ? ""
      : `${nextLines.join("\n")}${parsed.hasTrailingNewline ? "\n" : ""}`;
  const withEol = parsed.hasCRLF ? body.replace(/\n/g, "\r\n") : body;
  return `${parsed.hasBom ? "\uFEFF" : ""}${withEol}`;
}

/**
 * Converts `new_content` into replacement lines for a line-range splice.
 * - `""` deletes the selected range (`[]`).
 * - `"\n"` replaces the range with one blank line (`[""]`).
 * - Non-empty text strips at most one trailing `\n` (so a model's trailing
 *   line terminator never injects a spurious blank line).
 */
export function normalizeReplacementLines(newContent: string): string[] {
  const lf = newContent.replace(/\r\n/g, "\n");
  if (lf.length === 0) return [];
  const trimmedSingleTrailing = lf.endsWith("\n") ? lf.slice(0, -1) : lf;
  return trimmedSingleTrailing.split("\n");
}

export interface VerifiedSelectionRequest {
  startLine: number;
  endLine: number;
  startText: string;
  endText: string;
}

export type VerifiedSelectionFailureCategory =
  | "invalid_args"
  | "range_out_of_bounds"
  | "boundary_mismatch"
  | "ambiguous";

export type VerifiedSelectionResult =
  | {
      ok: true;
      resolvedStartLine: number;
      resolvedEndLine: number;
      shift: number;
      matchMode: "exact" | "shifted";
    }
  | {
      ok: false;
      failureCategory: VerifiedSelectionFailureCategory;
      error: string;
      totalLines: number;
      requestedStartLine: number;
      requestedEndLine: number;
      mismatchSide?: "start" | "end" | "both";
      actualStartLine?: string;
      actualEndLine?: string;
      startTextMatches: number[];
      endTextMatches: number[];
      ambiguousRanges?: Array<[number, number]>;
    };

/**
 * Finds 1-based line numbers in `lines` that equal `quote` verbatim, ordered
 * by proximity to `anchorLine` and capped at `maxMatches`.
 */
export function findExactLineNumbers(
  lines: readonly string[],
  quote: string,
  anchorLine: number,
  maxMatches = 8,
): number[] {
  const matches: number[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (lines[i] === quote) {
      matches.push(i + 1);
    }
  }
  matches.sort((a, b) => {
    const da = Math.abs(a - anchorLine);
    const db = Math.abs(b - anchorLine);
    return da !== db ? da - db : a - b;
  });
  return matches.slice(0, maxMatches);
}

/**
 * Resolves a verified selection against `lines` (1-based inclusive indices).
 * Never performs fuzzy, trimmed, or indentation-relaxed matching.
 */
export function resolveVerifiedSelection(
  lines: readonly string[],
  req: VerifiedSelectionRequest,
  maxShift = VERIFIED_SELECTION_MAX_SHIFT,
): VerifiedSelectionResult {
  const totalLines = lines.length;
  const { startLine, endLine, startText, endText } = req;

  if (
    !Number.isInteger(startLine) ||
    !Number.isInteger(endLine) ||
    startLine < 1 ||
    endLine < 1
  ) {
    return {
      ok: false,
      failureCategory: "invalid_args",
      error: `invalid line numbers: start_line (${startLine}) and end_line (${endLine}) must be integers >= 1`,
      totalLines,
      requestedStartLine: startLine,
      requestedEndLine: endLine,
      startTextMatches: [],
      endTextMatches: [],
    };
  }

  if (startLine > endLine) {
    return {
      ok: false,
      failureCategory: "invalid_args",
      error: `invalid line range: start_line (${startLine}) > end_line (${endLine})`,
      totalLines,
      requestedStartLine: startLine,
      requestedEndLine: endLine,
      startTextMatches: [],
      endTextMatches: [],
    };
  }

  if (/[\r\n]/.test(startText) || /[\r\n]/.test(endText)) {
    return {
      ok: false,
      failureCategory: "invalid_args",
      error: "start_text and end_text must each be a single line without newline characters",
      totalLines,
      requestedStartLine: startLine,
      requestedEndLine: endLine,
      startTextMatches: [],
      endTextMatches: [],
    };
  }

  if (totalLines === 0) {
    return {
      ok: false,
      failureCategory: "range_out_of_bounds",
      error: `file is empty (0 lines); requested range L${startLine}-L${endLine} does not exist`,
      totalLines,
      requestedStartLine: startLine,
      requestedEndLine: endLine,
      startTextMatches: [],
      endTextMatches: [],
    };
  }

  // 1. Exact position (`delta = 0`) takes immediate precedence.
  const exactInBounds = startLine >= 1 && endLine <= totalLines;
  if (exactInBounds) {
    const startMatches = lines[startLine - 1] === startText;
    const endMatches = lines[endLine - 1] === endText;
    if (startMatches && endMatches) {
      return {
        ok: true,
        resolvedStartLine: startLine,
        resolvedEndLine: endLine,
        shift: 0,
        matchMode: "exact",
      };
    }
  }

  // 2. Rigid block shift within ±maxShift: BOTH boundary quotes must match at
  //    the same offset `delta`, and the match must be unique inside the window.
  const boundedShift = Math.max(0, Math.floor(maxShift));
  const matchedDeltas: number[] = [];
  for (let delta = -boundedShift; delta <= boundedShift; delta++) {
    if (delta === 0) continue;
    const candStart = startLine + delta;
    const candEnd = endLine + delta;
    if (candStart < 1 || candEnd > totalLines) continue;
    if (lines[candStart - 1] === startText && lines[candEnd - 1] === endText) {
      matchedDeltas.push(delta);
    }
  }

  if (matchedDeltas.length === 1) {
    const shift = matchedDeltas[0]!;
    return {
      ok: true,
      resolvedStartLine: startLine + shift,
      resolvedEndLine: endLine + shift,
      shift,
      matchMode: "shifted",
    };
  }

  const startTextMatches = findExactLineNumbers(lines, startText, startLine);
  const endTextMatches = findExactLineNumbers(lines, endText, endLine);
  const actualStartLine =
    startLine >= 1 && startLine <= totalLines ? lines[startLine - 1] : undefined;
  const actualEndLine =
    endLine >= 1 && endLine <= totalLines ? lines[endLine - 1] : undefined;

  if (matchedDeltas.length > 1) {
    const ambiguousRanges: Array<[number, number]> = matchedDeltas.map((d) => [
      startLine + d,
      endLine + d,
    ]);
    return {
      ok: false,
      failureCategory: "ambiguous",
      error: `verified selection matched ${matchedDeltas.length} shifted ranges within ±${boundedShift} lines (${ambiguousRanges.map(([s, e]) => `L${s}-L${e}`).join(", ")})`,
      totalLines,
      requestedStartLine: startLine,
      requestedEndLine: endLine,
      ...(actualStartLine !== undefined ? { actualStartLine } : {}),
      ...(actualEndLine !== undefined ? { actualEndLine } : {}),
      startTextMatches,
      endTextMatches,
      ambiguousRanges,
    };
  }

  // 3. No exact match and no shifted match -> fail closed.
  if (!exactInBounds) {
    return {
      ok: false,
      failureCategory: "range_out_of_bounds",
      error: `line range L${startLine}-L${endLine} is out of bounds (file has ${totalLines} line${totalLines === 1 ? "" : "s"})`,
      totalLines,
      requestedStartLine: startLine,
      requestedEndLine: endLine,
      ...(actualStartLine !== undefined ? { actualStartLine } : {}),
      ...(actualEndLine !== undefined ? { actualEndLine } : {}),
      startTextMatches,
      endTextMatches,
    };
  }

  const startMatched = lines[startLine - 1] === startText;
  const endMatched = lines[endLine - 1] === endText;
  const mismatchSide: "start" | "end" | "both" =
    startMatched && !endMatched
      ? "end"
      : !startMatched && endMatched
        ? "start"
        : "both";

  const sideLabel =
    mismatchSide === "end"
      ? `end_line L${endLine} mismatch (start_line L${startLine} matched)`
      : mismatchSide === "start"
        ? `start_line L${startLine} mismatch (end_line L${endLine} matched)`
        : `both boundary lines mismatched at L${startLine}-L${endLine}`;

  return {
    ok: false,
    failureCategory: "boundary_mismatch",
    error: `verified selection rejected (fail-closed): ${sideLabel}`,
    totalLines,
    requestedStartLine: startLine,
    requestedEndLine: endLine,
    mismatchSide,
    ...(actualStartLine !== undefined ? { actualStartLine } : {}),
    ...(actualEndLine !== undefined ? { actualEndLine } : {}),
    startTextMatches,
    endTextMatches,
  };
}

export interface ResolvedRangeEdit {
  /** Original 0-based index in the input edits list. */
  editIndex: number;
  resolvedStartLine: number;
  resolvedEndLine: number;
  shift: number;
  matchMode: "exact" | "shifted";
  replacementLines: string[];
}

export type OverlapCheckResult =
  | { ok: true }
  | {
      ok: false;
      firstEditIndex: number;
      secondEditIndex: number;
      firstRange: [number, number];
      secondRange: [number, number];
    };

/**
 * Ensures no two resolved edits for the same file touch overlapping line ranges.
 */
export function checkNonOverlappingEdits(
  edits: readonly ResolvedRangeEdit[],
): OverlapCheckResult {
  if (edits.length <= 1) return { ok: true };
  const sorted = [...edits].sort((a, b) =>
    a.resolvedStartLine !== b.resolvedStartLine
      ? a.resolvedStartLine - b.resolvedStartLine
      : a.resolvedEndLine - b.resolvedEndLine,
  );
  for (let i = 1; i < sorted.length; i++) {
    const prev = sorted[i - 1]!;
    const curr = sorted[i]!;
    if (curr.resolvedStartLine <= prev.resolvedEndLine) {
      return {
        ok: false,
        firstEditIndex: prev.editIndex,
        secondEditIndex: curr.editIndex,
        firstRange: [prev.resolvedStartLine, prev.resolvedEndLine],
        secondRange: [curr.resolvedStartLine, curr.resolvedEndLine],
      };
    }
  }
  return { ok: true };
}

/**
 * Applies a set of verified, non-overlapping edits to `lines` in a single
 * linear pass without spread-argument limits (safe for large `new_content`).
 */
export function applyResolvedRangeEdits(
  lines: readonly string[],
  edits: readonly ResolvedRangeEdit[],
): string[] {
  if (edits.length === 0) return [...lines];
  const ascending = [...edits].sort(
    (a, b) => a.resolvedStartLine - b.resolvedStartLine,
  );
  const out: string[] = [];
  let cursor = 0;
  for (const edit of ascending) {
    const startIdx = edit.resolvedStartLine - 1;
    for (let i = cursor; i < startIdx; i++) {
      out.push(lines[i]!);
    }
    for (let i = 0; i < edit.replacementLines.length; i++) {
      out.push(edit.replacementLines[i]!);
    }
    cursor = edit.resolvedEndLine;
  }
  for (let i = cursor; i < lines.length; i++) {
    out.push(lines[i]!);
  }
  return out;
}
