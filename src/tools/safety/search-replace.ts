/**
 * Shared search/replace matching used by both `edit_file` and `apply_patch`.
 * Exact match is tried first, then trailing-whitespace-insensitive line match,
 * then unique leading-indentation-insensitive line match (with re-indentation
 * of the replacement block to match the real file's indentation).
 * Ambiguous matches are always rejected unless `replaceAll` is set.
 */

export type SearchReplaceResult =
  | {
      ok: true;
      updated: string;
      replaced: number;
      /** True when the match only succeeded by ignoring trailing whitespace. */
      trimmedFallback?: boolean;
      /** True when the match only succeeded by absorbing leading indentation differences. */
      indentFallback?: boolean;
      /** 1-based [startLine, endLine] ranges actually matched for read-before-edit checks. */
      matchedRanges?: Array<[number, number]>;
    }
  | {
      ok: false;
      error: string;
      hints: string[];
      /** Structured failure reason for local model-adaptive metrics. */
      failureReason?: "not_found" | "ambiguous";
      /** 1-based start line numbers when ambiguous (capped at 8). */
      matchLines?: number[];
    };

export function countOccurrences(haystack: string, needle: string): number {
  if (!needle) return 0;
  let count = 0;
  let pos = 0;
  for (;;) {
    const found = haystack.indexOf(needle, pos);
    if (found === -1) break;
    count += 1;
    pos = found + needle.length;
  }
  return count;
}

/**
 * Fallback match ignoring trailing whitespace on each line. Returns the number of
 * matching line-ranges and, when unambiguous, the rewritten content.
 */
function replaceByTrimmedLines(
  content: string,
  search: string,
  replace: string,
  replaceAll: boolean,
): {
  count: number;
  updated: string | null;
  matchLines: number[];
  matchedRanges: Array<[number, number]>;
} {
  const contentLines = content.split("\n");
  const { searchLines, replaceLines, deleteLines } = normalizeLineBlockPair(
    search,
    replace,
  );
  // Never match an all-blank search block by stripping trailing whitespace.
  if (!searchLines.some((line) => line.trim().length > 0)) {
    return { count: 0, updated: null, matchLines: [], matchedRanges: [] };
  }
  const searchTrimmed = searchLines.map((line) => line.replace(/[ \t]+$/, ""));
  const matches: number[] = [];

  for (let i = 0; i + searchTrimmed.length <= contentLines.length; i++) {
    let ok = true;
    for (let j = 0; j < searchTrimmed.length; j++) {
      const line = contentLines[i + j]!.replace(/[ \t]+$/, "");
      if (line !== searchTrimmed[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      matches.push(i);
      if (replaceAll) {
        // Skip past the full matched range so replaceAll never splices overlapping lines.
        i += searchTrimmed.length - 1;
      }
    }
  }

  const matchLines = matches.slice(0, 8).map((idx) => idx + 1);
  if (matches.length === 0) {
    return { count: 0, updated: null, matchLines: [], matchedRanges: [] };
  }
  if (!replaceAll && matches.length > 1) {
    return { count: matches.length, updated: null, matchLines, matchedRanges: [] };
  }

  const out = [...contentLines];
  const toApply = replaceAll ? matches : [matches[0]!];
  const matchedRanges: Array<[number, number]> = toApply.map((idx) => [
    idx + 1,
    idx + searchTrimmed.length,
  ]);
  for (let k = toApply.length - 1; k >= 0; k--) {
    if (deleteLines) {
      out.splice(toApply[k]!, searchTrimmed.length);
    } else {
      out.splice(toApply[k]!, searchTrimmed.length, ...replaceLines);
    }
  }
  return { count: matches.length, updated: out.join("\n"), matchLines, matchedRanges };
}

/**
 * Normalizes a trailing single newline on line-oriented fallback matches so
 * deleting or replacing whole lines (e.g. `search: "  foo()\n", replace: ""`)
 * matches the line itself rather than requiring a blank line after it.
 */
function normalizeLineBlockPair(
  search: string,
  replace: string,
): { searchLines: string[]; replaceLines: string[]; deleteLines: boolean } {
  const hasSingleTrailingNewline =
    search.endsWith("\n") && !search.endsWith("\n\n");
  if (hasSingleTrailingNewline && replace === "") {
    return {
      searchLines: search.slice(0, -1).split("\n"),
      replaceLines: [],
      deleteLines: true,
    };
  }
  if (hasSingleTrailingNewline && replace.endsWith("\n")) {
    return {
      searchLines: search.slice(0, -1).split("\n"),
      replaceLines: replace.slice(0, -1).split("\n"),
      deleteLines: false,
    };
  }
  return {
    searchLines: search.split("\n"),
    replaceLines: replace.split("\n"),
    deleteLines: false,
  };
}

function leadingWhitespace(line: string): string {
  const m = /^[ \t]*/.exec(line);
  return m ? m[0] : "";
}

function indentVisualWidth(indent: string, tabWidth: number): number {
  let width = 0;
  for (let i = 0; i < indent.length; i++) {
    width += indent.charCodeAt(i) === 9 ? tabWidth : 1;
  }
  return width;
}

function dedentWhitespace(indent: string, colsToRemove: number, tabWidth: number): string {
  if (colsToRemove <= 0 || indent.length === 0) return indent;
  let remaining = colsToRemove;
  let end = indent.length;
  while (end > 0 && remaining > 0) {
    const ch = indent.charCodeAt(end - 1);
    const w = ch === 9 ? tabWidth : 1;
    remaining -= w;
    end -= 1;
  }
  return indent.slice(0, end);
}

/**
 * Re-indents `replaceLines` from `searchLines`'s indentation coordinate system
 * into the real file's matched block indentation (`actualLines`).
 * Preserves relative indentation inside multi-line blocks, handles space-width
 * differences (e.g. 4-space search vs 2-space file) and tab/space style
 * differences cleanly, and keeps blank lines free of trailing spaces.
 */
function reindentReplacementLines(
  actualLines: readonly string[],
  searchLines: readonly string[],
  replaceLines: readonly string[],
): string[] {
  let anchorIdx = -1;
  let minSearchWidth = Number.POSITIVE_INFINITY;
  for (let j = 0; j < searchLines.length; j++) {
    const sLine = searchLines[j]!;
    if (sLine.trim().length === 0) continue;
    const lead = leadingWhitespace(sLine);
    const w = indentVisualWidth(lead, 2);
    if (w < minSearchWidth) {
      minSearchWidth = w;
      anchorIdx = j;
    }
  }
  if (anchorIdx === -1) {
    return [...replaceLines];
  }

  const searchAnchorLead = leadingWhitespace(searchLines[anchorIdx]!);
  const actualAnchorLead = leadingWhitespace(actualLines[anchorIdx]!);

  // Detect tab vs space preference from the actual matched block.
  let actualTabLines = 0;
  let actualSpaceLines = 0;
  for (const aLine of actualLines) {
    if (aLine.trim().length === 0) continue;
    const lead = leadingWhitespace(aLine);
    if (lead.includes("\t")) actualTabLines += 1;
    else if (lead.includes(" ")) actualSpaceLines += 1;
  }
  const actualUsesTabs = actualTabLines > 0 && actualSpaceLines === 0;

  // Estimate per-level indent widths from positive deltas inside the matched block.
  const searchDeltas: number[] = [];
  const actualDeltas: number[] = [];
  const searchAnchorCols = indentVisualWidth(searchAnchorLead, 2);
  const actualAnchorCols = indentVisualWidth(actualAnchorLead, 2);
  for (let j = 0; j < searchLines.length; j++) {
    const sLine = searchLines[j]!;
    if (sLine.trim().length === 0) continue;
    const sd = indentVisualWidth(leadingWhitespace(sLine), 2) - searchAnchorCols;
    const ad = indentVisualWidth(leadingWhitespace(actualLines[j]!), 2) - actualAnchorCols;
    if (sd > 0) searchDeltas.push(sd);
    if (ad > 0) actualDeltas.push(ad);
  }
  const searchUnit = searchDeltas.length > 0 ? Math.min(...searchDeltas) : 0;
  const actualUnit = actualDeltas.length > 0 ? Math.min(...actualDeltas) : 0;
  // When `searchLines` has no internal indent steps (e.g. single-line search),
  // infer the model's space indent unit from `replaceLines`'s own positive
  // deltas or from `searchAnchorLead` before falling back to 2.
  const replaceDeltas: number[] = [];
  for (const rLine of replaceLines) {
    if (rLine.trim().length === 0) continue;
    const rd = indentVisualWidth(leadingWhitespace(rLine), 2) - searchAnchorCols;
    if (rd > 0) replaceDeltas.push(rd);
  }
  const replaceUnit = replaceDeltas.length > 0 ? Math.min(...replaceDeltas) : 0;
  const inferredSearchUnit =
    searchUnit > 0
      ? searchUnit
      : replaceUnit > 0
        ? replaceUnit
        : searchAnchorLead.length > 0 && !searchAnchorLead.includes("\t")
          ? searchAnchorLead.length
          : 2;
  const tabWidth = actualUnit > 0 ? actualUnit : inferredSearchUnit;

  return replaceLines.map((rLine) => {
    if (rLine.trim().length === 0) return "";
    const rLead = leadingWhitespace(rLine);
    const rBody = rLine.slice(rLead.length);

    if (rLead.startsWith(searchAnchorLead)) {
      const extraLead = rLead.slice(searchAnchorLead.length);
      if (extraLead.length === 0) {
        return `${actualAnchorLead}${rBody}`;
      }
      if (actualUsesTabs) {
        if (extraLead.includes("\t") && !extraLead.includes(" ")) {
          return `${actualAnchorLead}${extraLead}${rBody}`;
        }
        const levels = Math.max(
          1,
          Math.round(indentVisualWidth(extraLead, inferredSearchUnit) / inferredSearchUnit),
        );
        return `${actualAnchorLead}${"\t".repeat(levels)}${rBody}`;
      }
      if (extraLead.includes("\t")) {
        const spaceUnit = actualUnit > 0 ? actualUnit : 2;
        const converted = extraLead.replace(/\t/g, " ".repeat(spaceUnit));
        return `${actualAnchorLead}${converted}${rBody}`;
      }
      if (searchUnit > 0 && actualUnit > 0 && searchUnit !== actualUnit) {
        const levels = Math.max(1, Math.round(extraLead.length / searchUnit));
        return `${actualAnchorLead}${" ".repeat(levels * actualUnit)}${rBody}`;
      }
      return `${actualAnchorLead}${extraLead}${rBody}`;
    }

    const deltaCols =
      indentVisualWidth(rLead, tabWidth) -
      indentVisualWidth(searchAnchorLead, tabWidth);
    if (deltaCols < 0) {
      const adjustedLead = dedentWhitespace(
        actualAnchorLead,
        -deltaCols,
        tabWidth,
      );
      return `${adjustedLead}${rBody}`;
    }
    if (deltaCols === 0) {
      return `${actualAnchorLead}${rBody}`;
    }
    if (actualUsesTabs) {
      const levels = Math.max(1, Math.round(deltaCols / inferredSearchUnit));
      return `${actualAnchorLead}${"\t".repeat(levels)}${rBody}`;
    }
    return `${actualAnchorLead}${" ".repeat(deltaCols)}${rBody}`;
  });
}

/**
 * Strict leading/trailing indentation-insensitive line matcher.
 * Compares each line by `line.trim()` ONLY (internal whitespace inside code or
 * string literals is never collapsed), rejects all-blank searches and ambiguous
 * multi-matches (returning exact 1-based line numbers), and re-indents the
 * replacement block to match the real file's indentation.
 */
function replaceByIndentNormalizedLines(
  content: string,
  search: string,
  replace: string,
  replaceAll: boolean,
): {
  count: number;
  updated: string | null;
  matchLines: number[];
  matchedRanges: Array<[number, number]>;
} {
  const { searchLines, replaceLines, deleteLines } = normalizeLineBlockPair(
    search,
    replace,
  );
  // Never match an all-blank search block by indentation.
  if (!searchLines.some((line) => line.trim().length > 0)) {
    return { count: 0, updated: null, matchLines: [], matchedRanges: [] };
  }

  const contentLines = content.split("\n");
  const searchTrimmed = searchLines.map((line) => line.trim());
  const matches: number[] = [];

  for (let i = 0; i + searchTrimmed.length <= contentLines.length; i++) {
    let ok = true;
    for (let j = 0; j < searchTrimmed.length; j++) {
      if (contentLines[i + j]!.trim() !== searchTrimmed[j]) {
        ok = false;
        break;
      }
    }
    if (ok) {
      matches.push(i);
      if (replaceAll) {
        i += searchTrimmed.length - 1;
      }
    }
  }

  const matchLines = matches.slice(0, 8).map((idx) => idx + 1);
  if (matches.length === 0) {
    return { count: 0, updated: null, matchLines: [], matchedRanges: [] };
  }
  if (!replaceAll && matches.length > 1) {
    return { count: matches.length, updated: null, matchLines, matchedRanges: [] };
  }

  const out = [...contentLines];
  const toApply = replaceAll ? matches : [matches[0]!];
  const matchedRanges: Array<[number, number]> = toApply.map((idx) => [
    idx + 1,
    idx + searchTrimmed.length,
  ]);
  for (let k = toApply.length - 1; k >= 0; k--) {
    const startIdx = toApply[k]!;
    if (deleteLines) {
      out.splice(startIdx, searchTrimmed.length);
    } else {
      const actualSlice = contentLines.slice(
        startIdx,
        startIdx + searchTrimmed.length,
      );
      const adjustedReplace = reindentReplacementLines(
        actualSlice,
        searchLines,
        replaceLines,
      );
      out.splice(startIdx, searchTrimmed.length, ...adjustedReplace);
    }
  }
  return { count: matches.length, updated: out.join("\n"), matchLines, matchedRanges };
}

function bigrams(text: string): Map<string, number> {
  const normalized = text.trim().toLowerCase();
  const map = new Map<string, number>();
  for (let i = 0; i < normalized.length - 1; i++) {
    const gram = normalized.slice(i, i + 2);
    map.set(gram, (map.get(gram) ?? 0) + 1);
  }
  return map;
}

/**
 * Returns the 1-indexed line numbers where `needle` starts, capped at `maxLines`.
 * Used to tell the model exactly where an ambiguous match landed.
 */
export function findMatchLineNumbers(
  content: string,
  needle: string,
  maxLines = 8,
): number[] {
  const result: number[] = [];
  if (!needle) return result;

  let pos = 0;
  let scanned = 0;
  let line = 1;
  for (;;) {
    const found = content.indexOf(needle, pos);
    if (found === -1) break;
    for (let i = scanned; i < found; i++) {
      if (content.charCodeAt(i) === 10) line += 1;
    }
    result.push(line);
    if (result.length >= maxLines) break;
    pos = found + needle.length;
    scanned = found;
  }
  return result;
}

/** Collapses all runs of whitespace and trims, for indent-insensitive comparison. */
function normalizeLine(line: string): string {
  return line.trim().replace(/\s+/g, " ");
}

/** Dice similarity of the bigrams of two lines (0..1). */
function lineSimilarity(a: string, b: string): number {
  const na = normalizeLine(a).toLowerCase();
  const nb = normalizeLine(b).toLowerCase();
  if (na === nb) return 1;
  if (!na || !nb) return 0;
  const ma = bigrams(na);
  const mb = bigrams(nb);
  if (ma.size === 0 || mb.size === 0) {
    return na.includes(nb) || nb.includes(na) ? 0.5 : 0;
  }
  let shared = 0;
  for (const [gram, count] of ma) {
    shared += Math.min(count, mb.get(gram) ?? 0);
  }
  const total = ma.size + mb.size;
  return total > 0 ? (2 * shared) / total : 0;
}

/** Renders `contentLines[startIdx..endIdx]` as `L<n>: text`, capped at maxChars. */
function formatLineNumberedSnippet(
  contentLines: string[],
  startIdx: number,
  endIdx: number,
  maxChars: number,
): string {
  const start = Math.max(0, startIdx);
  const end = Math.min(contentLines.length - 1, endIdx);
  const lines: string[] = [];
  for (let i = start; i <= end; i++) {
    lines.push(`L${i + 1}: ${contentLines[i]}`);
  }
  let text = lines.join("\n");
  if (text.length > maxChars) {
    text = `${text.slice(0, Math.max(0, maxChars - 1))}…`;
  }
  return text;
}

/**
 * Work bounds for `findNearestMatchSnippet` so a failed edit against a huge
 * file never stalls the event loop inside this best-effort hint builder.
 */
const SNIPPET_MAX_CONTENT_LINES = 4_000;
const SNIPPET_MAX_NEEDLE_LINES = 40;
const SNIPPET_MAX_LINE_CHARS = 400;

/** Truncates a line for comparison so per-line work stays O(400). */
function snippetLine(line: string): string {
  return line.length > SNIPPET_MAX_LINE_CHARS
    ? line.slice(0, SNIPPET_MAX_LINE_CHARS)
    : line;
}

/**
 * When an exact search fails, finds the most similar region of the real file and
 * returns a line-numbered snippet the model can copy verbatim.
 *
 * Strategy: (1) whitespace/indent-only matches are reported immediately with a
 * hint, (2) otherwise a sliding window is scored by line bigram similarity
 * (>= 0.4) or by inclusion of the most characteristic line.
 *
 * Bounded: at most the first `SNIPPET_MAX_CONTENT_LINES` content lines are
 * inspected, at most `SNIPPET_MAX_NEEDLE_LINES` needle lines participate, and
 * every compared line is capped at `SNIPPET_MAX_LINE_CHARS` characters. Line
 * numbers in the returned snippet always refer to the real file.
 */
export function findNearestMatchSnippet(
  content: string,
  needle: string,
  opts: { contextLines?: number; maxChars?: number } = {},
): string | null {
  const contextLines = opts.contextLines ?? 2;
  const maxChars = opts.maxChars ?? 1200;

  if (!needle.trim()) return null;
  const normalizedContent = content.replace(/\r\n/g, "\n");
  if (normalizedContent.trim().length === 0) return null;
  const contentLines = normalizedContent.split("\n");
  // Only the first SNIPPET_MAX_CONTENT_LINES lines are ever inspected; the
  // snippet still prints true (1-based) line numbers from the full array.
  const scanLimit = Math.min(contentLines.length, SNIPPET_MAX_CONTENT_LINES);

  const needleLines = needle
    .replace(/\r\n/g, "\n")
    .split("\n")
    .slice(0, SNIPPET_MAX_NEEDLE_LINES);
  const needleNorm = needleLines.map((l) => normalizeLine(snippetLine(l)));
  while (needleNorm.length > 0 && needleNorm[0] === "") needleNorm.shift();
  while (needleNorm.length > 0 && needleNorm[needleNorm.length - 1] === "") {
    needleNorm.pop();
  }

  // (1) Whitespace / indentation-only mismatch.
  if (needleNorm.length > 0) {
    for (let i = 0; i + needleNorm.length <= scanLimit; i++) {
      let ok = true;
      for (let j = 0; j < needleNorm.length; j++) {
        if (
          normalizeLine(snippetLine(contentLines[i + j] ?? "")) !== needleNorm[j]
        ) {
          ok = false;
          break;
        }
      }
      if (ok) {
        const start = Math.max(0, i - contextLines);
        const end = Math.min(
          contentLines.length - 1,
          i + needleNorm.length - 1 + contextLines,
        );
        const snippet = formatLineNumberedSnippet(
          contentLines,
          start,
          end,
          maxChars,
        );
        return `ヒント: 空白・インデントの差異のみ見つかりました\n${snippet}`;
      }
    }
  }

  // (2) Partial match / token similarity over a sliding window.
  const significant: Array<{ idx: number; text: string }> = [];
  needleLines.forEach((text, idx) => {
    if (text.trim().length > 0) significant.push({ idx, text: snippetLine(text) });
  });
  if (significant.length === 0) return null;

  const windowLen = needleLines.length;
  let bestScore = 0;
  let bestStart = -1;
  for (let i = 0; i < scanLimit; i++) {
    let sum = 0;
    let counted = 0;
    for (const sig of significant) {
      const ci = i + sig.idx;
      if (ci >= scanLimit) continue;
      sum += lineSimilarity(snippetLine(contentLines[ci]!), sig.text);
      counted += 1;
    }
    if (counted === 0) continue;
    const score = sum / significant.length;
    if (score > bestScore) {
      bestScore = score;
      bestStart = i;
    }
  }

  // Characteristic line inclusion (a strong signal even if a whole-window
  // score is diluted by surrounding changes).
  const characteristic = significant.reduce((a, b) =>
    b.text.trim().length > a.text.trim().length ? b : a,
  );
  const charNorm = normalizeLine(characteristic.text).toLowerCase();
  let inclusionStart = -1;
  if (charNorm.length >= 4) {
    for (let i = 0; i < scanLimit; i++) {
      const cn = normalizeLine(snippetLine(contentLines[i]!)).toLowerCase();
      if (cn.length < 4) continue;
      if (cn.includes(charNorm) || charNorm.includes(cn)) {
        inclusionStart = i - characteristic.idx;
        break;
      }
    }
  }

  let anchor: number;
  if (bestScore >= 0.4 && bestStart >= 0) {
    anchor = bestStart;
  } else if (inclusionStart >= 0) {
    anchor = inclusionStart;
  } else {
    return null;
  }

  const start = Math.max(0, anchor - contextLines);
  const end = Math.min(
    contentLines.length - 1,
    Math.max(anchor, 0) + windowLen - 1 + contextLines,
  );
  return formatLineNumberedSnippet(contentLines, start, end, maxChars);
}

/** Returns a few nearby lines similar to the (missing) search text. */
export function similarLineHints(
  content: string,
  search: string,
  maxHints = 3,
): string[] {
  const firstLine = search.split("\n").find((l) => l.trim().length > 0) ?? "";
  const a = bigrams(firstLine);
  if (a.size === 0) return [];

  const scored: Array<{ line: number; text: string; score: number }> = [];
  const contentLines = content.split("\n");
  contentLines.forEach((text, idx) => {
    const b = bigrams(text);
    if (b.size === 0) return;
    let shared = 0;
    for (const [gram, count] of a) {
      shared += Math.min(count, b.get(gram) ?? 0);
    }
    const total = a.size + b.size;
    const score = total > 0 ? (2 * shared) / total : 0;
    if (score >= 0.3) scored.push({ line: idx + 1, text, score });
  });

  scored.sort((x, y) => y.score - x.score);
  return scored
    .slice(0, maxHints)
    .map((h) => `${h.line} | ${h.text.trim()}`);
}

/**
 * Applies a single search/replace to `content` (already normalized to LF).
 * Match tiers:
 *   1. Exact substring match
 *   2. Trailing-whitespace-insensitive line match (`trimmedFallback`)
 *   3. Unique leading/trailing-indentation-insensitive line match (`indentFallback`)
 *      with automatic re-indentation to match the real file
 * Ambiguous multi-matches at any tier are rejected unless `replaceAll` is true.
 */
export function applySearchReplace(
  content: string,
  search: string,
  replace: string,
  replaceAll: boolean,
): SearchReplaceResult {
  const exactCount = countOccurrences(content, search);
  if (exactCount > 0) {
    if (exactCount > 1 && !replaceAll) {
      return {
        ok: false,
        error: `search text matched ${exactCount} locations. 複数箇所に一致したため、前後の文脈行を含めて一意に指定してください（または replace_all: true）。`,
        hints: [],
        failureReason: "ambiguous",
        matchLines: findMatchLineNumbers(content, search),
      };
    }
    const updated = replaceAll
      ? content.split(search).join(replace)
      : content.replace(search, () => replace);
    return { ok: true, updated, replaced: replaceAll ? exactCount : 1 };
  }

  const trimmed = replaceByTrimmedLines(content, search, replace, replaceAll);
  if (trimmed.count > 0) {
    if (trimmed.count > 1 && !replaceAll) {
      return {
        ok: false,
        error: `search text matched ${trimmed.count} locations. 複数箇所に一致したため、前後の文脈行を含めて一意に指定してください（または replace_all: true）。`,
        hints: [],
        failureReason: "ambiguous",
        matchLines: trimmed.matchLines,
      };
    }
    return {
      ok: true,
      updated: trimmed.updated!,
      replaced: replaceAll ? trimmed.count : 1,
      trimmedFallback: true,
      matchedRanges: trimmed.matchedRanges,
    };
  }

  const indented = replaceByIndentNormalizedLines(
    content,
    search,
    replace,
    replaceAll,
  );
  if (indented.count > 0) {
    if (indented.count > 1 && !replaceAll) {
      return {
        ok: false,
        error: `search text matched ${indented.count} locations (indentation-normalized). 複数箇所に一致したため、前後の文脈行を含めて一意に指定してください（または replace_all: true）。`,
        hints: [],
        failureReason: "ambiguous",
        matchLines: indented.matchLines,
      };
    }
    return {
      ok: true,
      updated: indented.updated!,
      replaced: replaceAll ? indented.count : 1,
      indentFallback: true,
      matchedRanges: indented.matchedRanges,
    };
  }

  return {
    ok: false,
    error: "search text not found. read_file で現在の内容を確認してください。",
    hints: similarLineHints(content, search),
    failureReason: "not_found",
  };
}
