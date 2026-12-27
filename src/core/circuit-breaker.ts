import path from "node:path";

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortValue);
  }
  if (value !== null && typeof value === "object") {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      sorted[key] = sortValue((value as Record<string, unknown>)[key]);
    }
    return sorted;
  }
  return value;
}

/**
 * Produces a deterministic JSON string regardless of object key insertion order.
 */
export function canonicalizeArgs(args: unknown): string {
  if (typeof args === "string") {
    try {
      const parsed = JSON.parse(args) as unknown;
      return JSON.stringify(sortValue(parsed));
    } catch {
      return args;
    }
  }
  return JSON.stringify(sortValue(args ?? null));
}

export interface CircuitCheckResult {
  tripped: boolean;
  count: number;
  key: string;
}

/**
 * Read-only inspection and session-metadata tools whose success does not prove
 * progress on a failing workspace mutation or shell execution. Interleaving
 * these calls between identical failing edits/commands must not reset the
 * active failure streak.
 */
const NON_PROGRESS_TOOLS = new Set<string>([
  "read_file",
  "read_files",
  "read_image",
  "read_url",
  "find_files",
  "grep_search",
  "file_outline",
  "go_to_definition",
  "find_references",
  "find_symbol",
  "references_of",
  "outline_file",
  "list_dir",
  "repo_overview",
  "read_memory",
  "search_memory",
  "read_skill",
  "read_process_output",
  "search_mcp_tools",
  "update_scratchpad",
  "update_goal_state",
  "write_memory",
]);

const EDIT_TARGET_TOOLS = new Set<string>([
  "edit_file",
  "edit_range",
  "write_file",
  "apply_patch",
]);

function normalizeTargetPath(raw: string): string | null {
  const slashNormalized = raw.trim().replace(/\\/g, "/").replace(/\/{2,}/g, "/");
  if (slashNormalized.length === 0) return null;
  const posixNormalized = path.posix.normalize(slashNormalized);
  const cleaned = posixNormalized.replace(/^(?:\.\/)+/, "").replace(/\/+$/, "");
  if (cleaned.length === 0 || cleaned === ".") return null;
  return cleaned;
}

function parseArgsObject(args: unknown): Record<string, unknown> | null {
  if (typeof args === "string") {
    const trimmed = args.trim();
    if (!trimmed.startsWith("{")) return null;
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (parsed !== null && typeof parsed === "object" && !Array.isArray(parsed)) {
        return parsed as Record<string, unknown>;
      }
      return null;
    } catch {
      return null;
    }
  }
  if (args !== null && typeof args === "object" && !Array.isArray(args)) {
    return args as Record<string, unknown>;
  }
  return null;
}

function extractEditTargetKey(toolName: string, args: unknown): string | null {
  if (!EDIT_TARGET_TOOLS.has(toolName)) return null;
  const obj = parseArgsObject(args);
  if (!obj) return null;

  const paths = new Set<string>();
  const topLevelPath =
    typeof obj.path === "string" ? normalizeTargetPath(obj.path) : null;

  if (Array.isArray(obj.edits)) {
    for (const entry of obj.edits) {
      if (entry !== null && typeof entry === "object" && !Array.isArray(entry)) {
        const entryPath = (entry as Record<string, unknown>).path;
        if (typeof entryPath === "string") {
          const normalized = normalizeTargetPath(entryPath);
          if (normalized) paths.add(normalized);
          continue;
        }
      }
      if (topLevelPath) {
        paths.add(topLevelPath);
      }
    }
  }

  if (paths.size === 0 && topLevelPath) {
    paths.add(topLevelPath);
  }

  if (paths.size === 0) return null;
  return `edit_target::${[...paths].sort().join(",")}`;
}

/**
 * Stops the agent loop when the exact same tool + arguments fail consecutively,
 * or when repeated edit attempts fail against the same file target even if
 * search text / line numbers drift or read-only inspection calls interleave.
 */
export class CircuitBreaker {
  private lastProgressKey: string | null = null;
  private progressCount = 0;
  private lastNonProgressKey: string | null = null;
  private nonProgressCount = 0;
  private lastTargetKey: string | null = null;
  private targetConsecutiveCount = 0;

  constructor(private readonly maxConsecutiveErrors = 3) {}

  private buildKey(toolName: string, args: unknown): string {
    return `${toolName}::${canonicalizeArgs(args)}`;
  }

  check(toolName: string, args: unknown): CircuitCheckResult {
    const exactKey = this.buildKey(toolName, args);
    const isNonProgress = NON_PROGRESS_TOOLS.has(toolName);
    const exactCount = isNonProgress
      ? this.lastNonProgressKey === exactKey
        ? this.nonProgressCount
        : 0
      : this.lastProgressKey === exactKey
        ? this.progressCount
        : 0;

    const targetKey = extractEditTargetKey(toolName, args);
    const targetCount =
      targetKey !== null && this.lastTargetKey === targetKey
        ? this.targetConsecutiveCount
        : 0;
    if (targetKey !== null && targetCount > exactCount) {
      return {
        tripped: targetCount >= this.maxConsecutiveErrors,
        count: targetCount,
        key: targetKey,
      };
    }
    return {
      tripped: exactCount >= this.maxConsecutiveErrors,
      count: exactCount,
      key: exactKey,
    };
  }

  /**
   * Resets failure streaks on genuine workspace/execution progress.
   * Read-only / session-metadata tool successes only clear non-progress
   * failure streaks, preventing `[read_file(ok) -> edit_file(fail)]` or
   * `[bash(fail) -> read_file(ok)]` loops from resetting active mutating
   * or execution failure streaks.
   */
  recordSuccess(toolName: string, _args: unknown): void {
    this.nonProgressCount = 0;
    this.lastNonProgressKey = null;
    if (NON_PROGRESS_TOOLS.has(toolName)) {
      return;
    }
    this.progressCount = 0;
    this.lastProgressKey = null;
    this.targetConsecutiveCount = 0;
    this.lastTargetKey = null;
  }

  /** Current internal state, so callers can mirror it exactly in the UI. */
  getState(): { tripped: boolean; count: number; key: string | null } {
    const candidates: Array<{ count: number; key: string | null }> = [
      { count: this.targetConsecutiveCount, key: this.lastTargetKey },
      { count: this.progressCount, key: this.lastProgressKey },
      { count: this.nonProgressCount, key: this.lastNonProgressKey },
    ];
    let best = { count: 0, key: null as string | null };
    for (const c of candidates) {
      if (c.key !== null && c.count > best.count) {
        best = c;
      }
    }
    return {
      tripped: best.count >= this.maxConsecutiveErrors,
      count: best.count,
      key: best.key,
    };
  }

  recordError(toolName: string, args: unknown): CircuitCheckResult {
    const exactKey = this.buildKey(toolName, args);

    if (NON_PROGRESS_TOOLS.has(toolName)) {
      if (this.lastNonProgressKey === exactKey) {
        this.nonProgressCount += 1;
      } else {
        this.lastNonProgressKey = exactKey;
        this.nonProgressCount = 1;
      }
      return {
        tripped: this.nonProgressCount >= this.maxConsecutiveErrors,
        count: this.nonProgressCount,
        key: exactKey,
      };
    }

    if (this.lastProgressKey === exactKey) {
      this.progressCount += 1;
    } else {
      this.lastProgressKey = exactKey;
      this.progressCount = 1;
    }

    const targetKey = extractEditTargetKey(toolName, args);
    if (targetKey !== null) {
      if (this.lastTargetKey === targetKey) {
        this.targetConsecutiveCount += 1;
      } else {
        this.lastTargetKey = targetKey;
        this.targetConsecutiveCount = 1;
      }
    } else if (toolName !== "parse_error") {
      this.lastTargetKey = null;
      this.targetConsecutiveCount = 0;
    }

    if (
      targetKey !== null &&
      this.targetConsecutiveCount > this.progressCount
    ) {
      return {
        tripped: this.targetConsecutiveCount >= this.maxConsecutiveErrors,
        count: this.targetConsecutiveCount,
        key: targetKey,
      };
    }
    return {
      tripped: this.progressCount >= this.maxConsecutiveErrors,
      count: this.progressCount,
      key: exactKey,
    };
  }

  reset(): void {
    this.lastProgressKey = null;
    this.progressCount = 0;
    this.lastNonProgressKey = null;
    this.nonProgressCount = 0;
    this.lastTargetKey = null;
    this.targetConsecutiveCount = 0;
  }
}
