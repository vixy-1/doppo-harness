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
  const normalized = raw
    .trim()
    .replace(/\\/g, "/")
    .replace(/^(?:\.\/)+/, "")
    .replace(/\/{2,}/g, "/")
    .replace(/\/+$/, "");
  return normalized.length > 0 ? normalized : null;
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

  if (toolName === "apply_patch") {
    if (typeof obj.patch !== "string") return null;
    const paths = new Set<string>();
    for (const line of obj.patch.split(/\r?\n/)) {
      const patchMatch = /^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+)$/.exec(line);
      if (patchMatch?.[1]) {
        const normalized = normalizeTargetPath(patchMatch[1]);
        if (normalized) paths.add(normalized);
        continue;
      }
      const unifiedMatch = /^\+\+\+\s+(?:b\/)?(.+)$/.exec(line);
      if (unifiedMatch?.[1] && unifiedMatch[1].trim() !== "/dev/null") {
        const normalized = normalizeTargetPath(unifiedMatch[1]);
        if (normalized) paths.add(normalized);
      }
    }
    if (paths.size === 0) return null;
    return `edit_target::${[...paths].sort().join(",")}`;
  }

  if (typeof obj.path !== "string") return null;
  const normalized = normalizeTargetPath(obj.path);
  return normalized ? `edit_target::${normalized}` : null;
}

/**
 * Stops the agent loop when the exact same tool + arguments fail consecutively,
 * or when repeated edit attempts fail against the same file target even if
 * search text / line numbers drift or read-only inspection calls interleave.
 */
export class CircuitBreaker {
  private lastKey: string | null = null;
  private lastToolName: string | null = null;
  private consecutiveCount = 0;
  private lastTargetKey: string | null = null;
  private targetConsecutiveCount = 0;

  constructor(private readonly maxConsecutiveErrors = 3) {}

  private buildKey(toolName: string, args: unknown): string {
    return `${toolName}::${canonicalizeArgs(args)}`;
  }

  check(toolName: string, args: unknown): CircuitCheckResult {
    const exactKey = this.buildKey(toolName, args);
    const exactCount = this.lastKey === exactKey ? this.consecutiveCount : 0;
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
   * Read-only / session-metadata tool successes only clear failures from other
   * non-progress tools, preventing `[read_file(ok) -> edit_file(fail)]` or
   * `[bash(fail) -> read_file(ok)]` loops from resetting the breaker.
   */
  recordSuccess(toolName: string, _args: unknown): void {
    if (NON_PROGRESS_TOOLS.has(toolName)) {
      if (this.lastToolName !== null && NON_PROGRESS_TOOLS.has(this.lastToolName)) {
        this.consecutiveCount = 0;
        this.lastKey = null;
        this.lastToolName = null;
      }
      return;
    }
    this.consecutiveCount = 0;
    this.lastKey = null;
    this.lastToolName = null;
    this.targetConsecutiveCount = 0;
    this.lastTargetKey = null;
  }

  /** Current internal state, so callers can mirror it exactly in the UI. */
  getState(): { tripped: boolean; count: number; key: string | null } {
    if (
      this.lastTargetKey !== null &&
      this.targetConsecutiveCount > this.consecutiveCount
    ) {
      return {
        tripped: this.targetConsecutiveCount >= this.maxConsecutiveErrors,
        count: this.targetConsecutiveCount,
        key: this.lastTargetKey,
      };
    }
    return {
      tripped: this.consecutiveCount >= this.maxConsecutiveErrors,
      count: this.consecutiveCount,
      key: this.lastKey,
    };
  }

  recordError(toolName: string, args: unknown): CircuitCheckResult {
    const exactKey = this.buildKey(toolName, args);
    if (this.lastKey === exactKey) {
      this.consecutiveCount += 1;
    } else {
      this.lastKey = exactKey;
      this.lastToolName = toolName;
      this.consecutiveCount = 1;
    }

    const targetKey = extractEditTargetKey(toolName, args);
    if (targetKey !== null) {
      if (this.lastTargetKey === targetKey) {
        this.targetConsecutiveCount += 1;
      } else {
        this.lastTargetKey = targetKey;
        this.targetConsecutiveCount = 1;
      }
    } else if (!NON_PROGRESS_TOOLS.has(toolName)) {
      this.lastTargetKey = null;
      this.targetConsecutiveCount = 0;
    }

    if (
      targetKey !== null &&
      this.targetConsecutiveCount > this.consecutiveCount
    ) {
      return {
        tripped: this.targetConsecutiveCount >= this.maxConsecutiveErrors,
        count: this.targetConsecutiveCount,
        key: targetKey,
      };
    }
    return {
      tripped: this.consecutiveCount >= this.maxConsecutiveErrors,
      count: this.consecutiveCount,
      key: exactKey,
    };
  }

  reset(): void {
    this.lastKey = null;
    this.lastToolName = null;
    this.consecutiveCount = 0;
    this.lastTargetKey = null;
    this.targetConsecutiveCount = 0;
  }
}
