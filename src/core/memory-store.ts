import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { normalizeFsPath } from "../tools/safety/path-utils.js";

/**
 * Two-tier persistent memory ("MEMORY" system), stored OUTSIDE any workspace
 * under `<memoryDir>` so the user's source tree is never polluted and memory
 * survives thread boundaries:
 *
 * - Project main:  `<memoryDir>/<project-key>.md`
 * - Project topic: `<memoryDir>/<project-key>/<topic>.md`
 * - Global main:   `<memoryDir>/_global.md`
 * - Global topic:  `<memoryDir>/_global/<topic>.md`
 *
 * The full body is deliberately kept out of the static system prefix: the
 * session only mirrors a short summary / index into the tail-injected dynamic
 * context, and the agent pulls details via `read_memory` / `search_memory`.
 */
export const MEMORY_MAX_CHARS = 12000;
export const MEMORY_INLINE_LIMIT = 1600;
export const GLOBAL_MEMORY_INLINE_LIMIT = 1000;
export const GLOBAL_MEMORY_KEY = "_global";
const MAX_HEADING_LINES = 30;
const MAX_TOPIC_NAME_LEN = 48;

export type MemoryScope = "project" | "global";

export type MemoryTag =
  | "user"
  | "feedback"
  | "gotcha"
  | "command"
  | "decision"
  | "architecture"
  | "rubric";

export const MEMORY_TAGS: readonly MemoryTag[] = [
  "user",
  "feedback",
  "gotcha",
  "command",
  "decision",
  "architecture",
  "rubric",
] as const;

export type MemoryWriteResult =
  | { ok: true; content: string; skippedDuplicate?: boolean }
  | { ok: false; error: string };

export interface MemoryApplyArgs {
  mode?: "append" | "replace";
  section?: string;
  content: string;
  tag?: MemoryTag;
  /** When true on append, skips lines already present in the target section/doc. */
  dedupe?: boolean;
  /** When true with a section name, removes that section cleanly. */
  delete?: boolean;
  /** When true, prefixes appended entries with `(YYYY-MM-DD)`. */
  stampDate?: boolean;
}

export interface MemoryTopicInfo {
  topic: string;
  chars: number;
  lines: number;
  updatedAt: string;
}

export interface MemorySectionResult {
  heading: string;
  startLine: number;
  endLine: number;
  body: string;
}

export interface MemorySearchHit {
  scope: MemoryScope;
  topic?: string;
  section: string;
  line: number;
  score: number;
  snippet: string;
}

const WINDOWS_RESERVED_KEY = /^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;

function isHeading(line: string): boolean {
  return /^#{1,6}\s+\S/.test(line.trim());
}

/**
 * Tracks CommonMark fenced code blocks (backtick or tilde runs of >= 3 chars)
 * so `#` comments inside code examples are never mistaken for markdown headings.
 */
function updateFenceState(
  line: string,
  activeFence: { char: string; length: number } | null,
): { char: string; length: number } | null {
  const match = /^\s{0,3}(`{3,}|~{3,})(.*)$/.exec(line);
  if (!match) return activeFence;
  const run = match[1]!;
  const ch = run[0]!;
  const rest = match[2] ?? "";
  if (!activeFence) {
    // Info strings for backtick fences cannot contain backticks.
    if (ch === "`" && rest.includes("`")) return null;
    return { char: ch, length: run.length };
  }
  if (ch === activeFence.char && run.length >= activeFence.length && rest.trim() === "") {
    return null;
  }
  return activeFence;
}

/**
 * Canonical heading name for matching: strips the leading and optional closing
 * `#` runs (`## Build ##`), collapses internal whitespace, and lowercases.
 */
function headingName(line: string): string {
  return line
    .trim()
    .replace(/^#+\s*/, "")
    .replace(/\s+#+\s*$/, "")
    .replace(/\s+/g, " ")
    .toLowerCase();
}

/**
 * Collapses a caller-supplied section name to a single markdown heading name:
 * strips a leading `#` run and any embedded newlines so a section name can never
 * inject extra lines/headings into the memory file.
 */
function normalizeSectionName(raw: unknown): string {
  if (typeof raw !== "string") return "";
  return raw
    .trim()
    .replace(/^#+\s*/, "")
    .replace(/\s+#+\s*$/, "")
    .replace(/\s+/g, " ");
}

/**
 * Sanitizes a topic slug to a safe filename stem (`[a-z0-9_-]`, max 48 chars).
 * Returns empty string if no valid characters remain.
 */
export function normalizeTopicName(raw: unknown): string {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .trim()
    .toLowerCase()
    .replace(/\.md$/i, "")
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, MAX_TOPIC_NAME_LEN);
  if (!cleaned) return "";
  return WINDOWS_RESERVED_KEY.test(cleaned) ? `topic-${cleaned}` : cleaned;
}

/**
 * Matches a section body: from the section heading up to (excluding) the next
 * heading outside fenced code blocks.
 */
function findSectionRange(lines: string[], section: string): { start: number; end: number } | null {
  const target = headingName(section);
  if (!target) return null;
  let fence: { char: string; length: number } | null = null;
  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i]!;
    const nextFence = updateFenceState(rawLine, fence);
    if (nextFence !== fence) {
      fence = nextFence;
      continue;
    }
    if (fence) continue;
    const line = rawLine.trim();
    if (!isHeading(line)) continue;
    if (headingName(line) === target) {
      let end = lines.length;
      let innerFence: { char: string; length: number } | null = null;
      for (let j = i + 1; j < lines.length; j++) {
        const innerLine = lines[j]!;
        const nextInner = updateFenceState(innerLine, innerFence);
        if (nextInner !== innerFence) {
          innerFence = nextInner;
          continue;
        }
        if (innerFence) continue;
        if (isHeading(innerLine)) {
          end = j;
          break;
        }
      }
      return { start: i, end };
    }
  }
  return null;
}

function normalizeForDedup(line: string): string {
  return line
    .trim()
    .replace(/^[-*]\s+/, "")
    .replace(/^\[[a-z]+\]\s*/i, "")
    .replace(/\(\d{4}-\d{2}-\d{2}\)\s*$/g, "")
    .replace(/\s+/g, " ")
    .toLowerCase();
}

function formatTaggedLines(
  lines: string[],
  tag?: MemoryTag,
  stampDate?: boolean,
): string[] {
  if (!tag && !stampDate) return lines;
  const dateSuffix = stampDate ? ` (${new Date().toISOString().slice(0, 10)})` : "";
  const tagPrefix = tag ? `[${tag}] ` : "";
  return lines.map((line) => {
    const trimmed = line.trim();
    if (!trimmed) return line;
    const hasBullet = /^([-*])\s+/.exec(line);
    const body = hasBullet ? line.slice(hasBullet[0].length) : line;
    const alreadyTagged = /^\[[a-z]+\]\s+/i.test(body.trim());
    const alreadyDated = /\(\d{4}-\d{2}-\d{2}\)\s*$/.test(body.trim());
    const nextBody = `${alreadyTagged ? "" : tagPrefix}${body.trimEnd()}${alreadyDated ? "" : dateSuffix}`;
    return hasBullet ? `${hasBullet[1]} ${nextBody}` : nextBody;
  });
}

function tokenizeQuery(query: string): string[] {
  const raw = query.trim().toLowerCase();
  if (!raw) return [];
  const parts = raw
    .split(/[\s,、。・/\\|:;()[\]{}"'`]+/)
    .map((p) => p.trim())
    .filter((p) => p.length > 0);
  return Array.from(new Set(parts));
}

function searchDocument(
  content: string,
  query: string,
  terms: string[],
  scope: MemoryScope,
  topic?: string,
): MemorySearchHit[] {
  if (!content.trim() || terms.length === 0) return [];
  const lines = content.replace(/\r\n?/g, "\n").split("\n");
  const lowerQuery = query.trim().toLowerCase();
  const hits: MemorySearchHit[] = [];

  let currentSection = "(top)";
  let fence: { char: string; length: number } | null = null;
  const seenLines = new Set<number>();

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const nextFence = updateFenceState(line, fence);
    if (nextFence !== fence) {
      fence = nextFence;
    } else if (!fence && isHeading(line)) {
      currentSection = line.trim().replace(/^#+\s*/, "").replace(/\s+#+\s*$/, "");
    }

    const lowerLine = line.toLowerCase();
    const lowerSec = currentSection.toLowerCase();
    let score = 0;

    if (lowerLine.includes(lowerQuery)) score += 6;
    if (topic && topic.includes(lowerQuery)) score += 4;
    if (lowerSec.includes(lowerQuery)) score += 3;

    let matchedTerms = 0;
    for (const term of terms) {
      if (lowerLine.includes(term)) {
        score += 2;
        matchedTerms += 1;
      } else if (lowerSec.includes(term) || (topic && topic.includes(term))) {
        score += 1;
        matchedTerms += 1;
      }
    }

    if (matchedTerms === 0) continue;
    if (matchedTerms === terms.length && terms.length > 1) score += 3;
    if (!fence && isHeading(line)) score += 2;

    // Avoid overlapping snippet clutter from adjacent lines
    if (seenLines.has(i - 1) || seenLines.has(i)) continue;
    seenLines.add(i);

    const start = Math.max(0, i - 1);
    const end = Math.min(lines.length, i + 2);
    const snippet = lines
      .slice(start, end)
      .map((l) => l.trimEnd())
      .join("\n")
      .trim();

    if (!snippet) continue;
    hits.push({
      scope,
      ...(topic ? { topic } : {}),
      section: currentSection,
      line: i + 1,
      score,
      snippet,
    });
  }

  return hits;
}

export class ProjectMemoryStore {
  constructor(private readonly memoryDir: string) {}

  /** Stable file stem for a workspace path: readable base + path hash suffix. */
  projectKeyForPath(absPath: string): string {
    const normalized = normalizeFsPath(path.resolve(absPath));
    const base = path.basename(normalized).toLowerCase().replace(/[^a-z0-9_-]+/g, "-");
    const hash = crypto.createHash("sha1").update(normalized).digest("hex").slice(0, 8);
    // Cap the readable base (not the whole stem) so the hash suffix is never
    // truncated: 51 + 1 + 8 === 60.
    const stemBase = (base || "project").slice(0, 51);
    return `${stemBase}-${hash}`;
  }

  pathFor(key: string): string {
    const cleaned = key.replace(/[^a-z0-9_-]/gi, "") || "project";
    const safe = WINDOWS_RESERVED_KEY.test(cleaned) ? `project-${cleaned}` : cleaned;
    return path.join(this.memoryDir, `${safe}.md`);
  }

  /** Path for global user memory (`_global.md`). */
  globalPath(): string {
    return path.join(this.memoryDir, `${GLOBAL_MEMORY_KEY}.md`);
  }

  /** Directory storing topic memory files for a project or global scope. */
  topicsDirFor(pathOrKey: string, scope: MemoryScope = "project"): string {
    const key = scope === "global" ? GLOBAL_MEMORY_KEY : this.toKey(pathOrKey);
    return path.join(this.memoryDir, key);
  }

  /** File path for a specific topic under a project or global scope. */
  topicPathFor(
    pathOrKey: string,
    topic: string,
    scope: MemoryScope = "project",
  ): string | null {
    const slug = normalizeTopicName(topic);
    if (!slug) return null;
    return path.join(this.topicsDirFor(pathOrKey, scope), `${slug}.md`);
  }

  read(pathOrKey: string): string {
    const res = this.readStrict(pathOrKey);
    return res.ok ? res.content : "";
  }

  /**
   * Reads memory while distinguishing missing files (`ENOENT` -> empty string)
   * from real I/O errors so read-modify-write callers fail closed instead of
   * silently wiping existing memory.
   */
  readStrict(pathOrKey: string): MemoryWriteResult {
    return this.readFileStrict(this.pathFor(this.toKey(pathOrKey)));
  }

  readGlobal(): string {
    const res = this.readGlobalStrict();
    return res.ok ? res.content : "";
  }

  readGlobalStrict(): MemoryWriteResult {
    return this.readFileStrict(this.globalPath());
  }

  writeGlobal(content: string): MemoryWriteResult {
    return this.writeFileChecked(this.globalPath(), content);
  }

  readScoped(
    pathOrKey: string,
    opts: { scope?: MemoryScope; topic?: string } = {},
  ): string {
    const res = this.readScopedStrict(pathOrKey, opts);
    return res.ok ? res.content : "";
  }

  readScopedStrict(
    pathOrKey: string,
    opts: { scope?: MemoryScope; topic?: string } = {},
  ): MemoryWriteResult {
    const scope: MemoryScope = opts.scope === "global" ? "global" : "project";
    if (opts.topic && opts.topic.trim()) {
      const target = this.topicPathFor(pathOrKey, opts.topic, scope);
      if (!target) {
        return { ok: false, error: `ERROR: invalid topic name "${opts.topic}"` };
      }
      return this.readFileStrict(target);
    }
    return scope === "global" ? this.readGlobalStrict() : this.readStrict(pathOrKey);
  }

  writeScoped(
    pathOrKey: string,
    content: string,
    opts: { scope?: MemoryScope; topic?: string } = {},
  ): MemoryWriteResult {
    const scope: MemoryScope = opts.scope === "global" ? "global" : "project";
    if (opts.topic && opts.topic.trim()) {
      const target = this.topicPathFor(pathOrKey, opts.topic, scope);
      if (!target) {
        return { ok: false, error: `ERROR: invalid topic name "${opts.topic}"` };
      }
      return this.writeFileChecked(target, content);
    }
    return scope === "global"
      ? this.writeGlobal(content)
      : this.write(pathOrKey, content);
  }

  deleteTopic(
    pathOrKey: string,
    topic: string,
    scope: MemoryScope = "project",
  ): MemoryWriteResult {
    const target = this.topicPathFor(pathOrKey, topic, scope);
    if (!target) {
      return { ok: false, error: `ERROR: invalid topic name "${topic}"` };
    }
    try {
      fs.unlinkSync(target);
      return { ok: true, content: "" };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        return { ok: false, error: `ERROR: topic "${topic}" が見つかりません` };
      }
      return {
        ok: false,
        error: `ERROR: failed to delete topic: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  /** Lists all topic memory files for a project or global scope. */
  listTopics(pathOrKey: string, scope: MemoryScope = "project"): MemoryTopicInfo[] {
    const dir = this.topicsDirFor(pathOrKey, scope);
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code !== "ENOENT") {
        console.warn(
          `[doppo] failed to list memory topics in ${dir}: ${err instanceof Error ? err.message : String(err)}`,
        );
      }
      return [];
    }
    const topics: MemoryTopicInfo[] = [];
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith(".md") || entry.name.startsWith(".")) {
        continue;
      }
      const fullPath = path.join(dir, entry.name);
      try {
        const text = fs.readFileSync(fullPath, "utf8");
        const stat = fs.statSync(fullPath);
        const trimmed = text.trim();
        topics.push({
          topic: entry.name.slice(0, -3),
          chars: [...trimmed].length,
          lines: trimmed ? trimmed.split(/\r?\n/).length : 0,
          updatedAt: stat.mtime.toISOString(),
        });
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | null)?.code;
        if (code !== "ENOENT") {
          console.warn(
            `[doppo] failed to read memory topic ${fullPath}: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
      }
    }
    topics.sort((a, b) => a.topic.localeCompare(b.topic));
    return topics;
  }

  /** Extracts a single named section from a markdown memory document. */
  readSection(content: string, section: string): MemorySectionResult | null {
    const normalized = normalizeSectionName(section);
    if (!normalized || !content.trim()) return null;
    const lines = content.replace(/\r\n?/g, "\n").split("\n");
    const range = findSectionRange(lines, normalized);
    if (!range) return null;
    const slice = lines.slice(range.start, range.end);
    while (slice.length > 0 && slice[slice.length - 1] === "") slice.pop();
    return {
      heading: lines[range.start]!.trim(),
      startLine: range.start + 1,
      endLine: range.start + slice.length,
      body: slice.join("\n"),
    };
  }

  /** Removes a named section from a markdown memory document. */
  deleteSection(current: string, section: string): MemoryWriteResult {
    const normalized = normalizeSectionName(section);
    if (!normalized) {
      return { ok: false, error: "ERROR: 削除する section 名を指定してください" };
    }
    const lines = current === "" ? [] : current.replace(/\r\n?/g, "\n").split("\n");
    if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
    const range = findSectionRange(lines, normalized);
    if (!range) {
      return { ok: false, error: `ERROR: section「${normalized}」が見つかりません` };
    }
    const before = lines.slice(0, range.start);
    while (before.length > 0 && before[before.length - 1] === "") before.pop();
    const after = lines.slice(range.end);
    while (after.length > 0 && after[0] === "") after.shift();
    const next = before.length > 0 && after.length > 0 ? [...before, "", ...after] : [...before, ...after];
    return { ok: true, content: fromLines(next) };
  }

  /**
   * Cross-tier search across project main, project topics, global main, and
   * global topics. Ranked by exact phrase + term coverage + heading match.
   */
  search(
    pathOrKey: string,
    query: string,
    opts: { scope?: "all" | MemoryScope; limit?: number } = {},
  ): MemorySearchHit[] {
    const terms = tokenizeQuery(query);
    if (terms.length === 0) return [];
    const scope = opts.scope ?? "all";
    const limit = Math.max(1, Math.min(opts.limit ?? 10, 30));
    const allHits: MemorySearchHit[] = [];

    if (scope === "all" || scope === "project") {
      allHits.push(...searchDocument(this.read(pathOrKey), query, terms, "project"));
      for (const t of this.listTopics(pathOrKey, "project")) {
        const body = this.readScoped(pathOrKey, { scope: "project", topic: t.topic });
        allHits.push(...searchDocument(body, query, terms, "project", t.topic));
      }
    }

    if (scope === "all" || scope === "global") {
      allHits.push(...searchDocument(this.readGlobal(), query, terms, "global"));
      for (const t of this.listTopics(pathOrKey, "global")) {
        const body = this.readScoped(pathOrKey, { scope: "global", topic: t.topic });
        allHits.push(...searchDocument(body, query, terms, "global", t.topic));
      }
    }

    allHits.sort((a, b) => b.score - a.score || a.line - b.line);
    return allHits.slice(0, limit);
  }

  write(pathOrKey: string, content: string): MemoryWriteResult {
    return this.writeFileChecked(this.pathFor(this.toKey(pathOrKey)), content);
  }

  private readFileStrict(targetPath: string): MemoryWriteResult {
    try {
      return { ok: true, content: fs.readFileSync(targetPath, "utf8") };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        return { ok: true, content: "" };
      }
      return {
        ok: false,
        error: `ERROR: failed to read existing memory: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
  }

  private writeFileChecked(targetPath: string, content: string): MemoryWriteResult {
    const chars = [...content].length;
    if (chars > MEMORY_MAX_CHARS) {
      return {
        ok: false,
        error: `ERROR: memory exceeds the ${MEMORY_MAX_CHARS} char cap (${chars}). Trim it (drop stale sections) and retry.`,
      };
    }
    const parentDir = path.dirname(targetPath);
    const tmpPath = path.join(
      parentDir,
      `.${path.basename(targetPath)}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString("hex")}.tmp`,
    );
    try {
      fs.mkdirSync(parentDir, { recursive: true });
      fs.writeFileSync(tmpPath, content, "utf8");
      fs.renameSync(tmpPath, targetPath);
      return { ok: true, content };
    } catch (e) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup failure
      }
      return { ok: false, error: `ERROR: failed to write memory: ${String(e)}` };
    }
  }

  /** Accepts either a workspace path or an already-derived project key. */
  private toKey(pathOrKey: string): string {
    // Anything containing a separator, or starting with a dot segment, is a
    // filesystem path (e.g. `./proj`, `../proj`, `proj/sub`); bare ids are keys.
    if (/[\\/]/.test(pathOrKey) || pathOrKey.startsWith(".")) {
      return this.projectKeyForPath(pathOrKey);
    }
    const cleaned = pathOrKey.replace(/[^a-z0-9_-]/gi, "") || "project";
    return WINDOWS_RESERVED_KEY.test(cleaned) ? `project-${cleaned}` : cleaned;
  }

  /** Section-aware edit against the current content. Caller persists the result. */
  applyWrite(current: string, args: MemoryApplyArgs): MemoryWriteResult {
    const section = normalizeSectionName(args.section);
    if (args.delete) {
      return this.deleteSection(current, section);
    }

    const mode = args.mode === "replace" ? "replace" : "append";
    const body = args.content.replace(/\r\n?/g, "\n");

    if (mode === "replace" && !section) {
      return this.checkAndReturn(body);
    }

    const lines = current === "" ? [] : current.replace(/\r\n?/g, "\n").split("\n");
    if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();

    const stripTrailingBlank = (arr: string[]): string[] => {
      const copy = [...arr];
      while (copy.length > 0 && copy[copy.length - 1] === "") copy.pop();
      return copy;
    };
    let bodyLines = formatTaggedLines(
      stripTrailingBlank(body.split("\n")),
      args.tag,
      args.stampDate,
    );
    const range = section ? findSectionRange(lines, section) : null;

    if (mode === "replace" && section) {
      if (!range) {
        return { ok: false, error: `ERROR: section「${section}」が見つかりません` };
      }
      // Keep one blank separator line before the following heading, if any.
      const separator = range.end < lines.length ? [""] : [];
      const next = [
        ...lines.slice(0, range.start + 1),
        ...bodyLines,
        ...separator,
        ...lines.slice(range.end),
      ];
      return this.checkAndReturn(fromLines(next));
    }

    // Optional line-level deduplication against existing section (or whole doc)
    if (args.dedupe) {
      const existingSlice = range ? lines.slice(range.start + 1, range.end) : lines;
      const existingNorm = new Set(
        existingSlice.map(normalizeForDedup).filter((s) => s.length > 0),
      );
      bodyLines = bodyLines.filter((line) => {
        const norm = normalizeForDedup(line);
        if (!norm) return true;
        if (existingNorm.has(norm)) return false;
        existingNorm.add(norm);
        return true;
      });
      if (bodyLines.every((l) => !l.trim())) {
        return { ok: true, content: current, skippedDuplicate: true };
      }
    }

    // append
    let next: string[];
    if (section && !range) {
      next = [...lines, "", `## ${section}`, ...bodyLines];
    } else if (section && range) {
      // Insert above the section's trailing blank lines so the blank separator
      // between sections stays exactly one line.
      let at = range.end;
      while (at > range.start + 1 && lines[at - 1] === "") at -= 1;
      next = [...lines.slice(0, at), ...bodyLines, ...lines.slice(at)];
    } else {
      next = [...lines, ...bodyLines];
    }
    return this.checkAndReturn(fromLines(next));
  }

  /**
   * Compact index for tail injection: full text when short enough, otherwise
   * headings + size so the agent can decide whether `read_memory` is worth a
   * tool slot.
   */
  summarize(content: string): string {
    return summarizeMemory(content);
  }

  private checkAndReturn(content: string): MemoryWriteResult {
    const chars = [...content].length;
    if (chars > MEMORY_MAX_CHARS) {
      return {
        ok: false,
        error: `ERROR: memory exceeds the ${MEMORY_MAX_CHARS} char cap (${chars}). Trim it (drop stale sections) and retry.`,
      };
    }
    return { ok: true, content };
  }
}

function fromLines(lines: string[]): string {
  while (lines.length > 0 && lines[0] === "") lines.shift();
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  return lines.length > 0 ? `${lines.join("\n")}\n` : "";
}

/** Compact index for tail injection (free function so providers can use it). */
export function summarizeMemory(
  content: string,
  inlineLimit: number = MEMORY_INLINE_LIMIT,
): string {
  const trimmed = content.trim();
  if (!trimmed) return "";
  // Count code points everywhere so the inline threshold matches the write cap.
  const charCount = [...trimmed].length;
  if (charCount <= inlineLimit) return trimmed;
  const lines = trimmed.split("\n");
  const headings: string[] = [];
  let fence: { char: string; length: number } | null = null;
  for (const line of lines) {
    const nextFence = updateFenceState(line, fence);
    if (nextFence !== fence) {
      fence = nextFence;
      continue;
    }
    if (fence) continue;
    if (isHeading(line)) {
      headings.push(line.trim());
      if (headings.length >= MAX_HEADING_LINES) break;
    }
  }
  const totalLines = lines.length;
  return [
    `(${totalLines} 行 / ${charCount} 文字 — 全文は read_memory で取得)`,
    headings.length > 0 ? headings.join("\n") : "(見出しなし)",
  ].join("\n");
}

/** Formats topic file list as a compact index line block for tail context. */
export function formatTopicIndex(
  topics: readonly MemoryTopicInfo[],
  scope: MemoryScope,
): string {
  if (topics.length === 0) return "";
  const lines = topics.map(
    (t) => `- topic="${t.topic}" (${t.lines}行 / ${t.chars}文字) — read_memory(scope:"${scope}", topic:"${t.topic}")`,
  );
  return lines.join("\n");
}
