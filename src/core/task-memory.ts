import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { resolveSafePath } from "../tools/safety/backup.js";
import { hashWorkspaceFileSync } from "./run-journal.js";

export type TaskTraceType = "edit" | "test" | "decision" | "failure";
export type TaskTraceStatus = "active" | "superseded" | "stale";
export type NotebookMilestone =
  | "edit_complete"
  | "verification_passed"
  | "pre_compaction";

export interface TaskTraceFileRef {
  readonly path: string;
  readonly hash: string;
}

export interface TaskTraceEntry {
  readonly id: string;
  readonly ts: string;
  readonly type: TaskTraceType;
  readonly summary: string;
  readonly files: readonly TaskTraceFileRef[];
  /** Optional ID of an older trace superseded by this trace. */
  readonly supersedes?: string;
  /** Optional ID of an edit/failure trace verified by this trace (only 2 relations: supersedes & verifies). */
  readonly verifies?: string;
  /** Whether a `test` trace passed verification (required for lesson acceptance). */
  readonly verifiedPass?: boolean;
  readonly status: TaskTraceStatus;
  /** Optional longer body stored in traces.jsonl (omitted from compaction anchors). */
  readonly detail?: string;
}

export interface EvaluatedTaskTrace extends TaskTraceEntry {
  readonly effectiveStatus: TaskTraceStatus;
  readonly staleFiles: readonly string[];
}

export interface AppendTraceInput {
  id?: string;
  type: TaskTraceType;
  summary: string;
  filePaths?: readonly string[];
  supersedes?: string;
  verifies?: string;
  verifiedPass?: boolean;
  detail?: string;
}

export interface RecordLessonInput {
  scope: string;
  lesson: string;
  failureTraceId: string;
  successTraceId: string;
}

export type RecordLessonResult =
  | { ok: true; scope: string; lessonPath: string }
  | {
      ok: false;
      code:
        | "invalid_scope"
        | "empty_lesson"
        | "secret_detected"
        | "missing_failure_trace"
        | "missing_success_trace"
        | "unverified_success_trace"
        | "stale_pair_trace"
        | "superseded_pair_trace";
      detail: string;
    };

const SECRET_PATTERN =
  /(?:\b(?:sk-[a-z0-9_-]{16,}|ghp_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|npm_[a-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b|-----BEGIN [A-Z ]+ PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{20,})/i;

const NOTEBOOK_SECTIONS = [
  "目的",
  "完了",
  "未解決",
  "決定",
  "次の一手",
] as const;

export type NotebookSectionName = (typeof NOTEBOOK_SECTIONS)[number];

function sanitizeSlug(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 64);
}

function normalizeRelPath(rootDir: string, rawPath: string): string | null {
  try {
    const safe = resolveSafePath(rootDir, rawPath);
    const rel = path.relative(path.resolve(rootDir), safe).replace(/\\/g, "/");
    if (!rel || rel === "." || rel.startsWith("..") || path.isAbsolute(rel)) {
      return null;
    }
    return rel;
  } catch {
    return null;
  }
}

function writeTextAtomicFsync(targetPath: string, content: string): void {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmp = path.join(
    dir,
    `.${path.basename(targetPath)}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`,
  );
  let fd: number | undefined;
  try {
    fd = fs.openSync(tmp, "w", 0o600);
    fs.writeSync(fd, content, undefined, "utf8");
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(tmp, targetPath);
  } catch (err) {
    if (fd !== undefined) {
      try {
        fs.closeSync(fd);
      } catch {
        // Ignore close error during cleanup.
      }
    }
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // Ignore unlink error during cleanup.
    }
    throw err;
  }
}

function appendJsonlLineFsync(targetPath: string, record: unknown): void {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  const line = `${JSON.stringify(record)}\n`;
  const fd = fs.openSync(targetPath, "a", 0o600);
  try {
    fs.writeSync(fd, line, undefined, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Lightweight persistent task memory stored under `<rootDir>/.doppo/task-memory/`:
 * - `traces.jsonl`: append-only trace log with `supersedes` and `verifies` relations only.
 * - `notebook.md`: harness-scaffolded structured task notebook updated at milestones.
 * - `lessons/<scope>.md`: scope-isolated lessons gated on verified failure -> success pairs.
 *
 * Accessed directly by harness code so Phase 1 tool gates keeping `.doppo`
 * off-limits to generic agent file tools remain untouched.
 */
export class TaskMemoryStore {
  readonly baseDir: string;
  readonly tracesPath: string;
  readonly notebookPath: string;
  readonly lessonsDir: string;

  constructor(private readonly rootDir: string, customBaseDir?: string) {
    this.baseDir = customBaseDir
      ? path.resolve(customBaseDir)
      : path.join(path.resolve(rootDir), ".doppo", "task-memory");
    this.tracesPath = path.join(this.baseDir, "traces.jsonl");
    this.notebookPath = path.join(this.baseDir, "notebook.md");
    this.lessonsDir = path.join(this.baseDir, "lessons");
  }

  /**
   * Appends a new trace entry with live SHA-256 hashes of all referenced files.
   */
  appendTrace(input: AppendTraceInput): TaskTraceEntry {
    const files: TaskTraceFileRef[] = [];
    const seen = new Set<string>();
    for (const raw of input.filePaths ?? []) {
      const rel = normalizeRelPath(this.rootDir, raw);
      if (!rel || seen.has(rel)) continue;
      seen.add(rel);
      files.push({
        path: rel,
        hash: hashWorkspaceFileSync(this.rootDir, rel),
      });
    }
    const id =
      input.id?.trim() ||
      `tr-${crypto.randomBytes(4).toString("hex")}`;
    const summary = input.summary.replace(/\r?\n/g, " ").trim().slice(0, 240);
    const entry: TaskTraceEntry = {
      id,
      ts: new Date().toISOString(),
      type: input.type,
      summary,
      files,
      ...(input.supersedes ? { supersedes: input.supersedes } : {}),
      ...(input.verifies ? { verifies: input.verifies } : {}),
      ...(input.verifiedPass !== undefined
        ? { verifiedPass: input.verifiedPass }
        : {}),
      status: "active",
      ...(input.detail ? { detail: input.detail.slice(0, 4_000) } : {}),
    };
    appendJsonlLineFsync(this.tracesPath, entry);
    return entry;
  }

  /** Reads raw trace entries (crash-tolerant against truncated trailing line). */
  readRawTraces(): TaskTraceEntry[] {
    if (!fs.existsSync(this.tracesPath)) return [];
    const raw = fs.readFileSync(this.tracesPath, "utf8");
    const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
    const out: TaskTraceEntry[] = [];
    for (const line of lines) {
      try {
        const parsed = JSON.parse(line) as unknown;
        if (
          parsed !== null &&
          typeof parsed === "object" &&
          !Array.isArray(parsed) &&
          typeof (parsed as { id?: unknown }).id === "string" &&
          typeof (parsed as { type?: unknown }).type === "string" &&
          typeof (parsed as { summary?: unknown }).summary === "string"
        ) {
          out.push(parsed as TaskTraceEntry);
        }
      } catch {
        // Skip truncated/corrupt line without breaking earlier durable traces.
      }
    }
    return out;
  }

  /** Fetches full trace entry on demand by ID (for expanding compaction anchors). */
  getTraceById(id: string): EvaluatedTaskTrace | null {
    return this.loadTracesWithFreshness().find((t) => t.id === id) ?? null;
  }

  /**
   * Evaluates `supersedes` relations and re-hashes every referenced file on
   * disk to mark traces whose target file hashes drifted as `stale`.
   */
  loadTracesWithFreshness(): EvaluatedTaskTrace[] {
    const raw = this.readRawTraces();
    const supersededIds = new Set<string>();
    for (const t of raw) {
      if (t.supersedes) supersededIds.add(t.supersedes);
    }

    return raw.map((t) => {
      const staleFiles: string[] = [];
      for (const f of t.files) {
        const live = hashWorkspaceFileSync(this.rootDir, f.path);
        if (live !== f.hash) {
          staleFiles.push(f.path);
        }
      }
      let effectiveStatus: TaskTraceStatus = t.status;
      if (supersededIds.has(t.id)) {
        effectiveStatus = "superseded";
      } else if (staleFiles.length > 0) {
        effectiveStatus = "stale";
      }
      return {
        ...t,
        effectiveStatus,
        staleFiles,
      };
    });
  }

  /**
   * Formats traces for tail-context injection. By default (`stalePolicy: "omit"`),
   * stale and superseded traces are NOT injected; `"annotate"` includes stale
   * traces explicitly flagged `[STALE]`.
   */
  formatTracesForContext(opts: {
    stalePolicy?: "omit" | "annotate";
    limit?: number;
  } = {}): string {
    const stalePolicy = opts.stalePolicy ?? "omit";
    const limit = opts.limit ?? 12;
    const evaluated = this.loadTracesWithFreshness();
    const selected: EvaluatedTaskTrace[] = [];

    for (const t of evaluated) {
      if (t.effectiveStatus === "superseded") continue;
      if (t.effectiveStatus === "stale" && stalePolicy === "omit") continue;
      selected.push(t);
    }
    if (selected.length === 0) return "";
    const recent = selected.slice(-limit);
    const lines = recent.map((t) => {
      const staleTag =
        t.effectiveStatus === "stale"
          ? ` [STALE: changed=${t.staleFiles.join(",")}]`
          : "";
      const relTag = t.verifies ? ` (verifies:${t.verifies})` : "";
      return `- [${t.id}] (${t.type})${relTag}${staleTag} ${t.summary}`;
    });
    return lines.join("\n");
  }

  /**
   * Compaction anchor format: preserves ONLY `trace ID + 1-line summary` for
   * active (non-stale, non-superseded) traces so compaction stays lean while
   * full bodies remain fetchable via `getTraceById(id)`.
   */
  formatCompactionAnchors(limit = 15): string[] {
    return this.loadTracesWithFreshness()
      .filter((t) => t.effectiveStatus === "active")
      .slice(-limit)
      .map((t) => `[${t.id}] (${t.type}) ${t.summary}`);
  }

  /**
   * Scaffolds `notebook.md` with the 5 canonical sections if absent, returning
   * its contents.
   */
  ensureNotebook(objective = ""): string {
    if (fs.existsSync(this.notebookPath)) {
      return fs.readFileSync(this.notebookPath, "utf8");
    }
    const content = [
      "# Task Notebook",
      "",
      "## 目的",
      objective.trim() ? `- ${objective.trim()}` : "- (未記入)",
      "",
      "## 完了",
      "- (なし)",
      "",
      "## 未解決",
      "- (なし)",
      "",
      "## 決定",
      "- (なし)",
      "",
      "## 次の一手",
      "- (なし)",
      "",
    ].join("\n");
    writeTextAtomicFsync(this.notebookPath, content);
    return content;
  }

  /** Appends an item under one of the 5 canonical notebook sections atomically. */
  updateNotebookSection(section: NotebookSectionName, entry: string): string {
    const trimmed = entry.trim();
    if (!trimmed) return this.ensureNotebook();
    const current = this.ensureNotebook();
    const lines = current.replace(/\r\n?/g, "\n").split("\n");
    const heading = `## ${section}`;
    const idx = lines.findIndex((l) => l.trim() === heading);
    if (idx === -1) {
      const next = `${current.trimEnd()}\n\n${heading}\n- ${trimmed}\n`;
      writeTextAtomicFsync(this.notebookPath, next);
      return next;
    }
    let end = lines.length;
    for (let j = idx + 1; j < lines.length; j++) {
      if (/^##\s+/.test(lines[j]!.trim())) {
        end = j;
        break;
      }
    }
    // Remove placeholder `- (なし)` / `- (未記入)` when adding first real item.
    const body = lines
      .slice(idx + 1, end)
      .filter((l) => l.trim() !== "- (なし)" && l.trim() !== "- (未記入)");
    while (body.length > 0 && body[body.length - 1] === "") body.pop();
    const bullet = trimmed.startsWith("- ") ? trimmed : `- ${trimmed}`;
    if (!body.includes(bullet)) {
      body.push(bullet);
    }
    const next = [
      ...lines.slice(0, idx + 1),
      ...body,
      ...(end < lines.length ? [""] : []),
      ...lines.slice(end),
    ].join("\n");
    const finalText = next.endsWith("\n") ? next : `${next}\n`;
    writeTextAtomicFsync(this.notebookPath, finalText);
    return finalText;
  }

  /**
   * Records a harness-driven milestone checkpoint in `notebook.md` and returns
   * a structured reminder so updates happen at edit completion, verification
   * pass, and pre-compaction rather than relying on model memory.
   */
  recordMilestone(milestone: NotebookMilestone, summary: string): string {
    const stamp = new Date().toISOString().slice(11, 19);
    const sectionMap: Record<NotebookMilestone, NotebookSectionName> = {
      edit_complete: "完了",
      verification_passed: "完了",
      pre_compaction: "次の一手",
    };
    const labelMap: Record<NotebookMilestone, string> = {
      edit_complete: `[edit_complete ${stamp}]`,
      verification_passed: `[verification_passed ${stamp}]`,
      pre_compaction: `[pre_compaction ${stamp}]`,
    };
    this.updateNotebookSection(
      sectionMap[milestone],
      `${labelMap[milestone]} ${summary.trim()}`,
    );
    return `[Notebook Milestone: ${milestone}] notebook.md の「${sectionMap[milestone]}」を更新しました。未解決・決定・次の一手に変更があれば反映してください。`;
  }

  lessonPathForScope(scope: string): string | null {
    const slug = sanitizeSlug(scope);
    if (!slug) return null;
    return path.join(this.lessonsDir, `${slug}.md`);
  }

  /**
   * Records a scoped lesson under `lessons/<scope>.md`.
   * Strict acceptance gate: requires BOTH a failure trace and a fresh,
   * verification-passed success trace (`verifiedPass === true` and non-stale).
   */
  recordLesson(input: RecordLessonInput): RecordLessonResult {
    const slug = sanitizeSlug(input.scope);
    const lessonPath = this.lessonPathForScope(input.scope);
    if (!slug || !lessonPath) {
      return {
        ok: false,
        code: "invalid_scope",
        detail: `invalid lesson scope "${input.scope}"`,
      };
    }
    const lessonText = input.lesson.replace(/\r?\n/g, " ").trim();
    if (lessonText.length < 4) {
      return {
        ok: false,
        code: "empty_lesson",
        detail: "lesson text must be non-empty",
      };
    }
    if (SECRET_PATTERN.test(lessonText)) {
      return {
        ok: false,
        code: "secret_detected",
        detail: "lesson text must not contain secrets or API keys",
      };
    }

    const traces = this.loadTracesWithFreshness();
    const byId = new Map(traces.map((t) => [t.id, t]));
    const failureTrace = byId.get(input.failureTraceId);
    if (
      !failureTrace ||
      (failureTrace.type !== "failure" &&
        !(failureTrace.type === "test" && failureTrace.verifiedPass === false))
    ) {
      return {
        ok: false,
        code: "missing_failure_trace",
        detail: `failureTraceId "${input.failureTraceId}" must reference a recorded failure trace`,
      };
    }

    const successTrace = byId.get(input.successTraceId);
    if (!successTrace) {
      return {
        ok: false,
        code: "missing_success_trace",
        detail: `successTraceId "${input.successTraceId}" not found in traces.jsonl`,
      };
    }
    if (successTrace.verifiedPass !== true) {
      return {
        ok: false,
        code: "unverified_success_trace",
        detail: `successTraceId "${input.successTraceId}" has not passed verification (verifiedPass !== true)`,
      };
    }
    if (successTrace.effectiveStatus === "stale") {
      return {
        ok: false,
        code: "stale_pair_trace",
        detail: `successTraceId "${input.successTraceId}" is stale (changed files: ${successTrace.staleFiles.join(", ")})`,
      };
    }
    if (successTrace.effectiveStatus === "superseded") {
      return {
        ok: false,
        code: "superseded_pair_trace",
        detail: `successTraceId "${input.successTraceId}" has been superseded by a newer trace`,
      };
    }

    const existing = fs.existsSync(lessonPath)
      ? fs.readFileSync(lessonPath, "utf8")
      : `# Lessons (${slug})\n\n`;
    const date = new Date().toISOString().slice(0, 10);
    const line = `- (${date}) [pair: ${failureTrace.id} -> ${successTrace.id}] ${lessonText}\n`;
    if (!existing.includes(`[pair: ${failureTrace.id} -> ${successTrace.id}]`)) {
      writeTextAtomicFsync(lessonPath, `${existing.trimEnd()}\n${line}`);
    }
    return { ok: true, scope: slug, lessonPath };
  }

  /**
   * Reads lessons strictly for `scope` (never leaks lessons from other scopes).
   */
  readLessonsForScope(scope: string): string {
    const lessonPath = this.lessonPathForScope(scope);
    if (!lessonPath || !fs.existsSync(lessonPath)) return "";
    return fs.readFileSync(lessonPath, "utf8").trim();
  }

  /**
   * Builds the tail-injected `<task-memory>` block containing only fresh traces,
   * task notebook, and scope-matched lessons.
   */
  buildTailContext(opts: {
    scope?: string;
    stalePolicy?: "omit" | "annotate";
  } = {}): string {
    const parts: string[] = [];
    const tracesBlock = this.formatTracesForContext({
      ...(opts.stalePolicy ? { stalePolicy: opts.stalePolicy } : {}),
    });
    if (tracesBlock) {
      parts.push(`### Active Traces\n${tracesBlock}`);
    }
    if (fs.existsSync(this.notebookPath)) {
      const nb = fs.readFileSync(this.notebookPath, "utf8").trim();
      if (nb) parts.push(`### Task Notebook\n${nb}`);
    }
    if (opts.scope) {
      const lessons = this.readLessonsForScope(opts.scope);
      if (lessons) {
        parts.push(`### Scoped Lessons (${sanitizeSlug(opts.scope)})\n${lessons}`);
      }
    }
    if (parts.length === 0) return "";
    return `<task-memory>\n${parts.join("\n\n")}\n</task-memory>`;
  }
}
