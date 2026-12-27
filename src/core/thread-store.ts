import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Session } from "./session.js";
import { normalizeGoalState, type GoalState } from "./goal-store.js";
import { sanitizeProviderMetadata } from "./provider-metadata.js";
import type {
  ActiveSkill,
  CircuitState,
  FileChangeRecord,
  ImageAttachment,
  Msg,
  ToolCall,
  TurnUsage,
} from "./types.js";

export interface ThreadSummary {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  messageCount: number;
}

interface PersistedThread {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  messages: Msg[];
  scratchpad: string;
  scratchpadUpdatedAt: string | null;
  goal?: GoalState;
  extraDirs?: string[];
  activeSkill?: ActiveSkill | null;
  fileChanges: FileChangeRecord[];
  totalUsage: TurnUsage;
  lastTurn: number;
  maxSteps: number;
  circuitState: CircuitState;
}

interface PersistedStore {
  activeThreadId: string;
  threads: PersistedThread[];
}

export const DEFAULT_THREAD_TITLE = "新しいスレッド";

const LEADING_GREETINGS = [
  /^(こんにちは|こんばんは|おはよう(ございます)?|お疲れ様(です)?|すみません|あの|えっと|よろしく(お願いします)?)[、。！!？?\s]*/i,
  /^(hello|hi|hey|please)[,.\s!]+/i,
];

const TRAILING_POLITE =
  /(してください|して下さい|お願いします|をお願い|してほしい|してくれ|を教えて(ください)?|教えて(ください)?|について|ですか|ますか|でしょうか|かな|ね|よ|！|!|？|\?|。)+$/;

/**
 * Cleans up an LLM-generated thread title (single line, no quotes/markdown,
 * capped to `maxLen` code points). Returns "" when nothing usable remains.
 */
export function sanitizeGeneratedTitle(raw: string, maxLen = 24): string {
  // Strip inline reasoning blocks emitted by local models (e.g. DeepSeek-R1 / Qwen3)
  // before picking the first non-empty line so "<think>" never becomes the title.
  const withoutThink = raw.replace(/<think>[\s\S]*?(?:<\/think>|$)/gi, "");
  const firstLine = withoutThink
    .split(/\r?\n/)
    .map((l) => l.trim())
    .find((l) => l.length > 0);
  if (!firstLine) return "";

  let cleaned = firstLine
    .replace(/^(?:タイトル|title)\s*[:：]\s*/i, "")
    .replace(/^[#>*\-\s]+/, "")
    .replace(/[。．.!！?？]+$/g, "")
    .replace(/^["'「『（(【\[]+|["'」』）)】\]]+$/g, "")
    .replace(/[`*_]/g, "")
    .replace(/[。．.!！?？]+$/g, "")
    .replace(/\s+/g, " ")
    .trim();

  if (!cleaned) return "";
  const chars = Array.from(cleaned);
  if (chars.length <= maxLen) return cleaned;
  return `${chars.slice(0, maxLen - 1).join("")}…`;
}

/**
 * Generates a concise thread title (<= 22 chars) deterministically
 * from the first user message with zero LLM token consumption.
 */
export function generateThreadTitle(firstMessage: string, maxLen = 22): string {
  const lines = firstMessage
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  let cleaned = "";
  for (const line of lines) {
    let candidate = line
      .replace(/^[#>*\-\s]+/, "")
      .replace(/[`*_]/g, "")
      .replace(/\s+/g, " ")
      .trim();
    for (let i = 0; i < 2; i++) {
      for (const pattern of LEADING_GREETINGS) {
        candidate = candidate.replace(pattern, "").trim();
      }
    }
    if (candidate.length > 0) {
      cleaned = candidate;
      break;
    }
  }

  // Strip polite trailing phrases when enough core text remains
  const trimmedTail = cleaned.replace(TRAILING_POLITE, "").trim();
  if (trimmedTail.length >= 4) {
    cleaned = trimmedTail;
  }

  if (!cleaned) {
    return DEFAULT_THREAD_TITLE;
  }

  const chars = Array.from(cleaned);
  if (chars.length <= maxLen) {
    return cleaned;
  }
  return `${chars.slice(0, maxLen - 1).join("")}…`;
}

export interface ThreadEntry {
  id: string;
  title: string;
  createdAt: string;
  updatedAt: string;
  session: Session;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function finiteNonNegative(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : null;
}

/** Only these image MIME types may be restored into a session. */
const SAFE_IMAGE_MEDIA_TYPES = new Set([
  "image/png",
  "image/jpeg",
  "image/webp",
  "image/gif",
]);
/** Hard cap on restored images per message. */
const MAX_IMAGES_PER_MESSAGE = 8;
/** Hard cap on base64 payload chars per image (~6 MB). */
const MAX_IMAGE_BASE64_CHARS = 6 * 1024 * 1024;
/** Basic base64 alphabet (padding only at the end). */
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

function sanitizeImages(raw: unknown): ImageAttachment[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: ImageAttachment[] = [];
  for (const item of raw) {
    if (out.length >= MAX_IMAGES_PER_MESSAGE) break;
    if (
      !isRecord(item) ||
      typeof item.mediaType !== "string" ||
      !item.mediaType ||
      typeof item.base64 !== "string" ||
      !item.base64
    ) {
      continue;
    }
    const mediaType = item.mediaType.trim().toLowerCase();
    if (!SAFE_IMAGE_MEDIA_TYPES.has(mediaType)) continue;
    // Accept MIME-folded whitespace inside the payload but validate the
    // remaining characters so nothing but base64 ever reaches the renderer.
    const base64 = item.base64.replace(/\s+/g, "");
    if (
      base64.length === 0 ||
      base64.length > MAX_IMAGE_BASE64_CHARS ||
      !BASE64_PATTERN.test(base64)
    ) {
      continue;
    }
    const img: ImageAttachment = {
      mediaType,
      base64,
    };
    if (typeof item.label === "string" && item.label) {
      img.label = item.label;
    }
    out.push(img);
  }
  return out.length > 0 ? out : undefined;
}

/**
 * Restores conversation history from disk, dropping entries whose discriminator
 * or required fields are malformed instead of letting a later `renderForUi` /
 * `.calls.map` crash the whole server.
 */
function sanitizeMessages(raw: unknown): Msg[] {
  if (!Array.isArray(raw)) return [];
  const out: Msg[] = [];
  for (const value of raw) {
    if (!isRecord(value)) continue;
    const role = value.role;
    if (role === "system") {
      if (typeof value.content === "string") out.push({ role, content: value.content });
    } else if (role === "user") {
      if (typeof value.content !== "string") continue;
      const images = sanitizeImages(value.images);
      out.push(images ? { role, content: value.content, images } : { role, content: value.content });
    } else if (role === "assistant") {
      const calls: ToolCall[] = Array.isArray(value.calls)
        ? value.calls.flatMap((call) => {
            if (
              !isRecord(call) ||
              typeof call.id !== "string" ||
              typeof call.name !== "string" ||
              typeof call.arguments !== "string"
            ) {
              return [];
            }
            const providerMetadata = sanitizeProviderMetadata(call.providerMetadata);
            return [
              {
                id: call.id,
                name: call.name,
                arguments: call.arguments,
                ...(providerMetadata !== undefined ? { providerMetadata } : {}),
              },
            ];
          })
        : [];
      const assistantMsg: Extract<Msg, { role: "assistant" }> = {
        role: "assistant",
        content: typeof value.content === "string" ? value.content : null,
        calls,
      };
      if (
        typeof value.reasoning === "string" &&
        value.reasoning.trim().length > 0
      ) {
        assistantMsg.reasoning = value.reasoning;
      }
      const reasoningProviderMetadata = sanitizeProviderMetadata(
        value.reasoningProviderMetadata,
      );
      if (reasoningProviderMetadata !== undefined) {
        assistantMsg.reasoningProviderMetadata = reasoningProviderMetadata;
      }
      if (
        (assistantMsg.reasoning !== undefined ||
          assistantMsg.reasoningProviderMetadata !== undefined) &&
        typeof value.reasoningModel === "string" &&
        value.reasoningModel.trim().length > 0
      ) {
        assistantMsg.reasoningModel = value.reasoningModel.trim();
      }
      out.push(assistantMsg);
    } else if (role === "tool") {
      if (typeof value.name !== "string" || typeof value.output !== "string") continue;
      const images = sanitizeImages(value.images);
      out.push({
        role: "tool",
        id: typeof value.id === "string" ? value.id : "",
        name: value.name,
        output: value.output,
        ...(images ? { images } : {}),
      });
    }
  }
  return out;
}

function sanitizeUsage(raw: unknown): TurnUsage {
  const fallback: TurnUsage = { inputTokens: 0, outputTokens: 0, totalTokens: 0 };
  if (!isRecord(raw)) return fallback;
  const inputTokens = finiteNonNegative(raw.inputTokens) ?? 0;
  const outputTokens = finiteNonNegative(raw.outputTokens) ?? 0;
  const usage: TurnUsage = {
    inputTokens,
    outputTokens,
    totalTokens: finiteNonNegative(raw.totalTokens) ?? inputTokens + outputTokens,
  };
  const cached = finiteNonNegative(raw.cachedInputTokens);
  if (cached !== null) usage.cachedInputTokens = cached;
  return usage;
}

function sanitizeCircuitState(raw: unknown): CircuitState {
  const fallback: CircuitState = { state: "ok", count: 0, max: 3 };
  if (!isRecord(raw)) return fallback;
  const state =
    raw.state === "ok" || raw.state === "warning" || raw.state === "tripped"
      ? raw.state
      : "ok";
  const count = finiteNonNegative(raw.count) ?? 0;
  const max = finiteNonNegative(raw.max) ?? 3;
  const circuit: CircuitState = { state, count, max: max > 0 ? max : 3 };
  if (typeof raw.toolName === "string") circuit.toolName = raw.toolName;
  return circuit;
}

function sanitizeFileChanges(raw: unknown): FileChangeRecord[] {
  if (!Array.isArray(raw)) return [];
  const out: FileChangeRecord[] = [];
  for (const value of raw) {
    if (!isRecord(value)) continue;
    const action = value.action;
    if (action !== "edited" && action !== "written" && action !== "rolled_back") continue;
    if (typeof value.path !== "string" || typeof value.timestamp !== "string") continue;
    const record: FileChangeRecord = {
      path: value.path,
      action,
      timestamp: value.timestamp,
    };
    if (typeof value.backupPath === "string") record.backupPath = value.backupPath;
    out.push(record);
  }
  return out;
}

function sanitizeStringArray(raw: unknown): string[] {
  return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === "string") : [];
}

/**
 * Manages multiple persistent threads with disk storage (JSON).
 */
export class ThreadStore {
  private threads: ThreadEntry[] = [];
  private activeId: string;
  private readonly resetEpochs = new Map<string, number>();

  constructor(private readonly storePath: string) {
    this.activeId = "";
    this.load();
    if (this.threads.length === 0) {
      const initial = this.createThread();
      this.activeId = initial.id;
    }
  }

  private load(): void {
    if (!fs.existsSync(this.storePath)) return;

    if (process.platform !== "win32") {
      try {
        const mode = fs.statSync(this.storePath).mode & 0o777;
        if ((mode & 0o077) !== 0) {
          fs.chmodSync(this.storePath, 0o600);
        }
      } catch (err) {
        console.error("[doppo] Failed to tighten threads.json permissions:", err);
      }
    }

    let parsed: Partial<PersistedStore>;
    try {
      const raw = fs.readFileSync(this.storePath, "utf8");
      parsed = JSON.parse(raw) as Partial<PersistedStore>;
    } catch {
      // Corrupt JSON: preserve the original bytes before the constructor wipes
      // the store with a fresh empty file.
      this.quarantineCorruptFile();
      this.threads = [];
      return;
    }

    try {
      if (!Array.isArray(parsed.threads)) {
        // Valid JSON but the wrong shape: preserve the original bytes instead
        // of letting the constructor overwrite them with a fresh empty store.
        this.quarantineCorruptFile();
        this.threads = [];
        return;
      }
      if (parsed.threads.length === 0) return;

      const restored: ThreadEntry[] = [];
      const usedIds = new Set<string>();
      for (const raw of parsed.threads) {
        // A single malformed element must not discard the whole store.
        if (!isRecord(raw)) continue;

        let id = typeof raw.id === "string" ? raw.id.trim() : "";
        if (!id || usedIds.has(id)) {
          do {
            id = `thr_${crypto.randomBytes(5).toString("hex")}`;
          } while (usedIds.has(id));
        }
        usedIds.add(id);

        const session = new Session();
        session.messages = sanitizeMessages(raw.messages);
        session.scratchpad = typeof raw.scratchpad === "string" ? raw.scratchpad : "";
        session.scratchpadUpdatedAt =
          typeof raw.scratchpadUpdatedAt === "string" ? raw.scratchpadUpdatedAt : null;
        session.goal = normalizeGoalState(raw.goal);
        session.extraDirs = sanitizeStringArray(raw.extraDirs);
        session.activeSkill =
          isRecord(raw.activeSkill) &&
          typeof raw.activeSkill.name === "string" &&
          typeof raw.activeSkill.content === "string"
            ? { name: raw.activeSkill.name, content: raw.activeSkill.content }
            : null;
        session.fileChanges = sanitizeFileChanges(raw.fileChanges);
        session.totalUsage = sanitizeUsage(raw.totalUsage);
        const lastTurn = finiteNonNegative(raw.lastTurn);
        if (lastTurn !== null) session.lastTurn = lastTurn;
        const maxSteps = finiteNonNegative(raw.maxSteps);
        if (maxSteps !== null && maxSteps > 0) session.maxSteps = maxSteps;
        session.circuitState = sanitizeCircuitState(raw.circuitState);

        restored.push({
          id,
          title:
            typeof raw.title === "string" && raw.title.trim()
              ? raw.title
              : DEFAULT_THREAD_TITLE,
          createdAt:
            typeof raw.createdAt === "string" && raw.createdAt
              ? raw.createdAt
              : new Date().toISOString(),
          updatedAt:
            typeof raw.updatedAt === "string" && raw.updatedAt
              ? raw.updatedAt
              : new Date().toISOString(),
          session,
        });
      }

      if (restored.length === 0) {
        // Nothing recoverable: keep the original bytes instead of overwriting.
        this.quarantineCorruptFile();
        this.threads = [];
        return;
      }

      this.threads = restored;
      const wanted = typeof parsed.activeThreadId === "string" ? parsed.activeThreadId : "";
      const found = restored.find((t) => t.id === wanted);
      this.activeId = found ? found.id : restored[0]!.id;
    } catch {
      // An unexpected restore failure must not silently destroy the original
      // file when the constructor writes a fresh thread.
      this.quarantineCorruptFile();
      this.threads = [];
    }
  }

  /** Best-effort move of an unparseable store file aside; never throws. */
  private quarantineCorruptFile(): void {
    try {
      fs.renameSync(this.storePath, `${this.storePath}.corrupt.${Date.now()}`);
    } catch (err) {
      // Surface the failure: the fresh store is about to overwrite the file,
      // and the user should know the original could not be preserved.
      console.error(
        "[doppo] Failed to quarantine corrupt thread store:",
        err instanceof Error ? err.message : String(err),
      );
    }
  }

  save(): void {
    try {
      const dir = path.dirname(this.storePath);
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
      }
      const payload: PersistedStore = {
        activeThreadId: this.activeId,
        threads: this.threads.map((t) => ({
          id: t.id,
          title: t.title,
          createdAt: t.createdAt,
          updatedAt: t.updatedAt,
          messages: t.session.messages,
          scratchpad: t.session.scratchpad,
          scratchpadUpdatedAt: t.session.scratchpadUpdatedAt,
          goal: t.session.goal,
          extraDirs: t.session.extraDirs,
          activeSkill: t.session.activeSkill,
          fileChanges: t.session.fileChanges,
          totalUsage: t.session.totalUsage,
          lastTurn: t.session.lastTurn,
          maxSteps: t.session.maxSteps,
          circuitState: t.session.circuitState,
        })),
      };
      // Write to a uniquely named sibling temp file with owner-only 0o600
      // permissions (threads.json persists opaque provider signatures /
      // redacted thinking blocks), fsync, and rename atomically.
      const tmpPath = path.join(
        dir,
        `.${path.basename(this.storePath)}.${process.pid}.${Date.now()}.${crypto.randomBytes(4).toString("hex")}.tmp`,
      );
      try {
        const fd = fs.openSync(tmpPath, "wx", 0o600);
        try {
          fs.writeSync(fd, JSON.stringify(payload), null, "utf8");
          if (process.platform !== "win32") {
            fs.fchmodSync(fd, 0o600);
          }
          fs.fsyncSync(fd);
        } finally {
          fs.closeSync(fd);
        }
        fs.renameSync(tmpPath, this.storePath);
      } catch (e) {
        try {
          fs.unlinkSync(tmpPath);
        } catch {
          // ignore cleanup failure
        }
        throw e;
      }
    } catch (err) {
      // Persistence must never crash the runtime, but a silent empty catch
      // hid real write/rename failures; log them so data-loss is diagnosable.
      console.error("[doppo] Failed to persist threads:", err);
    }
  }

  getThread(id: string): ThreadEntry | null {
    return this.threads.find((t) => t.id === id) ?? null;
  }

  getActiveThread(): ThreadEntry {
    const found = this.threads.find((t) => t.id === this.activeId);
    if (found) return found;
    const created = this.createThread();
    return created;
  }

  listSummaries(): { activeThreadId: string; threads: ThreadSummary[] } {
    const sorted = [...this.threads].sort((a, b) =>
      b.updatedAt.localeCompare(a.updatedAt),
    );
    return {
      activeThreadId: this.activeId,
      threads: sorted.map((t) => ({
        id: t.id,
        title: t.title,
        createdAt: t.createdAt,
        updatedAt: t.updatedAt,
        messageCount: t.session.messages.length,
      })),
    };
  }

  createThread(): ThreadEntry {
    const now = new Date().toISOString();
    const entry: ThreadEntry = {
      id: `thr_${crypto.randomBytes(5).toString("hex")}`,
      title: DEFAULT_THREAD_TITLE,
      createdAt: now,
      updatedAt: now,
      session: new Session(),
    };
    this.threads.unshift(entry);
    this.activeId = entry.id;
    this.save();
    return entry;
  }

  selectThread(id: string): ThreadEntry | null {
    const found = this.threads.find((t) => t.id === id);
    if (!found) return null;
    this.activeId = found.id;
    this.save();
    return found;
  }

  /**
   * /fork: deep-copies a thread's history and state into a brand-new thread,
   * activates it, and leaves the original completely untouched.
   */
  forkThread(id: string): ThreadEntry | null {
    const src = this.getThread(id);
    if (!src) return null;
    const now = new Date().toISOString();
    const chars = Array.from(`Fork: ${src.title}`);
    const entry: ThreadEntry = {
      id: `thr_${crypto.randomBytes(5).toString("hex")}`,
      title: chars.length <= 40 ? chars.join("") : `${chars.slice(0, 39).join("")}…`,
      createdAt: now,
      updatedAt: now,
      session: src.session.clone(),
    };
    this.threads.unshift(entry);
    this.activeId = entry.id;
    this.save();
    return entry;
  }

  deleteThread(id: string): boolean {
    const idx = this.threads.findIndex((t) => t.id === id);
    if (idx === -1) return false;
    this.threads.splice(idx, 1);
    if (this.threads.length === 0) {
      // createThread() already persists, so do not save a second time here.
      this.createThread();
      return true;
    }
    if (this.activeId === id) {
      this.activeId = this.threads[0]!.id;
    }
    this.save();
    return true;
  }

  recordUserMessage(
    text: string,
    images?: ImageAttachment[],
    localReply?: string,
  ): ThreadEntry {
    const active = this.getActiveThread();
    // Auto-title whenever the thread still holds the default title (e.g. first
    // message, or after a greeting-only first turn that yielded the default).
    if (active.title === DEFAULT_THREAD_TITLE) {
      active.title = generateThreadTitle(text);
    }
    active.session.push({
      role: "user",
      content: text,
      ...(images && images.length > 0 ? { images } : {}),
    });
    if (localReply !== undefined) {
      active.session.push({ role: "assistant", content: localReply, calls: [] });
    }
    active.updatedAt = new Date().toISOString();
    this.save();
    return active;
  }

  renameThread(id: string, title: string): boolean {
    const target = this.threads.find((t) => t.id === id);
    const cleaned = title.trim();
    if (!target || !cleaned) return false;
    if (target.title === cleaned) return true;
    target.title = cleaned;
    this.save();
    return true;
  }

  touchThread(id: string): void {
    const target = this.threads.find((t) => t.id === id);
    if (!target) return;
    target.updatedAt = new Date().toISOString();
    this.save();
  }

  touchActive(): void {
    this.touchThread(this.activeId);
  }

  getResetEpoch(id: string): number {
    return this.resetEpochs.get(id) ?? 0;
  }

  resetThread(id: string): boolean {
    const target = this.threads.find((t) => t.id === id);
    if (!target) return false;
    this.resetEpochs.set(id, (this.resetEpochs.get(id) ?? 0) + 1);
    target.session.clear();
    target.title = DEFAULT_THREAD_TITLE;
    target.updatedAt = new Date().toISOString();
    this.save();
    return true;
  }

  resetActive(): void {
    this.resetThread(this.getActiveThread().id);
  }
}
