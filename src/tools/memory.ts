import { z } from "zod";
import {
  MEMORY_MAX_CHARS,
  MEMORY_TAGS,
  formatTopicIndex,
  normalizeTopicName,
  type MemoryScope,
  type MemoryTag,
  type ProjectMemoryStore,
} from "../core/memory-store.js";
import {
  BEHAVIORAL_RUBRIC_TOPIC,
  BehavioralRubricToolSchema,
  buildBehavioralRubricLogEntry,
  formatBehavioralRubricBody,
  formatBehavioralRubricHeading,
  parseBehavioralRubricsMarkdown,
  validateBehavioralRubric,
  validateRawRubricMarkdown,
} from "../core/behavioral-rubric.js";
import type { HarnessTool, ToolContext } from "./registry.js";

const NO_STORE =
  "ERROR: memory store is not available in this context (project memory is disabled).";

function storeOf(ctx: ToolContext): ProjectMemoryStore | null {
  return ctx.memoryStore ?? null;
}

function withLineNumbers(content: string, startLine = 1): string {
  const lines = content.replace(/\r\n/g, "\n").split("\n");
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  const maxLine = startLine + lines.length - 1;
  const width = String(maxLine).length;
  return lines
    .map((l, i) => `${String(startLine + i).padStart(width, " ")} | ${l}`)
    .join("\n");
}

const MemoryScopeSchema = z.enum(["project", "global"]);
const MemoryTagSchema = z.enum(
  MEMORY_TAGS as unknown as [MemoryTag, ...MemoryTag[]],
);

// Default (strip) mode: unknown keys are dropped instead of passed through,
// so extra model-invented fields can never reach downstream consumers.
const ReadMemoryInputSchema = z.object({
  scope: MemoryScopeSchema.optional(),
  topic: z.string().trim().max(200).optional(),
  section: z.string().trim().max(200).optional(),
});

type ReadMemoryInput = z.infer<typeof ReadMemoryInputSchema>;

/**
 * Read-only, parallel-safe: returns the persistent memory (project or global,
 * main or named topic, full text or a specific section) with line numbers.
 */
export function createReadMemoryTool(): HarnessTool<ReadMemoryInput> {
  return {
    name: "read_memory",
    description:
      "永続メモリ（project=プロジェクト固有 / global=ユーザー共通方針）を行番号付きで読む。topic や section を指定すると必要部分だけ取得できる。読み取り専用で並列実行安全。",
    inputSchema: ReadMemoryInputSchema,
    async execute(args, ctx) {
      const store = storeOf(ctx);
      if (!store) return { ok: false, output: NO_STORE };
      const scope: MemoryScope = args.scope === "global" ? "global" : "project";
      const topic = typeof args.topic === "string" ? args.topic.trim() : "";
      const section = typeof args.section === "string" ? args.section.trim() : "";

      const res = store.readScopedStrict(ctx.rootDir, {
        scope,
        ...(topic ? { topic } : {}),
      });
      if (!res.ok) return { ok: false, output: res.error };

      const content = res.content;
      const label =
        scope === "global"
          ? topic
            ? `global/${topic}`
            : "global"
          : topic
            ? `project/${topic}`
            : "project";

      if (!content.trim()) {
        const topics = !topic ? store.listTopics(ctx.rootDir, scope) : [];
        const topicHint =
          topics.length > 0
            ? `\n\n利用可能なトピック (${scope}):\n${formatTopicIndex(topics, scope)}`
            : "";
        return {
          ok: true,
          output:
            `(empty) ${label} にはまだ永続メモリがありません。write_memory で記録してください。${topicHint}`,
        };
      }

      const rubricAuditLine = (doc: string, secHeading?: string): string => {
        if (normalizeTopicName(topic) !== BEHAVIORAL_RUBRIC_TOPIC) return "";
        const parsed = parseBehavioralRubricsMarkdown(doc, secHeading);
        if (parsed.length === 0) return "";
        const complete = parsed.filter((r) => r.status === "complete").length;
        const incomplete = parsed.filter((r) => r.status === "incomplete");
        const detail =
          incomplete.length > 0
            ? ` (${incomplete.map((r) => `${r.heading}: ${r.errors.join("/")}`).join("; ")})`
            : "";
        return `\n[rubric audit: ${complete} complete, ${incomplete.length} incomplete${detail}]`;
      };

      if (section) {
        const sec = store.readSection(content, section);
        if (!sec) {
          return {
            ok: false,
            output: `ERROR: section「${section}」は ${label} に見つかりません`,
          };
        }
        return {
          ok: true,
          output: `${withLineNumbers(sec.body, sec.startLine)}\n\n(${label} · section "${section}")${rubricAuditLine(sec.body, section)}`,
        };
      }

      const chars = [...content].length;
      const topics = !topic ? store.listTopics(ctx.rootDir, scope) : [];
      const topicBlock =
        topics.length > 0
          ? `\n\n[topics (${scope})]\n${formatTopicIndex(topics, scope)}`
          : "";
      return {
        ok: true,
        output:
          withLineNumbers(content) +
          `\n\n(${chars} / ${MEMORY_MAX_CHARS} chars)` +
          rubricAuditLine(content) +
          topicBlock,
      };
    },
  };
}

const WriteMemoryInputSchema = z.object({
  // Raw memory text — never trimmed; the store enforces its own char cap.
  content: z.string().optional(),
  /** Markdown section heading (without `##`) to append into / replace / delete. */
  section: z.string().trim().max(200).optional(),
  mode: z.enum(["append", "replace"]).optional(),
  /** `project` (default) for repo-specific facts, `global` for cross-project user preferences. */
  scope: MemoryScopeSchema.optional(),
  /** Optional topic slug (e.g. `commands`, `architecture`, `gotchas`, `decisions`, `behavioral-rubrics`). */
  topic: z.string().trim().max(200).optional(),
  /** Optional semantic tag prefixed to appended entries. */
  tag: MemoryTagSchema.optional(),
  /** When true, deletes the specified `section` (or the whole `topic` file if no `section`). */
  delete: z.boolean().optional(),
  /**
   * Structured Behavioral Rubric failure record (defaults topic to `behavioral-rubrics`).
   * Requires all 4 rubric fields (`goal`, `applies_when`/`applies-when`, `boundary`, `evidence`)
   * AND dual fix candidates (`fix_proposal.structural`, `fix_proposal.guidance`, `selected`, `rationale`).
   */
  rubric: BehavioralRubricToolSchema.optional(),
});

type WriteMemoryInput = z.infer<typeof WriteMemoryInputSchema>;

function refreshSessionMemory(
  ctx: ToolContext,
  store: ProjectMemoryStore,
): void {
  ctx.session.setProjectMemory(store.read(ctx.rootDir));
  ctx.session.setGlobalMemory?.(store.readGlobal());
  ctx.session.setMemoryTopics?.(
    store.listTopics(ctx.rootDir, "project"),
    store.listTopics(ctx.rootDir, "global"),
  );
}

/**
 * Section append (default), replace, or delete across project/global main &
 * topic memory files. Oversized writes fail closed with a trim request.
 */
export function createWriteMemoryTool(): HarnessTool<WriteMemoryInput> {
  return {
    name: "write_memory",
    description: `永続メモリを更新・整理する。scope:"project"(既定) または "global"(全プロジェクト共通)、任意で topic（例: commands / gotchas / architecture / behavioral-rubrics）・section・tag を指定可。失敗再発防止の行動ルーブリックは rubric（goal / applies_when / boundary / evidence + fix_proposal{structural, guidance, selected, rationale} の全項目必須）で記録する。既定は追記（重複行を自動スキップ）、mode:"replace" で置換、delete:true でセクションまたはトピックを削除。上限${MEMORY_MAX_CHARS}文字/ファイル。`,
    inputSchema: WriteMemoryInputSchema,
    async execute(args, ctx) {
      const store = storeOf(ctx);
      if (!store) return { ok: false, output: NO_STORE };

      const scope: MemoryScope = args.scope === "global" ? "global" : "project";
      const rawTopic = typeof args.topic === "string" ? args.topic.trim() : "";
      const topic =
        args.rubric !== undefined && !rawTopic ? BEHAVIORAL_RUBRIC_TOPIC : rawTopic;
      const section = typeof args.section === "string" ? args.section.trim() : "";
      const targetLabel =
        scope === "global"
          ? topic
            ? `global/${topic}`
            : "global"
          : topic
            ? `project/${topic}`
            : "project";

      if (args.rubric !== undefined && args.delete) {
        return {
          ok: false,
          output: "ERROR: rubric と delete:true は同時に指定できません",
        };
      }

      if (args.rubric !== undefined) {
        if (rawTopic && normalizeTopicName(rawTopic) !== BEHAVIORAL_RUBRIC_TOPIC) {
          return {
            ok: false,
            output: `ERROR: structured rubric entries must be stored in topic "${BEHAVIORAL_RUBRIC_TOPIC}" (got "${rawTopic}")`,
          };
        }
        const validated = validateBehavioralRubric(args.rubric);
        if (!validated.ok) {
          const missingAll = [
            ...validated.missingFields,
            ...validated.missingProposalFields,
          ];
          return {
            ok: false,
            output: `ERROR: incomplete behavioral rubric (${validated.code}${missingAll.length > 0 ? `; missing: ${missingAll.join(", ")}` : ""}): ${validated.errors.join("; ")}`,
          };
        }
        const existing = store.readScopedStrict(ctx.rootDir, {
          scope,
          topic: BEHAVIORAL_RUBRIC_TOPIC,
        });
        if (!existing.ok) return { ok: false, output: existing.error };

        const rubricSection =
          section || formatBehavioralRubricHeading(validated.rubric);
        const rubricBody = formatBehavioralRubricBody(validated.rubric);
        const existingSec = store.readSection(existing.content, rubricSection);
        if (existingSec && args.mode !== "replace") {
          const existingBody = existingSec.body.split("\n").slice(1).join("\n").trim();
          if (existingBody === rubricBody.trim()) {
            return {
              ok: true,
              output: `behavioral rubric unchanged (duplicate entry skipped in ${targetLabel} @${rubricSection})`,
            };
          }
          return {
            ok: false,
            output: `ERROR: rubric section "${rubricSection}" already exists; use a distinct id/title or mode:"replace" to update it cleanly without merging fields.`,
          };
        }

        const applied = store.applyWrite(existing.content, {
          mode: args.mode === "replace" && existingSec ? "replace" : "append",
          section: rubricSection,
          content: rubricBody,
          dedupe: false,
        });
        if (!applied.ok) return { ok: false, output: applied.error };

        // Post-apply completeness check ensures persisted markdown stays 100% valid.
        const postCheck = validateRawRubricMarkdown(applied.content);
        if (!postCheck.ok) {
          return { ok: false, output: postCheck.error };
        }

        const written = store.writeScoped(ctx.rootDir, applied.content, {
          scope,
          topic: BEHAVIORAL_RUBRIC_TOPIC,
        });
        if (!written.ok) return { ok: false, output: written.error };

        ctx.onBehavioralRubric?.(
          buildBehavioralRubricLogEntry(validated.rubric, {
            scope,
            topic: BEHAVIORAL_RUBRIC_TOPIC,
          }),
        );
        refreshSessionMemory(ctx, store);
        return {
          ok: true,
          output: `behavioral rubric recorded (${targetLabel} @${rubricSection}, id=${validated.rubric.id}, selected=${validated.rubric.fixProposal.selected}, status=complete, total ${[...written.content].length} / ${MEMORY_MAX_CHARS} chars)`,
        };
      }

      if (args.delete) {
        if (topic && !section) {
          const deleted = store.deleteTopic(ctx.rootDir, topic, scope);
          if (!deleted.ok) return { ok: false, output: deleted.error };
          refreshSessionMemory(ctx, store);
          return { ok: true, output: `memory topic deleted (${targetLabel})` };
        }
        const existing = store.readScopedStrict(ctx.rootDir, {
          scope,
          ...(topic ? { topic } : {}),
        });
        if (!existing.ok) return { ok: false, output: existing.error };
        const applied = store.deleteSection(existing.content, section);
        if (!applied.ok) return { ok: false, output: applied.error };
        const written = store.writeScoped(ctx.rootDir, applied.content, {
          scope,
          ...(topic ? { topic } : {}),
        });
        if (!written.ok) return { ok: false, output: written.error };
        refreshSessionMemory(ctx, store);
        return {
          ok: true,
          output: `memory section deleted (${targetLabel} @${section}, total ${[...written.content].length} / ${MEMORY_MAX_CHARS} chars)`,
        };
      }

      const content = typeof args.content === "string" ? args.content : "";
      if (!content.trim()) {
        return { ok: false, output: "ERROR: content は必須です（削除時は delete:true、行動ルーブリック記録時は rubric を指定）" };
      }

      const isRubricTopic = normalizeTopicName(topic) === BEHAVIORAL_RUBRIC_TOPIC;
      if (isRubricTopic) {
        const rawCheck = validateRawRubricMarkdown(content, section || undefined);
        if (!rawCheck.ok) {
          return { ok: false, output: rawCheck.error };
        }
      }

      const existing = store.readScopedStrict(ctx.rootDir, {
        scope,
        ...(topic ? { topic } : {}),
      });
      if (!existing.ok) return { ok: false, output: existing.error };

      const applied = store.applyWrite(existing.content, {
        ...(args.mode !== undefined ? { mode: args.mode } : {}),
        ...(section ? { section } : {}),
        content,
        ...(!isRubricTopic && args.tag !== undefined ? { tag: args.tag } : {}),
        dedupe: !isRubricTopic && args.mode !== "replace",
      });
      if (!applied.ok) return { ok: false, output: applied.error };

      if (isRubricTopic) {
        const postCheck = validateRawRubricMarkdown(applied.content);
        if (!postCheck.ok) {
          return { ok: false, output: postCheck.error };
        }
      }

      if (applied.skippedDuplicate) {
        return {
          ok: true,
          output: `memory unchanged (duplicate entry skipped in ${targetLabel}${section ? ` @${section}` : ""})`,
        };
      }

      const written = store.writeScoped(ctx.rootDir, applied.content, {
        scope,
        ...(topic ? { topic } : {}),
      });
      if (!written.ok) return { ok: false, output: written.error };

      refreshSessionMemory(ctx, store);
      return {
        ok: true,
        output: `memory updated (${args.mode === "replace" ? "replace" : "append"} ${targetLabel}${section ? ` @${section}` : ""}, total ${[...written.content].length} / ${MEMORY_MAX_CHARS} chars)`,
      };
    },
  };
}

const SearchMemoryInputSchema = z.object({
  query: z.string().trim().min(1, "query は必須です").max(500),
  scope: z.enum(["all", "project", "global"]).optional(),
  limit: z.number().int().min(1).max(30).optional(),
});

type SearchMemoryInput = z.infer<typeof SearchMemoryInputSchema>;

/**
 * Read-only, parallel-safe: searches across project main/topic memory and
 * global user memory without dumping entire files into context.
 */
export function createSearchMemoryTool(): HarnessTool<SearchMemoryInput> {
  return {
    name: "search_memory",
    description:
      "プロジェクトメモリ（全トピック含む）とグローバルメモリをキーワード横断検索し、関連スニペットと参照先を返す。全文を読む前に必要な記憶を探す用途に最適。読み取り専用で並列実行安全。",
    inputSchema: SearchMemoryInputSchema,
    async execute(args, ctx) {
      const store = storeOf(ctx);
      if (!store) return { ok: false, output: NO_STORE };

      const hits = store.search(ctx.rootDir, args.query, {
        scope: args.scope ?? "all",
        limit: args.limit ?? 8,
      });
      if (hits.length === 0) {
        return {
          ok: true,
          output: `(no matches) "${args.query}" に一致する永続メモリはありません。`,
        };
      }
      const formatted = hits.map((h, idx) => {
        const loc = h.topic ? `${h.scope}/${h.topic}` : h.scope;
        return `${idx + 1}. [${loc} · ${h.section} · L${h.line}]\n${h.snippet}`;
      });
      return {
        ok: true,
        output: formatted.join("\n\n"),
      };
    },
  };
}
