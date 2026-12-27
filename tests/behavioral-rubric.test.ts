import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { runAgentLoop } from "../src/core/agent-loop.js";
import {
  BEHAVIORAL_RUBRIC_TOPIC,
  buildBehavioralRubricLogEntry,
  formatBehavioralRubricMarkdown,
  parseBehavioralRubricsMarkdown,
  validateBehavioralRubric,
  validateRawRubricMarkdown,
} from "../src/core/behavioral-rubric.js";
import { ContextManager } from "../src/core/context-manager.js";
import { ProjectMemoryStore } from "../src/core/memory-store.js";
import { Session } from "../src/core/session.js";
import type { ToolCall } from "../src/core/types.js";
import { JsonlLogger } from "../src/observability/jsonl-logger.js";
import {
  createReadMemoryTool,
  createSearchMemoryTool,
  createWriteMemoryTool,
} from "../src/tools/memory.js";
import { ToolRegistry } from "../src/tools/registry.js";

const USAGE = { inputTokens: 30, outputTokens: 10, totalTokens: 40 };
const mkCall = (id: string, name: string, args: unknown): ToolCall => ({
  id,
  name,
  arguments: JSON.stringify(args),
});
const mkAnswer = (text: string, toolCalls: ToolCall[] = []) => ({
  text,
  toolCalls,
  usage: USAGE,
});

function withDisposableDir<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const tmpRoot = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(tmpRoot, prefix));
  return fn(dir).finally(() => {
    const resolved = fs.realpathSync(dir);
    if (!resolved.startsWith(tmpRoot + path.sep) || !path.basename(resolved).startsWith(prefix)) {
      throw new Error(`Refusing unsafe cleanup path: ${resolved}`);
    }
    if (fs.realpathSync(process.cwd()) === resolved) {
      throw new Error(`Refusing cleanup while cwd is inside target: ${resolved}`);
    }
    fs.rmSync(resolved, { recursive: true, force: false });
  });
}

function validRubricPayload() {
  return {
    id: "verify-freeze-no-weaken",
    title: "検証条件の事後緩和を防止する",
    goal: "編集前に凍結した検証コマンドと合格条件を変更せず、対象ファイルの最新ハッシュで通過させる",
    applies_when: "edit_file / edit_range に verify_on_success を添える場合、または verification_contract がある場合",
    boundary: "正当な仕様変更時の明示的な unfreeze -> refreeze 手順自体は妨げない",
    evidence: "編集後に弱いテストへ差し替えて通過扱いになる事故を確認（tests/verification-freeze.test.ts）",
    fix_proposal: {
      structural: {
        proposal: "VerificationFreezeController で編集前凍結・SHA-256紐付け・不一致拒否を強制する",
        target: "src/core/verification-freeze.ts",
      },
      guidance: {
        proposal: "プロジェクトメモリとプロンプトに検証条件を緩和しない運用ルールを記載する",
        target: "memory/behavioral-rubrics",
      },
      selected: "structural" as const,
      rationale: "プロンプト指示のみではモデルの自己採点による緩和を防げないため、保証側（structural）を採用",
    },
  };
}

describe("Behavioral Rubric 4-field & dual-candidate validation", () => {
  it("rejects rubrics missing any of the 4 required fields (goal, applies-when, boundary, evidence)", () => {
    const base = validRubricPayload();

    for (const field of ["goal", "applies_when", "boundary", "evidence"] as const) {
      const broken = { ...base, [field]: "   " };
      const res = validateBehavioralRubric(broken);
      expect(res.ok, `missing ${field} must fail`).toBe(false);
      if (!res.ok) {
        expect(res.complete).toBe(false);
        expect(res.code).toBe("incomplete_rubric");
        const expectedName = field === "applies_when" ? "applies-when" : field;
        expect(res.missingFields).toContain(expectedName);
      }
    }
  });

  it("rejects fix proposals missing structural, guidance, selected, or rationale (no one-sided completion)", () => {
    const base = validRubricPayload();

    // Only guidance, missing structural
    const noStructural = validateBehavioralRubric({
      ...base,
      fix_proposal: {
        guidance: base.fix_proposal.guidance,
        selected: "guidance",
        rationale: "プロンプトだけで済ませたい",
      },
    });
    expect(noStructural.ok).toBe(false);
    if (!noStructural.ok) {
      expect(noStructural.code).toBe("incomplete_fix_proposal");
      expect(noStructural.missingProposalFields).toContain("structural");
    }

    // Only structural, missing guidance
    const noGuidance = validateBehavioralRubric({
      ...base,
      fix_proposal: {
        structural: base.fix_proposal.structural,
        selected: "structural",
        rationale: "ツール側で強制したい",
      },
    });
    expect(noGuidance.ok).toBe(false);
    if (!noGuidance.ok) {
      expect(noGuidance.code).toBe("incomplete_fix_proposal");
      expect(noGuidance.missingProposalFields).toContain("guidance");
    }

    // Missing rationale
    const noRationale = validateBehavioralRubric({
      ...base,
      fix_proposal: {
        structural: base.fix_proposal.structural,
        guidance: base.fix_proposal.guidance,
        selected: "structural",
        rationale: "",
      },
    });
    expect(noRationale.ok).toBe(false);
    if (!noRationale.ok) {
      expect(noRationale.code).toBe("incomplete_fix_proposal");
      expect(noRationale.missingProposalFields).toContain("rationale");
    }

    // Duplicate copy-paste across structural and guidance
    const dup = validateBehavioralRubric({
      ...base,
      fix_proposal: {
        structural: "同じ文言をそのまま入れるテスト案",
        guidance: "同じ文言をそのまま入れるテスト案",
        selected: "both",
        rationale: "両方に同じ文言を入れてみた",
      },
    });
    expect(dup.ok).toBe(false);
    if (!dup.ok) {
      expect(dup.code).toBe("duplicate_candidates");
    }
  });

  it("rejects secret-looking tokens in any rubric field", () => {
    const base = validRubricPayload();
    const res = validateBehavioralRubric({
      ...base,
      evidence: "Leaked sk-abcdefghijklmnopqrstuvwxyz123456 in log output",
    });
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.code).toBe("secret_detected");
    }
  });

  it("round-trips canonical markdown and marks hand-edited incomplete entries as incomplete", () => {
    const okRes = validateBehavioralRubric(validRubricPayload());
    expect(okRes.ok).toBe(true);
    if (!okRes.ok) return;

    const md = formatBehavioralRubricMarkdown(okRes.rubric);
    const parsedComplete = parseBehavioralRubricsMarkdown(md);
    expect(parsedComplete).toHaveLength(1);
    expect(parsedComplete[0]?.status).toBe("complete");
    expect(parsedComplete[0]?.selected).toBe("structural");

    const handEditedIncomplete = [
      md,
      "",
      "## [broken-1] 境界とstructural案が欠けた記録 (2026-12-27)",
      "- **goal**: 同じ失敗を繰り返さない",
      "- **applies-when**: bash 実行時",
      "- **evidence**: 失敗ログ #42",
      "- **fix-guidance**: 注意書きをプロンプトに足す",
      "- **decision**: selected=guidance | rationale=手軽に直せるため",
    ].join("\n");

    const parsedMixed = parseBehavioralRubricsMarkdown(handEditedIncomplete);
    expect(parsedMixed).toHaveLength(2);
    expect(parsedMixed[0]?.status).toBe("complete");
    expect(parsedMixed[1]?.status).toBe("incomplete");
    expect(parsedMixed[1]?.missingFields).toContain("boundary");
    expect(parsedMixed[1]?.missingProposalFields).toContain("structural");

    const rawCheck = validateRawRubricMarkdown(handEditedIncomplete);
    expect(rawCheck.ok).toBe(false);
  });

  it("writes structured behavioral_rubric entries via JsonlLogger", async () => {
    await withDisposableDir("doppo-rubric-log-", async (dir) => {
      const okRes = validateBehavioralRubric(validRubricPayload());
      expect(okRes.ok).toBe(true);
      if (!okRes.ok) return;

      const logger = new JsonlLogger(dir, "rubric-test");
      const entry = buildBehavioralRubricLogEntry(okRes.rubric, {
        scope: "project",
        topic: BEHAVIORAL_RUBRIC_TOPIC,
        turn: 2,
      });
      await logger.write(entry);

      const lines = fs
        .readFileSync(logger.filePath, "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as Record<string, unknown>);
      expect(lines).toHaveLength(1);
      expect(lines[0]?.type).toBe("behavioral_rubric");
      expect(lines[0]?.complete).toBe(true);
      expect(lines[0]?.selected).toBe("structural");
    });
  });
});

describe("mock LLM agent-loop integration with write_memory / read_memory / search_memory", () => {
  it("rejects incomplete rubrics and one-sided proposals, persists complete rubrics, and preserves normal memory flows", async () => {
    await withDisposableDir("doppo-rubric-loop-", async (dir) => {
      const workspaceDir = path.join(dir, "workspace");
      const memoryDir = path.join(dir, "memory");
      fs.mkdirSync(workspaceDir, { recursive: true });
      const memoryStore = new ProjectMemoryStore(memoryDir);

      const registry = new ToolRegistry();
      registry.register(createReadMemoryTool());
      registry.register(createSearchMemoryTool());
      registry.register(createWriteMemoryTool());

      const valid = validRubricPayload();

      const streamTurn = vi
        .fn()
        // Turn 1: missing `boundary` -> rejected
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("m1", "write_memory", {
              rubric: {
                title: valid.title,
                goal: valid.goal,
                applies_when: valid.applies_when,
                evidence: valid.evidence,
                fix_proposal: valid.fix_proposal,
              },
            }),
          ]),
        )
        // Turn 2: one-sided fix_proposal (only guidance, no structural) -> rejected
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("m2", "write_memory", {
              rubric: {
                title: valid.title,
                goal: valid.goal,
                applies_when: valid.applies_when,
                boundary: valid.boundary,
                evidence: valid.evidence,
                fix_proposal: {
                  guidance: valid.fix_proposal.guidance,
                  selected: "guidance",
                  rationale: "プロンプトのみ変更したい",
                },
              },
            }),
          ]),
        )
        // Turn 3: raw markdown bypass into behavioral-rubrics topic missing evidence -> rejected
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("m3", "write_memory", {
              topic: BEHAVIORAL_RUBRIC_TOPIC,
              section: "raw-bypass",
              content: "- **goal**: ルールを守る\n- **applies-when**: 常時\n- **boundary**: なし",
            }),
          ]),
        )
        // Turn 4: complete rubric with 4 fields + structural/guidance + rationale -> accepted
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("m4", "write_memory", {
              rubric: valid,
            }),
          ]),
        )
        // Turn 5: normal non-rubric memory write + read_memory on behavioral-rubrics + search_memory
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("m5", "write_memory", {
              topic: "commands",
              section: "Test",
              tag: "command",
              content: "- npm test で全テスト実行",
            }),
            mkCall("m6", "read_memory", {
              topic: BEHAVIORAL_RUBRIC_TOPIC,
            }),
            mkCall("m7", "search_memory", {
              query: "VerificationFreezeController",
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("行動ルーブリックと通常メモリの記録・検索を確認しました。"));

      const session = new Session();
      session.push({ role: "user", content: "失敗再発防止の行動ルーブリックを記録して確認してください。" });

      const res = await runAgentLoop({
        session,
        settings: {
          ...DEFAULT_SETTINGS,
          max_steps: 10,
          auto_compaction: false,
        },
        rootDir: workspaceDir,
        llmClient: { streamTurn },
        registry,
        contextManager: new ContextManager(),
        memoryStore,
        logger: { filePath: "", write: async () => {} },
        emit: () => undefined,
        abortSignal: new AbortController().signal,
      });

      expect(res.endReason).toBe("completed");
      expect(streamTurn).toHaveBeenCalledTimes(6);

      const toolOut = (id: string): string => {
        const msg = session.messages.find((m) => m.role === "tool" && m.id === id);
        return msg && msg.role === "tool" ? msg.output : "";
      };

      expect(toolOut("m1")).toContain("ERROR: incomplete behavioral rubric");
      expect(toolOut("m1")).toContain("boundary");

      expect(toolOut("m2")).toContain("ERROR: incomplete behavioral rubric");
      expect(toolOut("m2")).toContain("structural");

      expect(toolOut("m3")).toContain("ERROR: incomplete behavioral rubric");

      expect(toolOut("m4")).toContain("behavioral rubric recorded");
      expect(toolOut("m4")).toContain("status=complete");
      expect(toolOut("m4")).toContain("selected=structural");

      expect(toolOut("m5")).toContain("memory updated");
      expect(toolOut("m6")).toContain("[rubric audit: 1 complete, 0 incomplete]");
      expect(toolOut("m7")).toContain("behavioral-rubrics");
      expect(toolOut("m7")).toContain("VerificationFreezeController");

      // Cross-run persistence check: fresh store lookup finds both topics
      const topics = memoryStore.listTopics(workspaceDir, "project").map((t) => t.topic);
      expect(topics).toContain(BEHAVIORAL_RUBRIC_TOPIC);
      expect(topics).toContain("commands");
    });
  });
});
