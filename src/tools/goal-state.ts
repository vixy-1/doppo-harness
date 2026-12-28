import { z } from "zod";
import { pendingWork, type AgentGoalPatch } from "../core/goal-store.js";
import type { HarnessTool } from "./registry.js";

const NewTaskSchema = z.object({
  id: z.string().trim().max(200).optional(),
  title: z.string().trim().min(1).max(500),
  status: z.enum(["todo", "doing"]).optional(),
});

const FreezeVerificationSchema = z
  .object({
    command: z
      .string()
      .trim()
      .min(1)
      .max(500)
      .refine((v) => !/[\r\n\0]/.test(v), "single-line command required"),
    targets: z.array(z.string().trim().min(1).max(1024)).max(200).optional(),
    witness_files: z
      .array(z.string().trim().min(1).max(1024))
      .max(50)
      .optional(),
    must_contain: z.array(z.string().min(1).max(200)).max(20).optional(),
    must_not_contain: z.array(z.string().min(1).max(200)).max(20).optional(),
    timeout_ms: z.number().int().min(1_000).max(120_000).optional(),
  })
  .strict();

const UnfreezeVerificationSchema = z
  .object({
    reason: z.string().trim().min(1).max(1_000),
  })
  .strict();

const GoalPatchSchema = z.object({
  goal: z.string().max(10_000).optional(),
  verification_contract: z.string().max(10_000).optional(),
  freeze_verification: FreezeVerificationSchema.optional(),
  unfreeze_verification: UnfreezeVerificationSchema.optional(),
  status: z.enum(["idle", "working", "done", "paused"]).optional(),
  auto_continue: z.boolean().optional(),
  max_auto_continues: z.number().int().min(1).max(10).optional(),
  add_task: z.union([NewTaskSchema, z.array(NewTaskSchema).max(200)]).optional(),
  update_task: z
    .object({
      id: z.string().trim().min(1).max(200),
      status: z.enum(["todo", "doing", "done", "blocked"]).optional(),
      note: z.string().max(4_000).optional(),
      title: z.string().max(500).optional(),
    })
    .optional(),
  progress: z
    .object({
      doing: z.string().max(4_000).optional(),
      completed_summary: z.string().max(4_000).optional(),
      completedSummary: z.string().max(4_000).optional(),
      blockers: z.string().max(4_000).optional(),
    })
    .optional(),
});

type GoalPatchInput = z.infer<typeof GoalPatchSchema>;

/**
 * Recursively removes explicitly-`undefined` properties. Zod's inferred type
 * keeps `prop?: T | undefined`, which `exactOptionalPropertyTypes` rejects
 * when assigned to `AgentGoalPatch` (`prop?: T`); the runtime-clean copy
 * makes both the value and the cast honest.
 */
function stripUndefinedDeep<T>(value: T): T {
  if (Array.isArray(value)) {
    return value.map((item) => stripUndefinedDeep(item)) as unknown as T;
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v !== undefined) out[k] = stripUndefinedDeep(v);
    }
    return out as T;
  }
  return value;
}

/**
 * Single control surface for the GOAL system. The completion guard is declared
 * in the description on purpose: the agent must run the verification commands
 * and confirm the evidence BEFORE reporting `status: "done"` — the tool echoes
 * the contract back as a warning whenever that transition happens.
 */
export function createUpdateGoalStateTool(): HarnessTool<GoalPatchInput> {
  return {
    name: "update_goal_state",
    description:
      "構造化ゴール管理を更新する: goal / verification_contract / freeze_verification{command,targets?,must_contain?,must_not_contain?,timeout_ms?} / unfreeze_verification{reason} / status(idle|working|done|paused) / auto_continue / max_auto_continues / add_task{title,id?,status?}（複数件はオブジェクトの配列） / update_task{id,status,note} / progress{doing,completed_summary,blockers}。実装・修正・調査・リファクタリングなど複数ステップのタスクの冒頭では、必ずこのツールで具体的な TODO リストを作成し（最初の項目を status:\"doing\"、残りを \"todo\"）、進捗に合わせて逐次 doing→done へ更新すること。これによりチャット欄上の TODO バーに進捗が表示される。完了ガード: verification_contract が設定されている場合、検証コマンドを実行して結果の根拠を確認するまで status:\"done\" にしてはならない。凍結済み検証仕様を変更する場合は必ず unfreeze_verification(reason) で解除してから別ターンで freeze_verification を再実行すること。",
    inputSchema: GoalPatchSchema,
    async execute(args, ctx) {
      if (args.freeze_verification && args.unfreeze_verification) {
        return {
          ok: false,
          output:
            "ERROR: cannot combine unfreeze_verification and freeze_verification in one call; unfreeze with a reason first, then re-freeze explicitly.",
        };
      }

      const freezeNotes: string[] = [];

      if (args.unfreeze_verification) {
        const res = ctx.session.verification.unfreeze(
          args.unfreeze_verification.reason,
          "model",
        );
        if (!res.ok) {
          return { ok: false, output: `ERROR: ${res.detail}` };
        }
        freezeNotes.push(
          `verification unfrozen: previous_revision=${res.revision}, previous_hash=${res.previousSpecHash.slice(0, 12)} (must re-freeze before verification/completion)`,
        );
      }

      if (args.verification_contract !== undefined) {
        const contractCheck = ctx.session.verification.canModelModifyGoalContract(
          ctx.session.goal.verificationContract,
          args.verification_contract,
        );
        if (!contractCheck.allowed) {
          return { ok: false, output: `ERROR: ${contractCheck.detail}` };
        }
      }

      if (args.freeze_verification) {
        const fv = args.freeze_verification;
        const res = await ctx.session.verification.freeze(
          {
            command: fv.command,
            ...(fv.targets !== undefined ? { targets: fv.targets } : {}),
            ...(fv.witness_files !== undefined
              ? { witnessFiles: fv.witness_files }
              : {}),
            ...(fv.must_contain !== undefined
              ? { mustContain: fv.must_contain }
              : {}),
            ...(fv.must_not_contain !== undefined
              ? { mustNotContain: fv.must_not_contain }
              : {}),
            ...(fv.timeout_ms !== undefined ? { timeoutMs: fv.timeout_ms } : {}),
          },
          ctx.rootDir,
          {
            bashApprovalMode: ctx.bashApprovalMode ?? "dangerous",
            ...(ctx.extraDirs ? { extraDirs: ctx.extraDirs } : {}),
            ...(ctx.doppoHome !== undefined ? { doppoHome: ctx.doppoHome } : {}),
          },
        );
        if (!res.ok) {
          return { ok: false, output: `ERROR: ${res.detail}` };
        }
        freezeNotes.push(
          `verification frozen: revision=${res.spec.revision}, command=${JSON.stringify(res.spec.command)}, hash=${res.spec.specHash.slice(0, 12)}`,
        );
      }

      const { freeze_verification: _fv, unfreeze_verification: _uv, ...goalOnly } =
        args;
      const { state, warnings } = ctx.session.setGoalState(
        stripUndefinedDeep(goalOnly) as AgentGoalPatch,
      );
      if (
        args.verification_contract !== undefined &&
        args.verification_contract.trim().length > 0
      ) {
        ctx.session.verification.lockGoalContract(
          "model",
          args.verification_contract,
        );
      }
      const counts = {
        todo: state.tasks.filter((t) => t.status === "todo").length,
        doing: state.tasks.filter((t) => t.status === "doing").length,
        done: state.tasks.filter((t) => t.status === "done").length,
        blocked: state.tasks.filter((t) => t.status === "blocked").length,
      };
      const lines = [
        `goal state updated: status=${state.status}, tasks=${state.tasks.length} (todo ${counts.todo} / doing ${counts.doing} / done ${counts.done} / blocked ${counts.blocked}), autoContinue=${state.autoContinue ? "on" : "off"} (${state.autoContinuesUsed}/${state.maxAutoContinues})`,
        `pending work: ${pendingWork(state) ? "あり" : "なし"}`,
        ...freezeNotes,
      ];
      for (const w of warnings) lines.push(`WARNING: ${w}`);
      return { ok: true, output: lines.join("\n") };
    },
  };
}
