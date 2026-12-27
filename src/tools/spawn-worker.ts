import { z } from "zod";
import type {
  HarnessTool,
  ToolExecutionResult,
} from "./registry.js";

/** Mirrors WORKER_MAX_STEPS_CAP in core/worker-subagent.ts (kept local to avoid an import cycle). */
const WORKER_MAX_STEPS_CAP = 20;

const SpawnWorkerInputSchema = z.object({
  task: z.string().trim().min(1).max(20_000),
  focus: z.string().trim().max(4_000).optional(),
  applyChanges: z.boolean().optional(),
  maxSteps: z.number().int().min(1).max(WORKER_MAX_STEPS_CAP).optional(),
  /** Isolation mode: "worktree" (dedicated git worktree + branch, main integrates) or "shadow" (legacy copy). */
  isolation: z.enum(["worktree", "shadow"]).optional(),
  /** Allowed workspace-relative file/glob write scope enforced mechanically at runtime. */
  writeScope: z.array(z.string().trim().min(1).max(500)).max(200).optional(),
  /** Worker IDs that must complete cleanly before this worker launches. */
  dependsOn: z.array(z.string().trim().min(1).max(128)).max(50).optional(),
  /** Optional explicit worker ID so downstream workers can declare `dependsOn`. */
  workerId: z.string().trim().min(1).max(128).optional(),
});

type SpawnWorkerInput = z.infer<typeof SpawnWorkerInputSchema>;

export interface SpawnWorkerRequest {
  task: string;
  focus?: string;
  applyChanges?: boolean;
  maxSteps?: number;
  isolation?: "worktree" | "shadow";
  writeScope?: string[];
  dependsOn?: string[];
  workerId?: string;
}

/**
 * Injected runtime for `spawn_worker`, supplied per run by the parent agent
 * loop (it owns the LLM client, settings, logger, and abort signal).
 */
export type SpawnWorkerFn = (
  req: SpawnWorkerRequest,
) => Promise<ToolExecutionResult>;

/**
 * Delegates a writable implementation task to an isolated worker subagent.
 * In `isolation: "worktree"`, the worker works inside a disposable git worktree
 * on its own branch, commits its scoped edits there, and leaves integration/merge
 * strictly to the main agent. Overlapping concurrent `writeScope` values are
 * mechanically rejected or serialized by the coordinator.
 */
export function createSpawnWorkerTool(): HarnessTool<SpawnWorkerInput> {
  return {
    name: "spawn_worker",
    description:
      "隔離環境（既定 shadow または isolation:\"worktree\" の使い捨て git worktree）で書き込み可能なワーカーを起動する。writeScope で変更可能パスを機械的に制限し、dependsOn で依存順を強制できる。worktree モードではワーカーは独自ブランチへ commit して終了し、統合はメインのみが行う。",
    inputSchema: SpawnWorkerInputSchema,
    async execute(args, ctx) {
      // `spawnWorker` is typed on `ToolContext` — no structural cast needed.
      const runner = ctx.spawnWorker;
      if (!runner) {
        return {
          ok: false,
          output:
            "ERROR: spawn_worker runtime is not available in this context (only the parent agent can spawn workers).",
        };
      }
      return runner({
        task: args.task,
        ...(args.focus !== undefined ? { focus: args.focus } : {}),
        applyChanges: args.applyChanges !== false,
        ...(args.maxSteps !== undefined ? { maxSteps: args.maxSteps } : {}),
        ...(args.isolation !== undefined ? { isolation: args.isolation } : {}),
        ...(args.writeScope !== undefined ? { writeScope: args.writeScope } : {}),
        ...(args.dependsOn !== undefined ? { dependsOn: args.dependsOn } : {}),
        ...(args.workerId !== undefined ? { workerId: args.workerId } : {}),
      });
    },
  };
}
