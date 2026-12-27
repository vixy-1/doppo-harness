import { z } from "zod";
import { asSchema, jsonSchema, tool, type ToolSet } from "ai";
import type { Session } from "../core/session.js";
import type { ProjectMemoryStore } from "../core/memory-store.js";
import type { ImageAttachment, TurnUsage } from "../core/types.js";
import { sanitizeJsonSchemaForGemini } from "../core/model-adapter.js";
import type { NetworkEgressMode } from "../config/settings.js";
import type { BashApprovalMode } from "./safety/bash-approval.js";
import type { BackgroundProcessManager } from "./background-process.js";
import type { ToolExecutionMeta } from "../observability/adaptive-metrics.js";
import {
  recordGateDecision,
  type OnGateDecisionFn,
} from "./safety/pre-tool-gate.js";
import type { BehavioralRubricLogPayload } from "../core/behavioral-rubric.js";
import type { ResponseFormat } from "../core/model-profile-variants.js";

export interface BashApprovalRequest {
  command: string;
  reasons: string[];
}

export interface BashApprovalDecision {
  approved: boolean;
  reason?: string;
  timedOut?: boolean;
}

export type RequestBashApprovalFn = (
  req: BashApprovalRequest,
) => Promise<BashApprovalDecision>;

export interface ToolContext {
  rootDir: string;
  session: Session;
  abortSignal: AbortSignal;
  spawnSubagent?: SpawnSubagentFn;
  spawnWorker?: SpawnWorkerFn;
  /** Injected by the agent loop when a persistent memory store is configured. */
  memoryStore?: ProjectMemoryStore;
  /** Additional exact environment variable names allowed in bash child processes. */
  bashEnvAllowlist?: string[];
  /** Approval gate mode for bash commands (defaults to "dangerous" — fail-closed — when omitted). */
  bashApprovalMode?: BashApprovalMode;
  /** Outbound network egress policy for tools and sandboxes (defaults to "deny" — fail-closed). */
  networkEgress?: NetworkEgressMode;
  /** Interactive approval callback used when `bashApprovalMode` requires confirmation. */
  requestBashApproval?: RequestBashApprovalFn;
  /** Extra read-only (`/add-dir`) directories; writes into them are always refused. */
  extraDirs?: readonly string[];
  /** Path to doppo home directory (writes here always require approval). */
  doppoHome?: string;
  /** Per-run manager for background shell processes (auto-cleaned on run end). */
  backgroundProcesses?: BackgroundProcessManager;
  /** Optional observer for structured 3-value pre-tool gate decisions. */
  onGateDecision?: OnGateDecisionFn;
  /** Optional observer for structured Behavioral Rubric writes (JSONL logging). */
  onBehavioralRubric?: (entry: BehavioralRubricLogPayload) => void;
  /** Default verbosity for read-family tools supplied by the active model profile variant. */
  defaultResponseFormat?: ResponseFormat;
}

export interface ToolExecutionResult {
  ok: boolean;
  output: string;
  usage?: TurnUsage;
  /** Optional multimodal images returned by tools (e.g. read_image, Playwright MCP). */
  images?: ImageAttachment[];
  /** Optional structured diagnostics metadata for local model-adaptive metrics. */
  meta?: ToolExecutionMeta;
}

/**
 * Injected runtime for `spawn_subagent`. The parent agent loop supplies it per
 * run (it owns the LLM client, settings, logger, and abort signal); the tool
 * module itself stays free of those dependencies.
 */
export type SpawnSubagentFn = (req: {
  task: string;
  targetPaths?: string[];
}) => Promise<ToolExecutionResult>;

export type SpawnWorkerFn = (req: {
  task: string;
  focus?: string;
  applyChanges?: boolean;
  maxSteps?: number;
  isolation?: "worktree" | "shadow";
  writeScope?: string[];
  dependsOn?: string[];
  workerId?: string;
}) => Promise<ToolExecutionResult>;

export interface HarnessTool<TInput = unknown> {
  name: string;
  description: string;
  inputSchema: z.ZodType<TInput>;
  execute(args: TInput, ctx: ToolContext): Promise<ToolExecutionResult>;
}

/**
 * Extensible registry for builtin and future external (e.g. MCP) tools.
 */
export class ToolRegistry {
  private readonly tools = new Map<string, HarnessTool<unknown>>();

  /**
   * Registers a tool. Duplicate names are rejected: silently overwriting would
   * let an MCP tool shadow a builtin (or vice versa) without any trace.
   */
  register<TInput>(t: HarnessTool<TInput>): void {
    if (this.tools.has(t.name)) {
      throw new Error(`duplicate tool name: ${t.name}`);
    }
    this.tools.set(t.name, t as HarnessTool<unknown>);
  }

  has(name: string): boolean {
    return this.tools.has(name);
  }

  list(): HarnessTool<unknown>[] {
    return Array.from(this.tools.values());
  }

  /**
   * Returns a shallow copy containing all currently registered tools so a run
   * can layer dynamic tools (e.g. MCP) without mutating the shared base registry.
   */
  clone(): ToolRegistry {
    const copy = new ToolRegistry();
    for (const t of this.tools.values()) {
      copy.register(t);
    }
    return copy;
  }

  toAiSdkTools(
    _ctx: ToolContext,
    opts: { sanitizeForGemini?: boolean } = {},
  ): ToolSet {
    const result: ToolSet = {};
    for (const t of this.tools.values()) {
      result[t.name] = tool({
        description: t.description,
        inputSchema:
          opts.sanitizeForGemini === true
            ? jsonSchema(
                Promise.resolve(asSchema(t.inputSchema).jsonSchema).then(
                  (schema) =>
                    sanitizeJsonSchemaForGemini(schema) as typeof schema,
                ),
              )
            : t.inputSchema,
      });
    }
    return result;
  }

  /**
   * Async variant of `toAiSdkTools` that resolves each tool's JSON Schema
   * before wrapping it, so Gemini can receive sanitized schemas (including MCP
   * tools) without the provider rejecting unsupported JSON Schema keywords.
   */
  async prepareAiSdkTools(
    _ctx: ToolContext,
    opts: { sanitizeForGemini?: boolean } = {},
  ): Promise<ToolSet> {
    const result: ToolSet = {};
    for (const t of this.tools.values()) {
      const schema = await asSchema(t.inputSchema).jsonSchema;
      result[t.name] = tool({
        description: t.description,
        inputSchema: jsonSchema(
          (opts.sanitizeForGemini === true
            ? sanitizeJsonSchemaForGemini(schema)
            : schema) as typeof schema,
        ),
      });
    }
    return result;
  }

  async toJsonSchemas(
    opts: { sanitizeForGemini?: boolean } = {},
  ): Promise<unknown[]> {
    return Promise.all(
      this.list().map(async (t) => {
        const parameters = await asSchema(t.inputSchema).jsonSchema;
        return {
          type: "function",
          function: {
            name: t.name,
            description: t.description,
            parameters:
              opts.sanitizeForGemini === true
                ? sanitizeJsonSchemaForGemini(parameters)
                : parameters,
          },
        };
      }),
    );
  }

  async execute(
    name: string,
    rawArgs: unknown,
    ctx: ToolContext,
  ): Promise<ToolExecutionResult> {
    const t = this.tools.get(name);
    if (!t) {
      recordGateDecision(ctx.onGateDecision, name, {
        state: "deny",
        gate: "tool_lookup",
        code: "unknown_tool",
        reason: `unknown tool: ${name}`,
      });
      return { ok: false, output: `ERROR: unknown tool: ${name}` };
    }
    let parsedInput: unknown = rawArgs;
    if (typeof rawArgs === "string") {
      try {
        parsedInput = JSON.parse(rawArgs);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        recordGateDecision(ctx.onGateDecision, name, {
          state: "indeterminate",
          gate: "tool_args",
          code: "invalid_json",
          reason: "invalid JSON arguments",
          error: msg,
        });
        return { ok: false, output: "ERROR: invalid JSON arguments" };
      }
    }
    const validated = t.inputSchema.safeParse(parsedInput);
    if (!validated.success) {
      const issues = validated.error.issues
        .map((i) => `${i.path.join(".") || "root"}: ${i.message}`)
        .join("; ");
      recordGateDecision(ctx.onGateDecision, name, {
        state: "deny",
        gate: "tool_args",
        code: "schema_validation_failed",
        reason: issues,
      });
      return { ok: false, output: `ERROR: invalid arguments: ${issues}` };
    }
    try {
      return await t.execute(validated.data, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      recordGateDecision(ctx.onGateDecision, name, {
        state: "indeterminate",
        gate: "tool_execute",
        code: "unhandled_exception",
        reason: `tool execution failed: ${name}`,
        error: msg,
      });
      return { ok: false, output: `ERROR: ${msg}` };
    }
  }
}
