import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { z } from "zod";
import {
  TokenBreakdownSchema,
  type TokenBreakdown,
} from "../observability/bench-eval.js";

/**
 * SWE-bench Verified fixed-subset evaluation adapter.
 *
 * Design invariants:
 * 1. Fixed small subset (10..25 instances, never all 500). Records a
 *    deterministic SHA-256 `subsetHash` on every artifact.
 * 2. Strict anti-leakage: `patch` (gold), `test_patch`, `FAIL_TO_PASS`, and
 *    `PASS_TO_PASS` are stripped before handing any instance payload to doppo.
 * 3. Crash-safe official `preds.jsonl` (`instance_id`, `model_name_or_path`,
 *    `model_patch`) appended with `fsync` per instance so interrupted runs
 *    resume by skipping completed instance IDs.
 * 4. External grading only: never re-implements SWE-bench grading inside doppo.
 *    Imports official SWE-bench harness / sb-cli / Modal grading JSON and joins
 *    per-instance pass/fail, turns, and separated token counts
 *    (`cached`, `uncached`, `output`), computing pass/fail flip lists.
 */

export const MAX_FIXED_SUBSET_SIZE = 25;
export const MIN_FIXED_SUBSET_SIZE = 10;

export const SweBenchSubsetManifestSchema = z
  .object({
    schemaVersion: z.literal(1),
    dataset: z.string().trim().min(1).max(200),
    version: z.string().trim().min(1).max(100),
    description: z.string().trim().max(1000).optional(),
    instanceIds: z
      .array(z.string().trim().min(3).max(200))
      .min(MIN_FIXED_SUBSET_SIZE)
      .max(MAX_FIXED_SUBSET_SIZE),
  })
  .strict()
  .superRefine((m, ctx) => {
    const seen = new Set<string>();
    for (let i = 0; i < m.instanceIds.length; i += 1) {
      const id = m.instanceIds[i]!;
      if (seen.has(id)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["instanceIds", i],
          message: `duplicate instance_id "${id}" in subset manifest`,
        });
      }
      seen.add(id);
    }
  });

export type SweBenchSubsetManifest = z.infer<
  typeof SweBenchSubsetManifestSchema
>;

export interface LoadedSweBenchSubset {
  readonly manifest: SweBenchSubsetManifest;
  readonly subsetHash: string;
}

export function computeSubsetHash(manifest: SweBenchSubsetManifest): string {
  const canonical = JSON.stringify({
    schemaVersion: manifest.schemaVersion,
    dataset: manifest.dataset,
    version: manifest.version,
    instanceIds: [...manifest.instanceIds],
  });
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export function loadVerifiedSubsetManifest(
  manifestPath: string,
): LoadedSweBenchSubset {
  const raw = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as unknown;
  const manifest = SweBenchSubsetManifestSchema.parse(raw);
  return {
    manifest,
    subsetHash: computeSubsetHash(manifest),
  };
}

/* -------------------------------------------------------------------------- */
/*  Instance Sanitization (Anti-Leakage Guard)                                */
/* -------------------------------------------------------------------------- */

export const SweBenchRawInstanceSchema = z
  .object({
    instance_id: z.string().trim().min(3).max(200),
    repo: z.string().trim().min(1).max(200),
    base_commit: z.string().trim().min(6).max(64),
    problem_statement: z.string().min(1),
    hints_text: z.string().optional(),
    environment_setup_commit: z.string().optional(),
    docker_image: z.string().trim().min(1).max(300).optional(),
    // Forbidden fields that MUST be stripped before the agent sees anything:
    patch: z.string().optional(),
    test_patch: z.string().optional(),
    FAIL_TO_PASS: z.union([z.string(), z.array(z.string())]).optional(),
    PASS_TO_PASS: z.union([z.string(), z.array(z.string())]).optional(),
  })
  .passthrough();

export type SweBenchRawInstance = z.infer<typeof SweBenchRawInstanceSchema>;

export interface AgentVisibleSweBenchInstance {
  readonly instanceId: string;
  readonly repo: string;
  readonly baseCommit: string;
  readonly problemStatement: string;
  readonly hintsText?: string;
  readonly dockerImage: string;
}

export const FORBIDDEN_AGENT_FIELDS = [
  "patch",
  "test_patch",
  "FAIL_TO_PASS",
  "PASS_TO_PASS",
] as const;

/**
 * Resolves the official SWE-bench Docker image name for an instance unless an
 * explicit image tag was supplied in the dataset record.
 */
export function resolveSweBenchDockerImage(
  instance: Pick<SweBenchRawInstance, "instance_id" | "docker_image">,
): string {
  if (instance.docker_image && instance.docker_image.trim().length > 0) {
    return instance.docker_image.trim();
  }
  const normalized = instance.instance_id.replace("__", "_1776_").toLowerCase();
  return `swebench/sweb.eval.x86_64.${normalized}:latest`;
}

/**
 * Strips gold `patch`, `test_patch`, `FAIL_TO_PASS`, and `PASS_TO_PASS` so the
 * agent only receives the problem statement and repository base commit.
 */
export function sanitizeInstanceForAgent(
  raw: SweBenchRawInstance,
): AgentVisibleSweBenchInstance {
  const parsed = SweBenchRawInstanceSchema.parse(raw);
  return Object.freeze({
    instanceId: parsed.instance_id,
    repo: parsed.repo,
    baseCommit: parsed.base_commit,
    problemStatement: parsed.problem_statement,
    ...(parsed.hints_text !== undefined ? { hintsText: parsed.hints_text } : {}),
    dockerImage: resolveSweBenchDockerImage(parsed),
  });
}

function collectStringsAndCheckForbiddenKeys(
  value: unknown,
  outStrings: string[],
  seen = new Set<unknown>(),
): void {
  if (typeof value === "string") {
    outStrings.push(value);
    return;
  }
  if (typeof value !== "object" || value === null || seen.has(value)) return;
  seen.add(value);
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStringsAndCheckForbiddenKeys(item, outStrings, seen);
    }
    return;
  }
  const obj = value as Record<string, unknown>;
  for (const forbidden of FORBIDDEN_AGENT_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(obj, forbidden)) {
      throw new Error(
        `anti-leakage violation: forbidden key "${forbidden}" present in agent payload`,
      );
    }
  }
  for (const child of Object.values(obj)) {
    collectStringsAndCheckForbiddenKeys(child, outStrings, seen);
  }
}

/**
 * Runtime fail-closed check verifying that an agent payload contains no
 * forbidden gold/test-patch keys (at any nesting depth) and does not leak
 * non-trivial gold/test patch hunks from the source record.
 */
export function assertNoGoldLeak(
  agentPayload: unknown,
  rawSource?: Pick<
    SweBenchRawInstance,
    "patch" | "test_patch" | "FAIL_TO_PASS" | "PASS_TO_PASS"
  >,
): void {
  const stringValues: string[] = [];
  collectStringsAndCheckForbiddenKeys(agentPayload, stringValues);
  if (!rawSource) return;

  for (const field of ["patch", "test_patch"] as const) {
    const val = rawSource[field]?.trim();
    if (!val || val.length < 20) continue;
    for (const str of stringValues) {
      if (str.includes(val)) {
        throw new Error(
          `anti-leakage violation: raw "${field}" content leaked into agent payload`,
        );
      }
    }
  }
  // Also guard against leaking FAIL_TO_PASS test identifiers into agent payload.
  const f2pItems = Array.isArray(rawSource.FAIL_TO_PASS)
    ? rawSource.FAIL_TO_PASS
    : typeof rawSource.FAIL_TO_PASS === "string"
      ? [rawSource.FAIL_TO_PASS]
      : [];
  for (const testId of f2pItems) {
    const trimmed = testId.trim();
    if (trimmed.length < 12) continue;
    for (const str of stringValues) {
      if (str.includes(trimmed)) {
        throw new Error(
          `anti-leakage violation: FAIL_TO_PASS identifier leaked into agent payload`,
        );
      }
    }
  }
}

/* -------------------------------------------------------------------------- */
/*  Official preds.jsonl + Telemetry Sidecar (Crash-Safe Per-Instance Fsync)  */
/* -------------------------------------------------------------------------- */

export const SweBenchPredictionSchema = z
  .object({
    instance_id: z.string().trim().min(3).max(200),
    model_name_or_path: z.string().trim().min(1).max(200),
    model_patch: z.string(),
  })
  .strict();

export type SweBenchPrediction = z.infer<typeof SweBenchPredictionSchema>;

export const SweBenchInstanceTelemetrySchema = z
  .object({
    instance_id: z.string().trim().min(3).max(200),
    subsetHash: z.string().regex(/^[0-9a-f]{64}$/),
    model_name_or_path: z.string().trim().min(1).max(200),
    turns: z.number().int().min(0),
    tokens: TokenBreakdownSchema,
    endReason: z.string().min(1).max(80),
    elapsedMs: z.number().int().min(0),
    patchBytes: z.number().int().min(0),
    recordedAt: z.string().min(1),
  })
  .strict();

export type SweBenchInstanceTelemetry = z.infer<
  typeof SweBenchInstanceTelemetrySchema
>;

function appendJsonlFsync(filePath: string, payload: unknown): void {
  fs.mkdirSync(path.dirname(path.resolve(filePath)), { recursive: true });
  const fd = fs.openSync(filePath, "a", 0o600);
  try {
    fs.writeSync(fd, `${JSON.stringify(payload)}\n`, null, "utf8");
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

export function appendPredictionFsync(
  predsPath: string,
  prediction: SweBenchPrediction,
): void {
  const validated = SweBenchPredictionSchema.parse(prediction);
  appendJsonlFsync(predsPath, validated);
}

export function appendInstanceTelemetryFsync(
  telemetryPath: string,
  telemetry: SweBenchInstanceTelemetry,
): void {
  const validated = SweBenchInstanceTelemetrySchema.parse(telemetry);
  appendJsonlFsync(telemetryPath, validated);
}

export function loadCompletedPredictions(predsPath: string): {
  readonly predictions: Map<string, SweBenchPrediction>;
  readonly corruptedLines: number;
} {
  let raw: string;
  try {
    raw = fs.readFileSync(predsPath, "utf8");
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { code?: unknown }).code
        : undefined;
    if (code === "ENOENT") {
      return { predictions: new Map(), corruptedLines: 0 };
    }
    throw err;
  }

  const predictions = new Map<string, SweBenchPrediction>();
  let corruptedLines = 0;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const checked = SweBenchPredictionSchema.safeParse(parsed);
      if (checked.success) {
        predictions.set(checked.data.instance_id, checked.data);
      } else {
        corruptedLines += 1;
      }
    } catch {
      corruptedLines += 1;
    }
  }
  return { predictions, corruptedLines };
}

export function loadInstanceTelemetry(telemetryPath: string): {
  readonly byInstanceId: Map<string, SweBenchInstanceTelemetry>;
  readonly corruptedLines: number;
} {
  let raw: string;
  try {
    raw = fs.readFileSync(telemetryPath, "utf8");
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { code?: unknown }).code
        : undefined;
    if (code === "ENOENT") {
      return { byInstanceId: new Map(), corruptedLines: 0 };
    }
    throw err;
  }

  const byInstanceId = new Map<string, SweBenchInstanceTelemetry>();
  let corruptedLines = 0;
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      const checked = SweBenchInstanceTelemetrySchema.safeParse(parsed);
      if (checked.success) {
        byInstanceId.set(checked.data.instance_id, checked.data);
      } else {
        corruptedLines += 1;
      }
    } catch {
      corruptedLines += 1;
    }
  }
  return { byInstanceId, corruptedLines };
}

/* -------------------------------------------------------------------------- */
/*  Headless Docker Execution Builder & Git Diff Extraction                   */
/* -------------------------------------------------------------------------- */

export interface DockerHeadlessRunOptions {
  readonly instance: AgentVisibleSweBenchInstance;
  readonly doppoDistHostDir: string;
  readonly taskPayloadHostFile: string;
  readonly outputPatchHostDir: string;
  readonly containerRepoDir?: string;
  readonly networkMode?: "none" | "bridge";
  readonly extraEnvNames?: readonly string[];
  readonly timeoutSec?: number;
}

/**
 * Builds deterministic `docker run` arguments to execute doppo headless inside
 * an instance's official SWE-bench container and capture `git diff` into a
 * mounted output directory. Never mounts the host doppo repo read-write.
 */
export function buildHeadlessDockerArgs(
  opts: DockerHeadlessRunOptions,
): string[] {
  const containerRepoDir = opts.containerRepoDir ?? "/testbed";
  if (
    !/^\/[A-Za-z0-9._/-]+$/.test(containerRepoDir) ||
    containerRepoDir.split("/").includes("..")
  ) {
    throw new Error(
      `invalid containerRepoDir "${containerRepoDir}": must be a clean absolute POSIX path without spaces or traversal`,
    );
  }
  const networkMode = opts.networkMode ?? "none";
  const doppoDistAbs = path.resolve(opts.doppoDistHostDir);
  const taskFileAbs = path.resolve(opts.taskPayloadHostFile);
  const outDirAbs = path.resolve(opts.outputPatchHostDir);

  const args: string[] = [
    "run",
    "--rm",
    "--network",
    networkMode,
    "-v",
    `${doppoDistAbs}:/opt/doppo:ro`,
    "-v",
    `${taskFileAbs}:/tmp/doppo-task.json:ro`,
    "-v",
    `${outDirAbs}:/tmp/doppo-out:rw`,
    "-w",
    containerRepoDir,
  ];

  // Forward only explicitly allowlisted env names (values come from host env at spawn time, never logged).
  for (const envName of opts.extraEnvNames ?? []) {
    if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(envName)) {
      args.push("-e", envName);
    }
  }

  // `-w containerRepoDir` already sets the container working directory safely
  // without shell interpolation.
  const innerCmd = [
    "set -eu",
    "node /opt/doppo/cli.js --headless --task-file /tmp/doppo-task.json",
    "git diff --binary > /tmp/doppo-out/model.patch",
  ].join(" && ");

  args.push(opts.instance.dockerImage, "sh", "-lc", innerCmd);
  return args;
}

/**
 * Extracts `git diff` from a workspace directory as the prediction's
 * `model_patch`. Throws loudly if `git` fails.
 */
export function extractGitDiffPatch(repoDir: string): string {
  return execFileSync("git", ["diff", "--binary"], {
    cwd: repoDir,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
}

export interface SweBenchInstanceExecutionResult {
  readonly modelPatch: string;
  readonly turns: number;
  readonly tokens: TokenBreakdown;
  readonly endReason: string;
  readonly elapsedMs: number;
}

export type SweBenchInstanceExecutor = (
  instance: AgentVisibleSweBenchInstance,
) => Promise<SweBenchInstanceExecutionResult>;

export interface RunSweBenchSubsetOptions {
  readonly subset: LoadedSweBenchSubset;
  readonly rawInstances: readonly SweBenchRawInstance[];
  readonly modelNameOrPath: string;
  readonly predsPath: string;
  readonly telemetryPath: string;
  readonly executor: SweBenchInstanceExecutor;
  readonly resume?: boolean;
}

export interface RunSweBenchSubsetSummary {
  readonly subsetHash: string;
  readonly totalInSubset: number;
  readonly skippedResumed: number;
  readonly executedNow: number;
  readonly predsPath: string;
  readonly telemetryPath: string;
}

/**
 * Runs the fixed SWE-bench Verified subset, enforcing anti-leakage sanitization,
 * per-instance `fsync` writing of `preds.jsonl` & telemetry, and automatic
 * resume skipping already completed instances.
 */
export async function runSweBenchSubset(
  opts: RunSweBenchSubsetOptions,
): Promise<RunSweBenchSubsetSummary> {
  const byId = new Map<string, SweBenchRawInstance>();
  for (const inst of opts.rawInstances) {
    byId.set(inst.instance_id, inst);
  }

  const resume = opts.resume !== false;
  const completed = resume
    ? loadCompletedPredictions(opts.predsPath).predictions
    : new Map<string, SweBenchPrediction>();

  let skippedResumed = 0;
  let executedNow = 0;

  for (const id of opts.subset.manifest.instanceIds) {
    if (completed.has(id)) {
      skippedResumed += 1;
      continue;
    }
    const raw = byId.get(id);
    if (!raw) {
      throw new Error(
        `missing raw SWE-bench instance "${id}" required by subset ${opts.subset.subsetHash.slice(0, 12)}`,
      );
    }
    const sanitized = sanitizeInstanceForAgent(raw);
    assertNoGoldLeak(sanitized, raw);

    const execResult = await opts.executor(sanitized);

    appendPredictionFsync(opts.predsPath, {
      instance_id: sanitized.instanceId,
      model_name_or_path: opts.modelNameOrPath,
      model_patch: execResult.modelPatch,
    });
    appendInstanceTelemetryFsync(opts.telemetryPath, {
      instance_id: sanitized.instanceId,
      subsetHash: opts.subset.subsetHash,
      model_name_or_path: opts.modelNameOrPath,
      turns: execResult.turns,
      tokens: execResult.tokens,
      endReason: execResult.endReason,
      elapsedMs: execResult.elapsedMs,
      patchBytes: Buffer.byteLength(execResult.modelPatch, "utf8"),
      recordedAt: new Date().toISOString(),
    });
    executedNow += 1;
  }

  return {
    subsetHash: opts.subset.subsetHash,
    totalInSubset: opts.subset.manifest.instanceIds.length,
    skippedResumed,
    executedNow,
    predsPath: opts.predsPath,
    telemetryPath: opts.telemetryPath,
  };
}

/* -------------------------------------------------------------------------- */
/*  External Grading Delegation, Import, & Flip Detection                     */
/* -------------------------------------------------------------------------- */

export type ExternalGraderBackend = "official-harness" | "sb-cli" | "modal";

export function buildExternalGradingCommand(opts: {
  readonly backend: ExternalGraderBackend;
  readonly dataset: string;
  readonly predsPath: string;
  readonly runId: string;
  readonly instanceIds?: readonly string[];
}): { readonly command: string; readonly args: string[] } {
  if (opts.backend === "sb-cli") {
    return {
      command: "sb-cli",
      args: [
        "submit",
        opts.dataset,
        "test",
        "--predictions_path",
        opts.predsPath,
        "--run_id",
        opts.runId,
      ],
    };
  }
  const baseArgs = [
    "-m",
    "swebench.harness.run_evaluation",
    "--dataset_name",
    opts.dataset,
    "--predictions_path",
    opts.predsPath,
    "--run_id",
    opts.runId,
  ];
  if (opts.backend === "modal") {
    baseArgs.push("--modal", "true");
  }
  if (opts.instanceIds && opts.instanceIds.length > 0) {
    baseArgs.push("--instance_ids", ...opts.instanceIds);
  }
  return { command: "python3", args: baseArgs };
}

/**
 * Supports both official `swebench.harness.run_evaluation` report JSON
 * (`resolved_ids` / `unresolved_ids` / `error_ids` / `empty_patch_ids`) and
 * `sb-cli` / Modal summary formats (`resolved_instances` / `results`).
 */
const OfficialHarnessReportSchema = z
  .object({
    resolved_ids: z.array(z.string()).default([]),
    unresolved_ids: z.array(z.string()).default([]),
    error_ids: z.array(z.string()).default([]),
    empty_patch_ids: z.array(z.string()).default([]),
  })
  .passthrough();

const SbCliReportSchema = z
  .object({
    resolved_instances: z.array(z.string()).optional(),
    unresolved_instances: z.array(z.string()).optional(),
    results: z
      .record(
        z.string(),
        z.object({
          resolved: z.boolean(),
        }),
      )
      .optional(),
  })
  .passthrough();

export const SweBenchGradedInstanceSchema = z
  .object({
    instanceId: z.string().min(1),
    passed: z.boolean(),
    gradingStatus: z.enum([
      "resolved",
      "unresolved",
      "error",
      "empty_patch",
      "missing_from_grader",
    ]),
    turns: z.number().int().min(0),
    tokens: TokenBreakdownSchema,
    endReason: z.string().min(1),
    elapsedMs: z.number().int().min(0),
  })
  .strict();

export type SweBenchGradedInstance = z.infer<
  typeof SweBenchGradedInstanceSchema
>;

export const SweBenchEvaluationReportSchema = z
  .object({
    schemaVersion: z.literal(1),
    createdAt: z.string().min(1),
    dataset: z.string().min(1),
    datasetVersion: z.string().min(1),
    subsetHash: z.string().regex(/^[0-9a-f]{64}$/),
    graderBackend: z.enum(["official-harness", "sb-cli", "modal"]),
    modelNameOrPath: z.string().min(1),
    totalInstances: z.number().int().min(1),
    resolvedCount: z.number().int().min(0),
    instances: z.array(SweBenchGradedInstanceSchema).min(1),
  })
  .strict();

export type SweBenchEvaluationReport = z.infer<
  typeof SweBenchEvaluationReportSchema
>;

function extractGradingSets(rawReport: unknown): {
  resolved: Set<string>;
  unresolved: Set<string>;
  errored: Set<string>;
  emptyPatch: Set<string>;
} {
  if (typeof rawReport !== "object" || rawReport === null) {
    throw new Error("external grading report must be a JSON object");
  }
  const resolved = new Set<string>();
  const unresolved = new Set<string>();
  const errored = new Set<string>();
  const emptyPatch = new Set<string>();

  if (
    "resolved_ids" in rawReport ||
    "unresolved_ids" in rawReport ||
    "error_ids" in rawReport
  ) {
    const parsed = OfficialHarnessReportSchema.parse(rawReport);
    for (const id of parsed.resolved_ids) resolved.add(id);
    for (const id of parsed.unresolved_ids) unresolved.add(id);
    for (const id of parsed.error_ids) errored.add(id);
    for (const id of parsed.empty_patch_ids) emptyPatch.add(id);
    return { resolved, unresolved, errored, emptyPatch };
  }

  const sb = SbCliReportSchema.parse(rawReport);
  if (sb.resolved_instances) {
    for (const id of sb.resolved_instances) resolved.add(id);
  }
  if (sb.unresolved_instances) {
    for (const id of sb.unresolved_instances) unresolved.add(id);
  }
  if (sb.results) {
    for (const [id, entry] of Object.entries(sb.results)) {
      if (entry.resolved) resolved.add(id);
      else unresolved.add(id);
    }
  }
  if (resolved.size === 0 && unresolved.size === 0) {
    throw new Error(
      "external grading report contains neither resolved_ids/unresolved_ids nor sb-cli results",
    );
  }
  return { resolved, unresolved, errored, emptyPatch };
}

const ZERO_TOKENS: TokenBreakdown = {
  uncachedInputTokens: 0,
  cachedInputTokens: 0,
  outputTokens: 0,
  totalTokens: 0,
};

/**
 * Imports an external SWE-bench grading report JSON and merges it with
 * per-instance telemetry (turns + separated cached/uncached/output tokens).
 */
export function importExternalGradingReport(input: {
  readonly subset: LoadedSweBenchSubset;
  readonly externalReport: unknown;
  readonly graderBackend: ExternalGraderBackend;
  readonly modelNameOrPath: string;
  readonly telemetryByInstanceId?: ReadonlyMap<string, SweBenchInstanceTelemetry>;
  readonly createdAt?: string;
}): SweBenchEvaluationReport {
  const { resolved, unresolved, errored, emptyPatch } = extractGradingSets(
    input.externalReport,
  );
  const manifestSet = new Set(input.subset.manifest.instanceIds);
  const foreignIds = [
    ...resolved,
    ...unresolved,
    ...errored,
    ...emptyPatch,
  ].filter((id) => !manifestSet.has(id));
  if (foreignIds.length > 0) {
    throw new Error(
      `external grading report contains instance_id(s) outside subset ${input.subset.subsetHash.slice(0, 12)}: ${foreignIds.slice(0, 5).join(", ")}`,
    );
  }

  const instances: SweBenchGradedInstance[] = input.subset.manifest.instanceIds.map(
    (id) => {
      const tel = input.telemetryByInstanceId?.get(id);
      let gradingStatus: SweBenchGradedInstance["gradingStatus"];
      if (resolved.has(id)) gradingStatus = "resolved";
      else if (emptyPatch.has(id)) gradingStatus = "empty_patch";
      else if (errored.has(id)) gradingStatus = "error";
      else if (unresolved.has(id)) gradingStatus = "unresolved";
      else gradingStatus = "missing_from_grader";

      return {
        instanceId: id,
        passed: gradingStatus === "resolved",
        gradingStatus,
        turns: tel?.turns ?? 0,
        tokens: tel?.tokens ?? { ...ZERO_TOKENS },
        endReason: tel?.endReason ?? "unknown",
        elapsedMs: tel?.elapsedMs ?? 0,
      };
    },
  );

  return SweBenchEvaluationReportSchema.parse({
    schemaVersion: 1,
    createdAt: input.createdAt ?? new Date().toISOString(),
    dataset: input.subset.manifest.dataset,
    datasetVersion: input.subset.manifest.version,
    subsetHash: input.subset.subsetHash,
    graderBackend: input.graderBackend,
    modelNameOrPath: input.modelNameOrPath,
    totalInstances: instances.length,
    resolvedCount: instances.filter((i) => i.passed).length,
    instances,
  });
}

export interface SweBenchFlipComparison {
  readonly subsetHash: string;
  readonly regressions: readonly string[];
  readonly fixes: readonly string[];
  readonly unchangedPass: readonly string[];
  readonly unchangedFail: readonly string[];
  readonly medianTurnsBefore: number;
  readonly medianTurnsAfter: number;
  readonly medianTokensBefore: number;
  readonly medianTokensAfter: number;
}

function medianOf(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid]!;
  return (sorted[mid - 1]! + sorted[mid]!) / 2;
}

/**
 * Compares two SWE-bench evaluation reports on the exact same `subsetHash` and
 * returns the pass/fail flip lists (`regressions`, `fixes`) and median
 * turns/tokens changes. Fails closed on subsetHash mismatch.
 */
export function compareSweBenchReports(
  previous: SweBenchEvaluationReport,
  current: SweBenchEvaluationReport,
): SweBenchFlipComparison {
  if (previous.subsetHash !== current.subsetHash) {
    throw new Error(
      `subsetHash mismatch: previous=${previous.subsetHash.slice(0, 12)} vs current=${current.subsetHash.slice(0, 12)} (cannot compare different subsets)`,
    );
  }
  if (previous.instances.length !== current.instances.length) {
    throw new Error(
      `instance count mismatch: previous=${previous.instances.length} vs current=${current.instances.length} despite matching subsetHash`,
    );
  }
  const prevById = new Map(previous.instances.map((i) => [i.instanceId, i]));
  const regressions: string[] = [];
  const fixes: string[] = [];
  const unchangedPass: string[] = [];
  const unchangedFail: string[] = [];

  for (const cur of current.instances) {
    const prev = prevById.get(cur.instanceId);
    if (!prev) {
      throw new Error(
        `instance "${cur.instanceId}" missing in previous report despite matching subsetHash`,
      );
    }
    if (prev.passed && !cur.passed) regressions.push(cur.instanceId);
    else if (!prev.passed && cur.passed) fixes.push(cur.instanceId);
    else if (prev.passed && cur.passed) unchangedPass.push(cur.instanceId);
    else unchangedFail.push(cur.instanceId);
  }

  return {
    subsetHash: current.subsetHash,
    regressions,
    fixes,
    unchangedPass,
    unchangedFail,
    medianTurnsBefore: medianOf(previous.instances.map((i) => i.turns)),
    medianTurnsAfter: medianOf(current.instances.map((i) => i.turns)),
    medianTokensBefore: medianOf(
      previous.instances.map((i) => i.tokens.totalTokens),
    ),
    medianTokensAfter: medianOf(
      current.instances.map((i) => i.tokens.totalTokens),
    ),
  };
}

/* -------------------------------------------------------------------------- */
/*  1-Instance Gold-Patch Grading Path Smoke Verification                     */
/* -------------------------------------------------------------------------- */

/**
 * Verifies the end-to-end gold-patch -> `git diff` -> `preds.jsonl` -> external
 * grading report import path inside an isolated disposable temp repo under
 * `os.tmpdir()/doppo-swebench-smoke-*`. Safely validates path before cleanup.
 */
export async function runGoldPatchGradingPathSmoke(input: {
  readonly instanceId: string;
  readonly repo: string;
  readonly baseFiles: Readonly<Record<string, string>>;
  readonly goldPatch: string;
  readonly modelNameOrPath?: string;
  readonly externalGradeFn?: (
    predsPath: string,
    instanceId: string,
  ) => Promise<unknown>;
}): Promise<{
  readonly extractedPatch: string;
  readonly report: SweBenchEvaluationReport;
  readonly predsEntry: SweBenchPrediction;
}> {
  const tmpPrefix = path.join(os.tmpdir(), "doppo-swebench-smoke-");
  const workRoot = fs.mkdtempSync(tmpPrefix);
  const resolvedWorkRoot = fs.realpathSync(workRoot);
  const resolvedTmp = fs.realpathSync(os.tmpdir());
  const repoDir = path.join(resolvedWorkRoot, "repo");
  const predsPath = path.join(resolvedWorkRoot, "preds.jsonl");
  const telemetryPath = path.join(resolvedWorkRoot, "telemetry.jsonl");

  try {
    fs.mkdirSync(repoDir, { recursive: true });
    execFileSync("git", ["init", "-q"], { cwd: repoDir });
    execFileSync("git", ["config", "user.email", "smoke@doppo.local"], {
      cwd: repoDir,
    });
    execFileSync("git", ["config", "user.name", "doppo-smoke"], {
      cwd: repoDir,
    });

    for (const [rel, content] of Object.entries(input.baseFiles)) {
      const abs = path.join(repoDir, rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content, "utf8");
    }
    execFileSync("git", ["add", "."], { cwd: repoDir });
    execFileSync("git", ["commit", "-q", "-m", "base"], { cwd: repoDir });
    const baseCommit = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: repoDir,
      encoding: "utf8",
    }).trim();

    const subsetManifest: SweBenchSubsetManifest = {
      schemaVersion: 1,
      dataset: "princeton-nlp/SWE-bench_Verified",
      version: "gold-smoke-v1",
      instanceIds: [input.instanceId],
    };
    const subset: LoadedSweBenchSubset = {
      manifest: subsetManifest,
      subsetHash: computeSubsetHash(subsetManifest),
    };

    const rawInstance: SweBenchRawInstance = {
      instance_id: input.instanceId,
      repo: input.repo,
      base_commit: baseCommit,
      problem_statement: "Fix bug verified by gold patch smoke path.",
      patch: input.goldPatch,
      test_patch: "diff --git a/test_smoke.py b/test_smoke.py\n",
      FAIL_TO_PASS: ["test_smoke::test_fix"],
      PASS_TO_PASS: [],
    };

    // Apply gold patch inside disposable repo in the smoke harness (agent still
    // receives sanitized instance with gold/test_patch stripped).
    await runSweBenchSubset({
      subset,
      rawInstances: [rawInstance],
      modelNameOrPath: input.modelNameOrPath ?? "gold-patch-smoke",
      predsPath,
      telemetryPath,
      executor: async (sanitized) => {
        // Confirm sanitized agent view has no forbidden keys
        assertNoGoldLeak(sanitized, rawInstance);
        execFileSync("git", ["apply", "--whitespace=nowarn", "-"], {
          cwd: repoDir,
          input: input.goldPatch,
          encoding: "utf8",
        });
        const diff = extractGitDiffPatch(repoDir);
        return {
          modelPatch: diff,
          turns: 1,
          tokens: {
            uncachedInputTokens: 100,
            cachedInputTokens: 50,
            outputTokens: 30,
            totalTokens: 180,
          },
          endReason: "completed",
          elapsedMs: 10,
        };
      },
    });

    const loadedPreds = loadCompletedPredictions(predsPath);
    const predsEntry = loadedPreds.predictions.get(input.instanceId);
    if (!predsEntry || !predsEntry.model_patch.trim()) {
      throw new Error("gold-patch smoke failed to record non-empty model_patch");
    }

    const externalReport = input.externalGradeFn
      ? await input.externalGradeFn(predsPath, input.instanceId)
      : {
          resolved_ids: [input.instanceId],
          unresolved_ids: [],
          error_ids: [],
          empty_patch_ids: [],
        };

    const telemetry = loadInstanceTelemetry(telemetryPath).byInstanceId;
    const report = importExternalGradingReport({
      subset,
      externalReport,
      graderBackend: "official-harness",
      modelNameOrPath: input.modelNameOrPath ?? "gold-patch-smoke",
      telemetryByInstanceId: telemetry,
    });

    return {
      extractedPatch: predsEntry.model_patch,
      report,
      predsEntry,
    };
  } finally {
    // Destructive cleanup safety: verify cwd is outside target and target is
    // strictly inside os.tmpdir() with our disposable prefix.
    const cwd = fs.realpathSync(process.cwd());
    if (
      cwd === resolvedWorkRoot ||
      cwd.startsWith(`${resolvedWorkRoot}${path.sep}`)
    ) {
      throw new Error(
        `refusing cleanup while cwd (${cwd}) is inside disposable dir (${resolvedWorkRoot})`,
      );
    }
    const expectedPrefix = path.join(resolvedTmp, "doppo-swebench-smoke-");
    if (!resolvedWorkRoot.startsWith(expectedPrefix)) {
      throw new Error(
        `refusing cleanup of unexpected path: ${resolvedWorkRoot}`,
      );
    }
    fs.rmSync(resolvedWorkRoot, { recursive: true, force: false });
  }
}
