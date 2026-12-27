import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { validateBehavioralRubric } from "../src/core/behavioral-rubric.js";
import {
  adaptRegistryForModel,
  getModelProfile,
} from "../src/core/model-adapter.js";
import {
  appendFailureRoutingLog,
  approveOfflineVariantForAdoption,
  buildRubricInputFromFailureRoute,
  classifyFailureRoute,
  computeVariantHash,
  createOfflineCandidateVariant,
  evaluateOfflineVariantOnSplit,
  formatFailureRouteAsRubricEvidence,
  readFailureRoutingLog,
  type FailureRoutingLogEntry,
} from "../src/core/model-profile-variants.js";
import { Session } from "../src/core/session.js";
import {
  buildBenchmarkRunResult,
  buildBenchmarkSuiteReport,
  type BenchmarkSuiteReport,
} from "../src/observability/bench-eval.js";
import { createDefaultRegistry, type ToolContext } from "../src/tools/index.js";
import { createFindFilesTool } from "../src/tools/find-files.js";
import { createGrepSearchTool } from "../src/tools/grep-search.js";
import { createListDirTool } from "../src/tools/list-dir.js";
import { createReadFileTool } from "../src/tools/read-file.js";
import { createReadFilesTool } from "../src/tools/read-files.js";
import { createRepoOverviewTool } from "../src/tools/repo-overview.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-variants-test-"));
  tempDirs.push(dir);
  return dir;
}

function makeSuiteReport(opts: {
  taskIds: string[];
  successPerRun: boolean[][];
  turnsPerTask: number[];
  tokensPerTask: number[];
}): BenchmarkSuiteReport {
  const runs = opts.successPerRun.map((passedArr, idx) =>
    buildBenchmarkRunResult({
      runIndex: idx + 1,
      startedAt: new Date(2026, 0, 1, 0, idx).toISOString(),
      indentAbsorptions: 0,
      tasks: opts.taskIds.map((id, tIdx) => ({
        id,
        passed: passedArr[tIdx]!,
        endReason: passedArr[tIdx]! ? "completed" : "max_steps",
        turns: opts.turnsPerTask[tIdx]!,
        skippedModelCalls: 0,
        toolCalls: 2,
        toolErrors: passedArr[tIdx]! ? 0 : 1,
        failureCounts: {},
        circuitTrips: 0,
        tokens: {
          uncachedInputTokens: Math.floor(opts.tokensPerTask[tIdx]! * 0.6),
          cachedInputTokens: Math.floor(opts.tokensPerTask[tIdx]! * 0.2),
          outputTokens: Math.floor(opts.tokensPerTask[tIdx]! * 0.2),
          totalTokens: opts.tokensPerTask[tIdx]!,
        },
        elapsedMs: 100,
      })),
    }),
  );

  return buildBenchmarkSuiteReport({
    mode: "live",
    scenario: "live-gate",
    provider: "deepseek",
    model: "deepseek-chat",
    modelFamily: "deepseek",
    maxToolOutputChars: 16_000,
    taskIds: opts.taskIds,
    runs,
  });
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Theme 5: model profile variants, response_format, failure routing, and offline gate", () => {
  it("exposes deeply frozen versioned variants with deterministic hashes and non-mutating tool description overrides", () => {
    const deepseek = getModelProfile({
      provider: "deepseek",
      model: "deepseek-chat",
      compat_provider: "",
    });
    const claude = getModelProfile({
      provider: "anthropic-compatible",
      model: "claude-sonnet-5-5",
      compat_provider: "",
    });

    expect(Object.isFrozen(deepseek)).toBe(true);
    expect(Object.isFrozen(deepseek.variant)).toBe(true);
    expect(Object.isFrozen(deepseek.variant.promptFragments)).toBe(true);
    expect(Object.isFrozen(deepseek.variant.toolDescriptionOverrides)).toBe(true);

    expect(deepseek.variant.modelFamily).toBe("deepseek");
    expect(deepseek.variant.responseFormatDefault).toBe("concise");
    expect(claude.variant.responseFormatDefault).toBe("detailed");
    expect(deepseek.variant.variantHash).toMatch(/^[0-9a-f]{64}$/);
    expect(deepseek.variant.variantHash).toBe(
      computeVariantHash({
        version: deepseek.variant.version,
        modelFamily: deepseek.variant.modelFamily,
        promptFragments: deepseek.variant.promptFragments,
        toolDescriptionOverrides: deepseek.variant.toolDescriptionOverrides,
        responseFormatDefault: deepseek.variant.responseFormatDefault,
      }),
    );

    const baseReg = createDefaultRegistry();
    const baseReadDesc = baseReg.list().find((t) => t.name === "read_file")?.description;
    const adapted = adaptRegistryForModel(baseReg, deepseek);
    const adaptedReadDesc = adapted.list().find((t) => t.name === "read_file")?.description;
    expect(adaptedReadDesc).toContain("concise");
    expect(adaptedReadDesc).toContain("既定ツール");
    expect(adaptedReadDesc).toContain("bash より常にこちら");
    // Source registry MUST NOT be mutated
    expect(baseReg.list().find((t) => t.name === "read_file")?.description).toBe(baseReadDesc);
    expect(baseReadDesc).not.toBe(adaptedReadDesc);
  });

  it("switches read-family tools between concise and detailed via profile default and explicit response_format override", async () => {
    const dir = makeTempDir();
    // Create a 300-line file, multiple files, and searchable content
    const lines = Array.from({ length: 300 }, (_, i) => `export const line_${i + 1} = "${"x".repeat(200)}";`);
    fs.writeFileSync(path.join(dir, "big.ts"), lines.join("\n"), "utf8");
    for (let i = 0; i < 40; i += 1) {
      fs.writeFileSync(
        path.join(dir, `item_${String(i).padStart(2, "0")}.ts`),
        `export const matchMarker_${i} = "${"y".repeat(200)}";\n`,
        "utf8",
      );
    }

    const conciseCtx: ToolContext = {
      rootDir: dir,
      session: new Session(),
      abortSignal: new AbortController().signal,
      defaultResponseFormat: "concise",
    };
    const detailedCtx: ToolContext = {
      rootDir: dir,
      session: new Session(),
      abortSignal: new AbortController().signal,
      defaultResponseFormat: "detailed",
    };

    // read_file: concise truncates earlier than detailed; explicit response_format overrides default
    const readTool = createReadFileTool();
    const rfConcise = await readTool.execute({ path: "big.ts" }, conciseCtx);
    const rfDetailed = await readTool.execute({ path: "big.ts" }, detailedCtx);
    const rfOverride = await readTool.execute(
      { path: "big.ts", response_format: "detailed" },
      conciseCtx,
    );
    expect(rfConcise.ok).toBe(true);
    expect(rfDetailed.ok).toBe(true);
    expect(rfConcise.output.length).toBeLessThan(rfDetailed.output.length);
    expect(rfOverride.output.length).toBe(rfDetailed.output.length);

    // read_files: concise uses tighter default per-file lines & total budget
    const readFiles = createReadFilesTool();
    const rfsConcise = await readFiles.execute({ paths: ["big.ts"] }, conciseCtx);
    const rfsDetailed = await readFiles.execute({ paths: ["big.ts"] }, detailedCtx);
    expect(rfsConcise.output.length).toBeLessThan(rfsDetailed.output.length);

    // grep_search: concise caps default hits at 20 and line chars at 140
    const grepTool = createGrepSearchTool();
    const gConcise = await grepTool.execute({ pattern: "matchMarker_" }, conciseCtx);
    const gDetailed = await grepTool.execute({ pattern: "matchMarker_" }, detailedCtx);
    expect(gConcise.output).toContain("truncated at 20");
    expect(gDetailed.output).not.toContain("truncated at 20");
    expect(gConcise.output.length).toBeLessThan(gDetailed.output.length);

    // find_files: concise caps default matches at 30
    const findTool = createFindFilesTool();
    const fConcise = await findTool.execute({ pattern: "*.ts" }, conciseCtx);
    const fDetailed = await findTool.execute({ pattern: "*.ts" }, detailedCtx);
    expect(fConcise.output).toContain("truncated at 30");
    expect(fDetailed.output).not.toContain("truncated at 30");

    // list_dir: concise omits size column padding
    const listTool = createListDirTool();
    const lConcise = await listTool.execute({ path: "." }, conciseCtx);
    const lDetailed = await listTool.execute({ path: "." }, detailedCtx);
    expect(lConcise.output).toContain("file big.ts");
    expect(lDetailed.output).toMatch(/file\s+\d+\s+big\.ts/);

    // repo_overview: concise skips redundant regex exports section when Repo Map is present
    const overviewTool = createRepoOverviewTool();
    const oConcise = await overviewTool.execute({}, conciseCtx);
    const oDetailed = await overviewTool.execute({}, detailedCtx);
    expect(oConcise.output).toContain("=== Repo Map");
    expect(oConcise.output).not.toContain("=== 主要エクスポート");
    expect(oDetailed.output).toContain("=== 主要エクスポート");
  });

  it("classifies benchmark failures into 4 routes, persists JSONL log, and connects directly to Behavioral Rubric evidence", () => {
    const dir = makeTempDir();
    const logPath = path.join(dir, "failure-routing.jsonl");
    const variantHash = getModelProfile({
      provider: "deepseek",
      model: "deepseek-chat",
      compat_provider: "",
    }).variant.variantHash;

    expect(
      classifyFailureRoute({
        endReason: "completed",
        failureCategories: { guard_rejected: 2 },
      }).category,
    ).toBe("tool-boundary-middleware");

    expect(
      classifyFailureRoute({
        endReason: "completed",
        failureCategories: { invalid_args: 1 },
      }).category,
    ).toBe("tool-description");

    expect(
      classifyFailureRoute({
        endReason: "max_steps",
        turns: 15,
        maxSteps: 15,
      }).category,
    ).toBe("model-limit");

    const promptRoute = classifyFailureRoute({
      endReason: "completed",
      toolErrors: 0,
      error: "verification failed: expected 42 got 41",
    });
    expect(promptRoute.category).toBe("prompt");

    const entry: FailureRoutingLogEntry = {
      ts: "2026-12-27T08:00:00.000Z",
      runId: "bench-run-42",
      taskId: "he-02-multi-file-refactor",
      modelFamily: "deepseek",
      variantHash,
      category: promptRoute.category,
      endReason: "completed",
      failureCategories: {},
      reason: promptRoute.reason,
    };
    appendFailureRoutingLog(logPath, entry);

    const loaded = readFailureRoutingLog(logPath);
    expect(loaded.corruptedLines).toBe(0);
    expect(loaded.entries).toHaveLength(1);
    expect(loaded.entries[0]?.category).toBe("prompt");

    const evidence = formatFailureRouteAsRubricEvidence(entry);
    expect(evidence).toContain("failure-route[prompt]");
    expect(evidence).toContain("he-02-multi-file-refactor");
    expect(evidence).toContain(variantHash.slice(0, 12));

    const rubricInput = buildRubricInputFromFailureRoute(entry, {
      id: "r-he02-prompt",
      title: "Verify arithmetic invariant before final summary",
      goal: "Run frozen verification after every refactor edit and inspect full diff before concluding",
      appliesWhen: "Multi-file TypeScript refactors where unit assertions depend on shared helper values",
      boundary: "Do not invent custom assertion scripts or weaken existing unit tests",
      structural: {
        proposal: "Enforce frozen verification pass hash freshness gate before allowing endReason=completed",
        target: "src/core/verification-freeze.ts",
      },
      guidance: {
        proposal: "Add concise reminder fragment to verify refactored return value against test fixture",
        target: "src/core/model-adapter.ts",
      },
      selected: "structural",
      rationale: "Structural gate prevents silent unverified completion mechanically across all model families",
    });

    const validated = validateBehavioralRubric(rubricInput);
    expect(validated.ok).toBe(true);
  });

  it("enforces offline-only repair -> gate -> single-touch held-out -> human approval workflow and rejects invariant bypasses", () => {
    const base = getModelProfile({
      provider: "deepseek",
      model: "deepseek-chat",
      compat_provider: "",
    }).variant;

    // Reject full system prompt replacement
    const fullPromptRejected = createOfflineCandidateVariant(base, {
      version: "1.1.0",
      promptFragments: ["<role>Completely separate system prompt</role>"],
      repairRationale: "Attempting to replace entire system prompt for deepseek",
    });
    expect(fullPromptRejected.ok).toBe(false);
    if (!fullPromptRejected.ok) {
      expect(fullPromptRejected.code).toBe("full_prompt_replacement_forbidden");
    }

    // Reject tool override dropping required safety anchors
    const weakenedOverride = createOfflineCandidateVariant(base, {
      version: "1.1.0",
      toolDescriptionOverrides: {
        read_file: "Just read a file quickly.",
      },
      repairRationale: "Shortening read_file description for deepseek tokens",
    });
    expect(weakenedOverride.ok).toBe(false);
    if (!weakenedOverride.ok) {
      expect(weakenedOverride.code).toBe("tool_override_weakens_invariant");
    }

    // Valid offline candidate (fragment-only + invariant-preserving override)
    const created = createOfflineCandidateVariant(base, {
      version: "1.1.0",
      promptFragments: [
        ...base.promptFragments,
        "- find_symbol / references_of で定義箇所を絞ってから read_file(offset/limit) で読む。",
      ],
      repairRationale: "Observed excessive full-file reads on hard-dev repair tasks",
    });
    expect(created.ok).toBe(true);
    if (!created.ok) return;

    let state = created.state;

    // Held-out MUST be rejected before gate passes
    const prematureHeldOut = evaluateOfflineVariantOnSplit(state, {
      split: "held-out",
      baselineReport: makeSuiteReport({
        taskIds: ["h1", "h2"],
        successPerRun: [[true, false], [true, false], [true, false]],
        turnsPerTask: [8, 12],
        tokensPerTask: [4000, 5000],
      }),
      candidateReport: makeSuiteReport({
        taskIds: ["h1", "h2"],
        successPerRun: [[true, true], [true, true], [true, true]],
        turnsPerTask: [6, 8],
        tokensPerTask: [3000, 3500],
      }),
    });
    expect(prematureHeldOut.ok).toBe(false);
    if (!prematureHeldOut.ok) {
      expect(prematureHeldOut.code).toBe("gate_not_passed");
    }

    // Repair split evaluation alone cannot allow adoption
    const repairRes = evaluateOfflineVariantOnSplit(state, {
      split: "repair",
      baselineReport: makeSuiteReport({
        taskIds: ["r1", "r2"],
        successPerRun: [[true, false]],
        turnsPerTask: [10, 12],
        tokensPerTask: [5000, 6000],
      }),
      candidateReport: makeSuiteReport({
        taskIds: ["r1", "r2"],
        successPerRun: [[true, true]],
        turnsPerTask: [6, 7],
        tokensPerTask: [3000, 3500],
      }),
    });
    expect(repairRes.ok).toBe(true);
    if (!repairRes.ok) return;
    state = repairRes.state;
    expect(
      approveOfflineVariantForAdoption(state, {
        approvedBy: "vicky",
        rationale: "Trying to skip gate and held-out",
      }).ok,
    ).toBe(false);

    // Gate split with <3 runs fails closed (`insufficient_runs`)
    const gateTooFew = evaluateOfflineVariantOnSplit(state, {
      split: "gate",
      baselineReport: makeSuiteReport({
        taskIds: ["g1", "g2"],
        successPerRun: [[true, false], [true, false]],
        turnsPerTask: [10, 12],
        tokensPerTask: [5000, 6000],
      }),
      candidateReport: makeSuiteReport({
        taskIds: ["g1", "g2"],
        successPerRun: [[true, true], [true, true]],
        turnsPerTask: [6, 7],
        tokensPerTask: [3000, 3500],
      }),
    });
    expect(gateTooFew.ok).toBe(true);
    if (!gateTooFew.ok) return;
    expect(gateTooFew.gateResult?.verdict).toBe("insufficient_runs");
    expect(gateTooFew.state.gatePassed).toBe(false);

    // Gate split with 3+ runs & significant improvement passes
    const gatePass = evaluateOfflineVariantOnSplit(state, {
      split: "gate",
      baselineReport: makeSuiteReport({
        taskIds: ["g1", "g2"],
        successPerRun: [
          [true, false],
          [false, false],
          [true, false],
          [false, false],
        ],
        turnsPerTask: [10, 12],
        tokensPerTask: [5000, 6000],
      }),
      candidateReport: makeSuiteReport({
        taskIds: ["g1", "g2"],
        successPerRun: [
          [true, true],
          [true, true],
          [true, true],
          [true, true],
        ],
        turnsPerTask: [6, 7],
        tokensPerTask: [2800, 3100],
      }),
    });
    expect(gatePass.ok).toBe(true);
    if (!gatePass.ok) return;
    expect(gatePass.gateResult?.verdict).toBe("improved");
    expect(gatePass.state.gatePassed).toBe(true);
    state = gatePass.state;

    // Single-touch held-out evaluation succeeds ONCE (remember pre-held-out state to verify ledger replay defense)
    const preHeldOutState = state;
    const heldOutPass = evaluateOfflineVariantOnSplit(state, {
      split: "held-out",
      baselineReport: makeSuiteReport({
        taskIds: ["h1", "h2"],
        successPerRun: [
          [true, false],
          [false, false],
          [true, false],
        ],
        turnsPerTask: [10, 12],
        tokensPerTask: [5200, 6100],
      }),
      candidateReport: makeSuiteReport({
        taskIds: ["h1", "h2"],
        successPerRun: [
          [true, true],
          [true, true],
          [true, true],
        ],
        turnsPerTask: [6, 7],
        tokensPerTask: [2900, 3200],
      }),
    });
    expect(heldOutPass.ok).toBe(true);
    if (!heldOutPass.ok) return;
    expect(heldOutPass.gateResult?.verdict).toBe("improved");
    expect(heldOutPass.state.heldOutConsumed).toBe(true);
    state = heldOutPass.state;

    // Touching held-out a second time MUST be refused mechanically — even when replaying preHeldOutState!
    const replayHeldOut = evaluateOfflineVariantOnSplit(preHeldOutState, {
      split: "held-out",
      baselineReport: makeSuiteReport({
        taskIds: ["h1", "h2"],
        successPerRun: [[true, false], [true, false], [true, false]],
        turnsPerTask: [10, 12],
        tokensPerTask: [5200, 6100],
      }),
      candidateReport: makeSuiteReport({
        taskIds: ["h1", "h2"],
        successPerRun: [[true, true], [true, true], [true, true]],
        turnsPerTask: [6, 7],
        tokensPerTask: [2900, 3200],
      }),
    });
    expect(replayHeldOut.ok).toBe(false);
    if (!replayHeldOut.ok) {
      expect(replayHeldOut.code).toBe("held_out_already_consumed");
    }

    const secondHeldOut = evaluateOfflineVariantOnSplit(state, {
      split: "held-out",
      baselineReport: makeSuiteReport({
        taskIds: ["h1", "h2"],
        successPerRun: [[true, false], [true, false], [true, false]],
        turnsPerTask: [10, 12],
        tokensPerTask: [5200, 6100],
      }),
      candidateReport: makeSuiteReport({
        taskIds: ["h1", "h2"],
        successPerRun: [[true, true], [true, true], [true, true]],
        turnsPerTask: [6, 7],
        tokensPerTask: [2900, 3200],
      }),
    });
    expect(secondHeldOut.ok).toBe(false);
    if (!secondHeldOut.ok) {
      expect(secondHeldOut.code).toBe("held_out_already_consumed");
    }

    // Adoption without human approver fails closed
    const unapproved = approveOfflineVariantForAdoption(state, {
      approvedBy: "   ",
      rationale: "Automated promotion attempt",
    });
    expect(unapproved.ok).toBe(false);
    if (!unapproved.ok) {
      expect(unapproved.code).toBe("human_approval_required");
    }

    // Human-approved adoption emits immutable artifact and never mutates runtime PROFILES
    const adopted = approveOfflineVariantForAdoption(state, {
      approvedBy: "vicky",
      rationale: "Gate and single-touch held-out both improved without cost regressions",
    });
    expect(adopted.ok).toBe(true);
    if (!adopted.ok) return;
    expect(adopted.artifact.approvedBy).toBe("vicky");
    expect(adopted.artifact.previousVariantHash).toBe(base.variantHash);
    expect(adopted.artifact.adoptedVariant.version).toBe("1.1.0");
    // Live runtime profile stays untouched until human commits it
    expect(
      getModelProfile({
        provider: "deepseek",
        model: "deepseek-chat",
        compat_provider: "",
      }).variant.variantHash,
    ).toBe(base.variantHash);
  });
});
