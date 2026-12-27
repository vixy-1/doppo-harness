import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  assertNoGoldLeak,
  buildExternalGradingCommand,
  buildHeadlessDockerArgs,
  compareSweBenchReports,
  computeSubsetHash,
  importExternalGradingReport,
  loadCompletedPredictions,
  loadInstanceTelemetry,
  loadVerifiedSubsetManifest,
  runGoldPatchGradingPathSmoke,
  runSweBenchSubset,
  sanitizeInstanceForAgent,
  SweBenchSubsetManifestSchema,
  type LoadedSweBenchSubset,
  type SweBenchRawInstance,
} from "../src/eval/swebench-adapter.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-swebench-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Theme 6: SWE-bench Verified fixed-subset adapter", () => {
  it("loads the pinned repository subset manifest (10..25 instances), computes deterministic subsetHash, and rejects >25 instances", () => {
    const manifestPath = path.resolve("benchmarks/swebench-verified-subset.json");
    const loaded = loadVerifiedSubsetManifest(manifestPath);
    expect(loaded.manifest.instanceIds.length).toBeGreaterThanOrEqual(10);
    expect(loaded.manifest.instanceIds.length).toBeLessThanOrEqual(25);
    expect(loaded.subsetHash).toMatch(/^[0-9a-f]{64}$/);
    expect(loaded.subsetHash).toBe(computeSubsetHash(loaded.manifest));

    // Reject undersized (<10) and oversized (>25) subset manifests (fixed 10..25 canary policy)
    const tooSmall = {
      schemaVersion: 1,
      dataset: "princeton-nlp/SWE-bench_Verified",
      version: "too-small",
      instanceIds: ["repo__pkg-1", "repo__pkg-2"],
    };
    expect(SweBenchSubsetManifestSchema.safeParse(tooSmall).success).toBe(false);

    const tooBig = {
      schemaVersion: 1,
      dataset: "princeton-nlp/SWE-bench_Verified",
      version: "too-big",
      instanceIds: Array.from({ length: 26 }, (_, i) => `repo__pkg-${i + 1}`),
    };
    expect(SweBenchSubsetManifestSchema.safeParse(tooBig).success).toBe(false);
  });

  it("strips gold patch, test_patch, FAIL_TO_PASS, and PASS_TO_PASS before handing an instance to the agent and builds network-isolated Docker args", () => {
    const raw: SweBenchRawInstance = {
      instance_id: "astropy__astropy-12907",
      repo: "astropy/astropy",
      base_commit: "d16bfe05a744909de4b27f5875fe0d4ed41ce607",
      problem_statement: "Fix separability_matrix for nested CompoundModels.",
      patch: "diff --git a/astropy/modeling/separable.py b/astropy/modeling/separable.py\n+fixed_secret_line_12345\n",
      test_patch: "diff --git a/astropy/modeling/tests/test_separable.py b/astropy/modeling/tests/test_separable.py\n+def test_nested(): pass\n",
      FAIL_TO_PASS: ["astropy/modeling/tests/test_separable.py::test_nested"],
      PASS_TO_PASS: ["astropy/modeling/tests/test_separable.py::test_existing"],
    };

    const sanitized = sanitizeInstanceForAgent(raw);
    expect("patch" in sanitized).toBe(false);
    expect("test_patch" in sanitized).toBe(false);
    expect("FAIL_TO_PASS" in sanitized).toBe(false);
    expect("PASS_TO_PASS" in sanitized).toBe(false);
    expect(sanitized.instanceId).toBe(raw.instance_id);
    expect(sanitized.problemStatement).toBe(raw.problem_statement);
    expect(sanitized.dockerImage).toContain("astropy_1776_astropy-12907");
    expect(() => assertNoGoldLeak(sanitized, raw)).not.toThrow();

    // Anti-leakage guard rejects any payload accidentally including forbidden keys or gold text
    expect(() =>
      assertNoGoldLeak({ ...sanitized, test_patch: "leak" }, raw),
    ).toThrow(/anti-leakage/);
    expect(() =>
      assertNoGoldLeak({ note: raw.patch }, raw),
    ).toThrow(/anti-leakage/);
    expect(() =>
      assertNoGoldLeak({ note: "run astropy/modeling/tests/test_separable.py::test_nested" }, raw),
    ).toThrow(/anti-leakage/);
    expect(() =>
      buildHeadlessDockerArgs({
        instance: sanitized,
        doppoDistHostDir: "/tmp/doppo-dist",
        taskPayloadHostFile: "/tmp/task.json",
        outputPatchHostDir: "/tmp/out",
        containerRepoDir: "/testbed; rm -rf /",
      }),
    ).toThrow(/invalid containerRepoDir/);

    const dockerArgs = buildHeadlessDockerArgs({
      instance: sanitized,
      doppoDistHostDir: "/tmp/doppo-dist",
      taskPayloadHostFile: "/tmp/task.json",
      outputPatchHostDir: "/tmp/out",
    });
    expect(dockerArgs).toContain("--network");
    expect(dockerArgs).toContain("none");
    expect(dockerArgs.some((a) => a.includes(":/opt/doppo:ro"))).toBe(true);
    expect(dockerArgs[dockerArgs.length - 1]).toContain("git diff --binary");
  });

  it("writes official preds.jsonl per instance with fsync, resumes after interruption skipping completed IDs, and imports external grading with token breakdown + flip lists", async () => {
    const dir = makeTempDir();
    const predsPath = path.join(dir, "preds.jsonl");
    const telemetryPath = path.join(dir, "telemetry.jsonl");

    const subsetManifest = SweBenchSubsetManifestSchema.parse({
      schemaVersion: 1,
      dataset: "princeton-nlp/SWE-bench_Verified",
      version: "test-v1",
      instanceIds: [
        "repo__a-1",
        "repo__b-2",
        "repo__c-3",
        "repo__d-4",
        "repo__e-5",
        "repo__f-6",
        "repo__g-7",
        "repo__h-8",
        "repo__i-9",
        "repo__j-10",
      ],
    });
    const subset: LoadedSweBenchSubset = {
      manifest: subsetManifest,
      subsetHash: computeSubsetHash(subsetManifest),
    };

    const rawInstances: SweBenchRawInstance[] = subsetManifest.instanceIds.map(
      (id) => ({
        instance_id: id,
        repo: "example/repo",
        base_commit: "abcdef123456",
        problem_statement: `Solve ${id}`,
        patch: `diff --git a/${id}.py b/${id}.py\n+gold_only_${id}_marker\n`,
        test_patch: `diff --git a/test_${id}.py b/test_${id}.py\n+test_only_${id}\n`,
        FAIL_TO_PASS: [`test_${id}`],
        PASS_TO_PASS: [],
      }),
    );

    // Simulate crash on instance #2 after instance #1 persisted to preds.jsonl
    const executedFirst: string[] = [];
    await expect(
      runSweBenchSubset({
        subset,
        rawInstances,
        modelNameOrPath: "doppo/mock-model",
        predsPath,
        telemetryPath,
        executor: async (inst) => {
          executedFirst.push(inst.instanceId);
          if (inst.instanceId === "repo__b-2") {
            throw new Error("simulated crash mid-subset");
          }
          return {
            modelPatch: `diff --git a/${inst.instanceId}.py b/${inst.instanceId}.py\n`,
            turns: 4,
            tokens: {
              uncachedInputTokens: 600,
              cachedInputTokens: 300,
              outputTokens: 150,
              totalTokens: 1050,
            },
            endReason: "completed",
            elapsedMs: 250,
          };
        },
      }),
    ).rejects.toThrow("simulated crash mid-subset");

    expect(executedFirst).toEqual(["repo__a-1", "repo__b-2"]);
    // Simulate trailing truncated crash line in preds.jsonl — resume must still parse completed #1
    fs.appendFileSync(predsPath, '{"instance_id":"repo__b-2","model', "utf8");
    const afterCrash = loadCompletedPredictions(predsPath);
    expect(afterCrash.predictions.has("repo__a-1")).toBe(true);
    expect(afterCrash.corruptedLines).toBe(1);

    // Resume skips repo__a-1 and completes repo__b-2 and repo__c-3
    const executedSecond: string[] = [];
    const summary = await runSweBenchSubset({
      subset,
      rawInstances,
      modelNameOrPath: "doppo/mock-model",
      predsPath,
      telemetryPath,
      executor: async (inst) => {
        executedSecond.push(inst.instanceId);
        return {
          modelPatch: `diff --git a/${inst.instanceId}.py b/${inst.instanceId}.py\n`,
          turns: inst.instanceId === "repo__b-2" ? 6 : 5,
          tokens: {
            uncachedInputTokens: 700,
            cachedInputTokens: 400,
            outputTokens: 200,
            totalTokens: 1300,
          },
          endReason: "completed",
          elapsedMs: 300,
        };
      },
    });
    expect(summary.skippedResumed).toBe(1);
    expect(summary.executedNow).toBe(9);
    expect(executedSecond[0]).toBe("repo__b-2");
    expect(executedSecond).not.toContain("repo__a-1");

    // Verify official grading command builder delegates externally
    const officialCmd = buildExternalGradingCommand({
      backend: "official-harness",
      dataset: subset.manifest.dataset,
      predsPath,
      runId: "r1",
      instanceIds: subset.manifest.instanceIds,
    });
    expect(officialCmd.args).toContain("swebench.harness.run_evaluation");
    const sbCmd = buildExternalGradingCommand({
      backend: "sb-cli",
      dataset: subset.manifest.dataset,
      predsPath,
      runId: "r1",
    });
    expect(sbCmd.command).toBe("sb-cli");

    // Import official grading JSON + compute pass/fail flip lists
    const telemetry = loadInstanceTelemetry(telemetryPath).byInstanceId;
    const prevReport = importExternalGradingReport({
      subset,
      externalReport: {
        resolved_ids: ["repo__a-1", "repo__b-2"],
        unresolved_ids: [
          "repo__c-3",
          "repo__d-4",
          "repo__e-5",
          "repo__f-6",
          "repo__g-7",
          "repo__h-8",
          "repo__i-9",
          "repo__j-10",
        ],
        error_ids: [],
        empty_patch_ids: [],
      },
      graderBackend: "official-harness",
      modelNameOrPath: "doppo/mock-before",
      telemetryByInstanceId: telemetry,
    });
    const curReport = importExternalGradingReport({
      subset,
      externalReport: {
        results: {
          "repo__a-1": { resolved: true },
          "repo__b-2": { resolved: false },
          "repo__c-3": { resolved: true },
          "repo__d-4": { resolved: false },
          "repo__e-5": { resolved: false },
          "repo__f-6": { resolved: false },
          "repo__g-7": { resolved: false },
          "repo__h-8": { resolved: false },
          "repo__i-9": { resolved: false },
          "repo__j-10": { resolved: false },
        },
      },
      graderBackend: "sb-cli",
      modelNameOrPath: "doppo/mock-after",
      telemetryByInstanceId: telemetry,
    });

    // Fail-closed when external grading JSON contains foreign IDs outside subset
    expect(() =>
      importExternalGradingReport({
        subset,
        externalReport: { resolved_ids: ["foreign__unknown-999"] },
        graderBackend: "official-harness",
        modelNameOrPath: "doppo/foreign",
      }),
    ).toThrow(/outside subset/);

    expect(prevReport.subsetHash).toBe(subset.subsetHash);
    expect(prevReport.instances[0]?.tokens).toEqual({
      uncachedInputTokens: 600,
      cachedInputTokens: 300,
      outputTokens: 150,
      totalTokens: 1050,
    });

    const flips = compareSweBenchReports(prevReport, curReport);
    expect(flips.regressions).toEqual(["repo__b-2"]);
    expect(flips.fixes).toEqual(["repo__c-3"]);
    expect(flips.unchangedPass).toEqual(["repo__a-1"]);
    expect(flips.unchangedFail).toHaveLength(7);

    // Fail-closed on subsetHash mismatch
    const otherSubset: LoadedSweBenchSubset = {
      manifest: { ...subsetManifest, version: "other-v2" },
      subsetHash: computeSubsetHash({ ...subsetManifest, version: "other-v2" }),
    };
    const otherReport = importExternalGradingReport({
      subset: otherSubset,
      externalReport: { resolved_ids: ["repo__a-1"] },
      graderBackend: "official-harness",
      modelNameOrPath: "doppo/other",
    });
    expect(() => compareSweBenchReports(prevReport, otherReport)).toThrow(
      /subsetHash mismatch/,
    );
  });

  it("verifies 1-instance gold-patch -> git diff -> preds.jsonl -> external grading import smoke path", async () => {
    const goldPatch = [
      "diff --git a/math_mod.py b/math_mod.py",
      "--- a/math_mod.py",
      "+++ b/math_mod.py",
      "@@ -1,2 +1,2 @@",
      " def multiply(a, b):",
      "-    return a + b",
      "+    return a * b",
      "",
    ].join("\n");

    const smoke = await runGoldPatchGradingPathSmoke({
      instanceId: "astropy__astropy-12907",
      repo: "astropy/astropy",
      baseFiles: { "math_mod.py": "def multiply(a, b):\n    return a + b\n" },
      goldPatch,
    });

    expect(smoke.extractedPatch).toContain("+    return a * b");
    expect(smoke.predsEntry.instance_id).toBe("astropy__astropy-12907");
    expect(smoke.predsEntry.model_patch).toContain("-    return a + b");
    expect(smoke.report.resolvedCount).toBe(1);
    expect(smoke.report.totalInstances).toBe(1);
    expect(smoke.report.instances[0]?.passed).toBe(true);
    expect(smoke.report.instances[0]?.tokens.cachedInputTokens).toBe(50);
    expect(smoke.report.instances[0]?.tokens.uncachedInputTokens).toBe(100);
    expect(smoke.report.instances[0]?.tokens.outputTokens).toBe(30);
  });
});
