import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { getModelProfile } from "../src/core/model-adapter.js";
import {
  buildBudgetPreview,
  classifyContinuousInstanceStatus,
  compareContinuousBenchRuns,
  computeTaskIdsHash,
  formatContinuousComparisonMarkdown,
  runContinuousBenchmark,
  type ContinuousRunConfig,
} from "../src/eval/continuous-bench.js";
import {
  assertSelfRegressionPromptNoPatchLeak,
  generateSelfRegressionTask,
} from "../src/eval/self-regression.js";

const tempDirs: string[] = [];

function makeTempDir(prefix = "doppo-contbench-test-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Theme 7: two-tier continuous benchmark & self-regression generator", () => {
  it("prints pre-run budget preview, distinguishes budget_exceeded from failed, resumes per-instance checkpoints, and forks a new runId when configHash changes", async () => {
    const dir = makeTempDir();
    const checkpointPath = path.join(dir, "canary-checkpoint.jsonl");
    const taskIds = ["hd-01", "hd-02", "hd-03"];
    const variantHash = getModelProfile({
      provider: "deepseek",
      model: "deepseek-chat",
      compat_provider: "",
    }).variant.variantHash;

    const baseConfig: ContinuousRunConfig = {
      suite: "canary",
      suiteName: "hard-dev",
      datasetVersion: "2026.12-v1",
      subsetHash: computeTaskIdsHash(taskIds),
      provider: "deepseek",
      model: "deepseek-chat",
      modelFamily: "deepseek",
      variantHash,
      maxTurnsPerInstance: 10,
      maxTokensPerInstance: 50_000,
    };

    const preview = buildBudgetPreview({
      instanceCount: 3,
      maxTurnsPerInstance: 10,
      maxTokensPerInstance: 50_000,
    });
    expect(preview.totalMaxTurns).toBe(30);
    expect(preview.totalMaxTokens).toBe(150_000);
    expect(preview.formatted).toContain("3件 × 上限 10ターン");

    // Verify status separation: budget_exceeded vs failed vs passed
    expect(
      classifyContinuousInstanceStatus({
        passed: false,
        endReason: "max_steps",
        turns: 10,
        totalTokens: 12_000,
        maxTurnsPerInstance: 10,
        maxTokensPerInstance: 50_000,
      }),
    ).toBe("budget_exceeded");
    expect(
      classifyContinuousInstanceStatus({
        passed: false,
        endReason: "completed",
        turns: 4,
        totalTokens: 52_000,
        maxTurnsPerInstance: 10,
        maxTokensPerInstance: 50_000,
      }),
    ).toBe("budget_exceeded");
    expect(
      classifyContinuousInstanceStatus({
        passed: false,
        endReason: "completed",
        turns: 4,
        totalTokens: 8_000,
        maxTurnsPerInstance: 10,
        maxTokensPerInstance: 50_000,
      }),
    ).toBe("failed");

    // 1. Interrupted run persists hd-01 immediately then fails on hd-02
    const seenPreviews: string[] = [];
    const run1Calls: string[] = [];
    await expect(
      runContinuousBenchmark({
        config: baseConfig,
        instanceIds: taskIds,
        checkpointPath,
        onBudgetPreview: (p) => seenPreviews.push(p.formatted),
        executeInstance: async (id) => {
          run1Calls.push(id);
          if (id === "hd-02") throw new Error("simulated network drop");
          return {
            passed: true,
            endReason: "completed",
            turns: 4,
            tokens: {
              uncachedInputTokens: 2000,
              cachedInputTokens: 1000,
              outputTokens: 500,
              totalTokens: 3500,
            },
            elapsedMs: 120,
          };
        },
      }),
    ).rejects.toThrow("simulated network drop");
    expect(seenPreviews).toHaveLength(1);
    expect(run1Calls).toEqual(["hd-01", "hd-02"]);

    // 2. Resume with same config skips hd-01 and records hd-02 (budget_exceeded) & hd-03 (failed)
    const run2Calls: string[] = [];
    const resumed = await runContinuousBenchmark({
      config: baseConfig,
      instanceIds: taskIds,
      checkpointPath,
      executeInstance: async (id) => {
        run2Calls.push(id);
        if (id === "hd-02") {
          return {
            passed: false,
            endReason: "max_steps",
            turns: 10,
            tokens: {
              uncachedInputTokens: 8000,
              cachedInputTokens: 2000,
              outputTokens: 1000,
              totalTokens: 11000,
            },
            elapsedMs: 400,
          };
        }
        return {
          passed: false,
          endReason: "completed",
          turns: 5,
          tokens: {
            uncachedInputTokens: 3000,
            cachedInputTokens: 1000,
            outputTokens: 500,
            totalTokens: 4500,
          },
          elapsedMs: 200,
          error: "assertion mismatch",
        };
      },
    });
    expect(run2Calls).toEqual(["hd-02", "hd-03"]);
    expect(resumed.skippedResumed).toBe(1);
    expect(resumed.executedNow).toBe(2);
    expect(resumed.startedNewRunDueToConfigChange).toBe(false);
    expect(resumed.report.passedCount).toBe(1);
    expect(resumed.report.budgetExceededCount).toBe(1);
    expect(resumed.report.failedCount).toBe(1);

    // 3. Changing model/configHash automatically starts a separate runId + checkpoint file
    const changedConfig: ContinuousRunConfig = {
      ...baseConfig,
      model: "deepseek-v4.1-flash",
    };
    const run3Calls: string[] = [];
    const separateRun = await runContinuousBenchmark({
      config: changedConfig,
      instanceIds: taskIds,
      checkpointPath,
      executeInstance: async (id) => {
        run3Calls.push(id);
        return {
          passed: id !== "hd-01", // hd-01 regresses, hd-02 & hd-03 fix!
          endReason: "completed",
          turns: 3,
          tokens: {
            uncachedInputTokens: 1500,
            cachedInputTokens: 1000,
            outputTokens: 400,
            totalTokens: 2900,
          },
          elapsedMs: 100,
        };
      },
    });
    expect(separateRun.startedNewRunDueToConfigChange).toBe(true);
    expect(separateRun.skippedResumed).toBe(0);
    expect(run3Calls).toEqual(taskIds);
    expect(separateRun.report.runId).not.toBe(resumed.report.runId);
    expect(separateRun.activeCheckpointPath).not.toBe(checkpointPath);
    expect(fs.existsSync(separateRun.activeCheckpointPath)).toBe(true);

    // 3b. Re-invoking with the SAME changed config resumes from its deterministic derived checkpoint (0 re-executed!)
    const run3bCalls: string[] = [];
    const separateResumed = await runContinuousBenchmark({
      config: changedConfig,
      instanceIds: taskIds,
      checkpointPath,
      executeInstance: async (id) => {
        run3bCalls.push(id);
        throw new Error(`should not re-execute completed ${id}`);
      },
    });
    expect(run3bCalls).toEqual([]);
    expect(separateResumed.skippedResumed).toBe(3);
    expect(separateResumed.activeCheckpointPath).toBe(
      separateRun.activeCheckpointPath,
    );

    // 4. Regression comparison focuses on flip list + median turns/tokens deltas
    const cmp = compareContinuousBenchRuns(resumed.report, separateRun.report);
    expect(cmp.regressions).toEqual(["hd-01"]);
    expect(cmp.fixes).toEqual(["hd-02", "hd-03"]);
    expect(cmp.resolvedBudgetExceeded).toEqual(["hd-02"]);
    expect(cmp.medianTurnsBefore).toBe(5);
    expect(cmp.medianTurnsAfter).toBe(3);
    expect(cmp.medianTurnsDelta).toBe(-2);
    expect(cmp.medianTokensBefore).toBe(4500);
    expect(cmp.medianTokensAfter).toBe(2900);
    expect(cmp.medianTokensDelta).toBe(-1600);

    const md = formatContinuousComparisonMarkdown(cmp);
    expect(md).toContain("Regressions (PASS → FAIL)**: hd-01");
    expect(md).toContain("Fixes (NON-PASS → PASS)**: hd-02, hd-03");
    expect(md).toContain("Median Turns**: 5 → 3 (-2)");

    // 5. Strict anti-mixing: refuse comparing canary against fresh
    const freshReport = {
      ...separateRun.report,
      suite: "fresh" as const,
    };
    expect(() =>
      compareContinuousBenchRuns(resumed.report, freshReport),
    ).toThrow(/suite_tier_mismatch/);
  });

  it("empirically generates a sanitized self-regression task from a real past doppo fix commit in a disposable worktree (pre PASS -> post FAIL) and rejects non-discriminating commits", async () => {
    const repoRoot = path.resolve(".");
    // Real historical fix commit `58120c9`: touches src/* + tests/verification-freeze.test.ts
    const realResult = await generateSelfRegressionTask({
      repoDir: repoRoot,
      commitSha: "58120c9",
      testFiles: ["tests/verification-freeze.test.ts"],
    });
    expect(realResult.ok).toBe(true);
    if (!realResult.ok) return;

    expect(realResult.task.id).toBe("selfreg-58120c9");
    expect(realResult.task.preRevertExitCode).toBe(0);
    expect(realResult.task.postRevertExitCode).not.toBe(0);
    expect(realResult.task.prompt).toContain("Session.clear");
    expect(realResult.task.prompt).not.toContain("diff --git");
    expect(realResult.task.frozenVerification.source).toBe("harness");
    expect(realResult.task.frozenVerification.allowModelUnfreeze).toBe(false);
    expect(realResult.task.frozenVerification.command).toContain(
      "tests/verification-freeze.test.ts",
    );

    // Confirm prompt does not leak patch hunks
    const fixDiff = execFileSync(
      "git",
      ["diff", "58120c9~1", "58120c9", "--", ...realResult.task.sourceFiles],
      { cwd: repoRoot, encoding: "utf8" },
    );
    expect(() =>
      assertSelfRegressionPromptNoPatchLeak(realResult.task, fixDiff),
    ).not.toThrow();

    // Reject a commit whose tests STILL PASS after reverting its source change
    const dummyRepo = makeTempDir("doppo-selfreg-dummy-");
    execFileSync("git", ["init", "-q"], { cwd: dummyRepo });
    execFileSync("git", ["config", "user.email", "t@doppo.local"], {
      cwd: dummyRepo,
    });
    execFileSync("git", ["config", "user.name", "t"], { cwd: dummyRepo });
    fs.mkdirSync(path.join(dummyRepo, "src"), { recursive: true });
    fs.mkdirSync(path.join(dummyRepo, "tests"), { recursive: true });
    fs.writeFileSync(
      path.join(dummyRepo, "src/val.ts"),
      "export const v = 1;\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(dummyRepo, "tests/always-pass.test.ts"),
      `import { expect, it } from "vitest";\nit("passes regardless", () => { expect(true).toBe(true); });\n`,
      "utf8",
    );
    fs.symlinkSync(
      path.join(repoRoot, "node_modules"),
      path.join(dummyRepo, "node_modules"),
      "dir",
    );
    execFileSync("git", ["add", "src/val.ts", "tests/always-pass.test.ts"], {
      cwd: dummyRepo,
    });
    execFileSync("git", ["commit", "-q", "-m", "initial"], { cwd: dummyRepo });
    fs.writeFileSync(
      path.join(dummyRepo, "src/val.ts"),
      "export const v = 2;\n",
      "utf8",
    );
    execFileSync("git", ["add", "src/val.ts"], { cwd: dummyRepo });
    execFileSync("git", ["commit", "-q", "-m", "fix(dummy): bump v to 2"], {
      cwd: dummyRepo,
    });
    const dummySha = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: dummyRepo,
      encoding: "utf8",
    }).trim();

    const rejected = await generateSelfRegressionTask({
      repoDir: dummyRepo,
      commitSha: dummySha,
      testFiles: ["tests/always-pass.test.ts"],
    });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) {
      expect(rejected.code).toBe("post_revert_still_passed");
    }
  }, 60_000);
});
