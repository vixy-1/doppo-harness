import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  VerificationFreezeController,
  type FrozenVerificationSpec,
} from "../core/verification-freeze.js";

/**
 * Self-regression task generator from doppo's own past fix commits.
 *
 * Safety & anti-leakage invariants:
 * 1. Always operates inside an isolated disposable git worktree under
 *    `os.tmpdir()/doppo-selfreg-*`; never mutates the live repository.
 * 2. Empirically verifies:
 *    - Pre-revert: targeted vitest suite PASSES at `commitSha`.
 *    - Post-revert (source-only reverse patch, keeping regression tests):
 *      targeted vitest suite FAILS.
 *    Commits that fail either check are rejected and never turned into tasks.
 * 3. Problem statement is derived ONLY from the commit message (subject +
 *    sanitized body); the fix patch/diff is never exposed to the agent.
 * 4. Grading binds to existing vitest + a harness-frozen
 *    `FrozenVerificationSpec` (`allowModelUnfreeze: false`).
 */

const SELFREG_TMP_PREFIX = "doppo-selfreg-";

export interface SelfRegressionTask {
  readonly id: string;
  readonly commitSha: string;
  readonly parentSha: string;
  readonly subject: string;
  readonly prompt: string;
  readonly sourceFiles: readonly string[];
  readonly testFiles: readonly string[];
  readonly verificationCommand: string;
  readonly frozenVerification: FrozenVerificationSpec;
  readonly preRevertExitCode: 0;
  readonly postRevertExitCode: number;
}

export type GenerateSelfRegressionResult =
  | { readonly ok: true; readonly task: SelfRegressionTask }
  | { readonly ok: false; readonly code: string; readonly reason: string };

export interface GenerateSelfRegressionOptions {
  readonly repoDir: string;
  readonly commitSha: string;
  /** Optional explicit test file list; defaults to test files touched by `commitSha`. */
  readonly testFiles?: readonly string[];
  /** Timeout per vitest verification run in milliseconds (default: 90_000). */
  readonly testTimeoutMs?: number;
}

function runGit(repoDir: string, args: string[]): string {
  return execFileSync("git", args, {
    cwd: repoDir,
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
  });
}

function isTestPath(relPosix: string): boolean {
  return (
    relPosix.startsWith("tests/") ||
    /(?:^|\/)[^/]+\.(?:test|spec)\.[cm]?[jt]sx?$/.test(relPosix)
  );
}

/**
 * Strips any accidental inline diff hunks from a commit message body so the
 * generated task prompt never leaks patch lines.
 */
function sanitizeCommitMessageForPrompt(subject: string, body: string): string {
  const safeBodyLines = body
    .split(/\r?\n/)
    .filter((line) => {
      const t = line.trimStart();
      if (t.startsWith("diff --git ")) return false;
      if (t.startsWith("@@ ")) return false;
      if (t.startsWith("+++ ") || t.startsWith("--- ")) return false;
      if (t.startsWith("Signed-off-by:") || t.startsWith("Co-authored-by:")) {
        return false;
      }
      return true;
    })
    .join("\n")
    .trim();

  const parts = [
    `タスク（自前回帰修正）: ${subject.trim()}`,
    ...(safeBodyLines ? ["", "背景・要件（コミット記録より）:", safeBodyLines] : []),
    "",
    "要件:",
    "- 既存のテスト仕様を書き換えて通すことは禁止。",
    "- 原因を特定し、最小限の正確な実装修正で対象テストを通過させること。",
  ];
  return parts.join("\n");
}

/**
 * Verifies that a generated task prompt never contains non-trivial fix patch
 * lines from the source commit.
 */
export function assertSelfRegressionPromptNoPatchLeak(
  task: Pick<SelfRegressionTask, "prompt">,
  fixPatch: string,
): void {
  const hunkLines = fixPatch
    .split(/\r?\n/)
    .filter(
      (line) =>
        (line.startsWith("+") || line.startsWith("-")) &&
        !line.startsWith("+++") &&
        !line.startsWith("---") &&
        line.trim().length >= 24,
    )
    .map((line) => line.slice(1).trim());

  for (const codeLine of hunkLines) {
    if (task.prompt.includes(codeLine)) {
      throw new Error(
        `anti-leakage violation: fix patch line leaked into self-regression prompt: ${codeLine.slice(0, 60)}`,
      );
    }
  }
}

function assertSafeDisposableWorktreePath(
  candidateDir: string,
  liveRepoDir: string,
): string {
  const resolvedCandidate = fs.realpathSync(candidateDir);
  const resolvedTmp = fs.realpathSync(os.tmpdir());
  const resolvedLive = fs.realpathSync(liveRepoDir);
  const cwd = fs.realpathSync(process.cwd());

  if (
    cwd === resolvedCandidate ||
    cwd.startsWith(`${resolvedCandidate}${path.sep}`)
  ) {
    throw new Error(
      `refusing cleanup while cwd (${cwd}) is inside disposable worktree (${resolvedCandidate})`,
    );
  }
  if (
    resolvedCandidate === resolvedLive ||
    resolvedCandidate.startsWith(`${resolvedLive}${path.sep}`) ||
    resolvedLive.startsWith(`${resolvedCandidate}${path.sep}`)
  ) {
    throw new Error(
      `refusing cleanup: path overlaps live repository (${resolvedCandidate} vs ${resolvedLive})`,
    );
  }
  const expectedPrefix = path.join(resolvedTmp, SELFREG_TMP_PREFIX);
  if (!resolvedCandidate.startsWith(expectedPrefix)) {
    throw new Error(
      `refusing cleanup outside disposable prefix ${expectedPrefix}: ${resolvedCandidate}`,
    );
  }
  return resolvedCandidate;
}

function safeRemoveDisposableSelfRegWorktree(
  liveRepoDir: string,
  worktreeDir: string,
): void {
  const resolvedWorktree = assertSafeDisposableWorktreePath(
    worktreeDir,
    liveRepoDir,
  );
  // Remove linked node_modules symlink first (if created inside disposable dir)
  // so `git worktree remove` operates strictly on the disposable worktree.
  const linkedNodeModules = path.join(resolvedWorktree, "node_modules");
  try {
    const st = fs.lstatSync(linkedNodeModules);
    if (st.isSymbolicLink()) {
      fs.unlinkSync(linkedNodeModules);
    }
  } catch (err) {
    const code =
      typeof err === "object" && err !== null && "code" in err
        ? (err as { code?: unknown }).code
        : undefined;
    if (code !== "ENOENT") throw err;
  }

  execFileSync("git", ["worktree", "remove", "--force", resolvedWorktree], {
    cwd: liveRepoDir,
    encoding: "utf8",
  });
  if (fs.existsSync(resolvedWorktree)) {
    throw new Error(
      `disposable self-regression worktree still exists after git worktree remove: ${resolvedWorktree}`,
    );
  }
}

function runVitestInWorktree(
  worktreeDir: string,
  testFiles: readonly string[],
  timeoutMs: number,
): { exitCode: number; output: string } {
  const vitestJs = path.join(
    worktreeDir,
    "node_modules",
    "vitest",
    "vitest.mjs",
  );
  const commonArgs = [
    "run",
    "--no-cache",
    "--maxWorkers",
    "1",
    "--minWorkers",
    "1",
    ...testFiles,
  ];
  const cmd = fs.existsSync(vitestJs) ? process.execPath : "npx";
  const args = fs.existsSync(vitestJs)
    ? [vitestJs, ...commonArgs]
    : ["vitest", ...commonArgs];

  const proc = spawnSync(cmd, args, {
    cwd: worktreeDir,
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 8 * 1024 * 1024,
  });
  const combined = `${proc.stdout ?? ""}\n${proc.stderr ?? ""}`.trim();
  if (proc.error) {
    return {
      exitCode: -1,
      output: `${proc.error.message}\n${combined}`.trim(),
    };
  }
  return {
    exitCode: proc.status ?? 1,
    output: combined,
  };
}

/**
 * Empirically validates a past fix commit in a disposable temporary worktree
 * and emits a self-regression benchmark task ONLY if:
 * - Tests PASS at `commitSha` before reverting source files.
 * - Source-only reverse patch applies cleanly.
 * - Tests FAIL after reverting source files.
 */
export async function generateSelfRegressionTask(
  opts: GenerateSelfRegressionOptions,
): Promise<GenerateSelfRegressionResult> {
  const liveRepoDir = fs.realpathSync(opts.repoDir);
  const timeoutMs = opts.testTimeoutMs ?? 90_000;

  let fullSha: string;
  let parentSha: string;
  try {
    fullSha = runGit(liveRepoDir, ["rev-parse", "--verify", opts.commitSha]).trim();
    parentSha = runGit(liveRepoDir, ["rev-parse", "--verify", `${fullSha}~1`]).trim();
  } catch (err) {
    return {
      ok: false,
      code: "invalid_commit",
      reason: `cannot resolve commit or parent for ${opts.commitSha}: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  const subject = runGit(liveRepoDir, ["show", "-s", "--format=%s", fullSha]).trim();
  const body = runGit(liveRepoDir, ["show", "-s", "--format=%b", fullSha]).trim();
  const touchedRaw = runGit(liveRepoDir, [
    "diff-tree",
    "--no-commit-id",
    "--name-only",
    "-r",
    fullSha,
  ]);
  const touchedFiles = touchedRaw
    .split(/\r?\n/)
    .map((f) => f.trim())
    .filter(Boolean);

  const sourceFiles = touchedFiles.filter((f) => !isTestPath(f));
  const testFiles =
    opts.testFiles && opts.testFiles.length > 0
      ? [...opts.testFiles]
      : touchedFiles.filter((f) => isTestPath(f));

  if (sourceFiles.length === 0) {
    return {
      ok: false,
      code: "no_source_files",
      reason: `commit ${fullSha.slice(0, 8)} touches no non-test source files`,
    };
  }
  if (testFiles.length === 0) {
    return {
      ok: false,
      code: "no_test_files",
      reason: `commit ${fullSha.slice(0, 8)} touches no test files and no explicit testFiles were provided`,
    };
  }

  // Forward fix patch (used ONLY for anti-leakage assertion, NEVER placed in task)
  const forwardFixPatch = runGit(liveRepoDir, [
    "diff",
    parentSha,
    fullSha,
    "--",
    ...sourceFiles,
  ]);
  // Reverse source-only patch to reintroduce the historical bug while keeping tests
  const reverseSourcePatch = runGit(liveRepoDir, [
    "diff",
    fullSha,
    parentSha,
    "--",
    ...sourceFiles,
  ]);
  if (!reverseSourcePatch.trim()) {
    return {
      ok: false,
      code: "empty_source_diff",
      reason: `commit ${fullSha.slice(0, 8)} has an empty source diff`,
    };
  }

  // Create disposable worktree strictly under os.tmpdir()/doppo-selfreg-*
  const tempParent = fs.mkdtempSync(path.join(os.tmpdir(), SELFREG_TMP_PREFIX));
  const worktreeDir = path.join(tempParent, "wt");
  let worktreeAdded = false;

  try {
    execFileSync(
      "git",
      ["worktree", "add", "--detach", worktreeDir, fullSha],
      { cwd: liveRepoDir, encoding: "utf8" },
    );
    worktreeAdded = true;

    // Link host node_modules read-only-style into disposable worktree if present
    const liveNodeModules = path.join(liveRepoDir, "node_modules");
    const wtNodeModules = path.join(worktreeDir, "node_modules");
    if (fs.existsSync(liveNodeModules) && !fs.existsSync(wtNodeModules)) {
      fs.symlinkSync(liveNodeModules, wtNodeModules, "dir");
    }

    // 1. Pre-revert check: tests MUST pass
    const preRun = runVitestInWorktree(worktreeDir, testFiles, timeoutMs);
    if (preRun.exitCode !== 0) {
      return {
        ok: false,
        code: "pre_revert_tests_failed",
        reason: `pre-revert vitest failed (exit=${preRun.exitCode}) at ${fullSha.slice(0, 8)}: ${preRun.output.slice(-300)}`,
      };
    }

    // 2. Apply reverse source-only patch (tests stay intact)
    const applyProc = spawnSync("git", ["apply", "--whitespace=nowarn", "-"], {
      cwd: worktreeDir,
      input: reverseSourcePatch,
      encoding: "utf8",
    });
    if (applyProc.status !== 0) {
      return {
        ok: false,
        code: "revert_apply_failed",
        reason: `reverse source patch failed to apply cleanly: ${(applyProc.stderr ?? "").trim()}`,
      };
    }

    // 3. Post-revert check: tests MUST fail
    const postRun = runVitestInWorktree(worktreeDir, testFiles, timeoutMs);
    if (postRun.exitCode === 0) {
      return {
        ok: false,
        code: "post_revert_still_passed",
        reason: `tests still passed after reverting source files of ${fullSha.slice(0, 8)}; rejecting non-discriminating commit`,
      };
    }

    // 4. Build sanitized prompt (commit message ONLY, never fix patch) + frozen verification spec
    const prompt = sanitizeCommitMessageForPrompt(subject, body);
    for (const tf of testFiles) {
      if (!/^[A-Za-z0-9._/-]+$/.test(tf) || tf.split("/").includes("..")) {
        return {
          ok: false,
          code: "invalid_test_path",
          reason: `unsafe test file path "${tf}" cannot be interpolated into verification command`,
        };
      }
    }
    const verificationCommand = `npx vitest run ${testFiles.join(" ")}`;
    const controller = new VerificationFreezeController();
    const freezeRes = await controller.freeze(
      {
        command: verificationCommand,
        targets: sourceFiles,
        source: "harness",
        allowModelUnfreeze: false,
      },
      worktreeDir,
      { bashApprovalMode: "never" },
    );
    if (!freezeRes.ok) {
      return {
        ok: false,
        code: `freeze_failed:${freezeRes.code}`,
        reason: `could not freeze verification spec: ${freezeRes.detail}`,
      };
    }

    const task: SelfRegressionTask = {
      id: `selfreg-${fullSha.slice(0, 7)}`,
      commitSha: fullSha,
      parentSha,
      subject,
      prompt,
      sourceFiles,
      testFiles,
      verificationCommand,
      frozenVerification: freezeRes.spec,
      preRevertExitCode: 0,
      postRevertExitCode: postRun.exitCode,
    };

    assertSelfRegressionPromptNoPatchLeak(task, forwardFixPatch);

    return { ok: true, task };
  } finally {
    const cleanupErrors: Error[] = [];
    if (worktreeAdded) {
      try {
        safeRemoveDisposableSelfRegWorktree(liveRepoDir, worktreeDir);
      } catch (err) {
        cleanupErrors.push(err instanceof Error ? err : new Error(String(err)));
      }
    }
    try {
      const resolvedTempParent = assertSafeDisposableWorktreePath(
        tempParent,
        liveRepoDir,
      );
      if (fs.existsSync(resolvedTempParent)) {
        fs.rmSync(resolvedTempParent, { recursive: true, force: false });
      }
    } catch (err) {
      cleanupErrors.push(err instanceof Error ? err : new Error(String(err)));
    }
    if (cleanupErrors.length > 0) {
      throw new Error(
        `disposable self-regression cleanup failed: ${cleanupErrors.map((e) => e.message).join("; ")}`,
      );
    }
  }
}
