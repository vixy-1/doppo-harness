import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import type { ToolCall } from "../src/core/types.js";
import { VerificationFreezeController } from "../src/core/verification-freeze.js";
import {
  integrateWorkerBranch,
  isPathWithinWriteScope,
  normalizeWriteScope,
  safeRemoveDisposableWorktree,
  WorkerCoordinator,
  writeScopesOverlap,
} from "../src/core/worker-coordinator.js";
import { runWorkerSubagent } from "../src/core/worker-subagent.js";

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

function git(cwd: string, args: readonly string[]): string {
  return execFileSync("git", [...args], { cwd, encoding: "utf8" }).trim();
}

function withDisposableGitRepo<T>(
  prefix: string,
  fn: (repoDir: string) => Promise<T>,
): Promise<T> {
  const tmpRoot = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(tmpRoot, prefix));
  git(dir, ["init", "-b", "main"]);
  git(dir, ["config", "user.name", "test-user"]);
  git(dir, ["config", "user.email", "test@local"]);
  return fn(dir).finally(() => {
    const resolved = fs.realpathSync(dir);
    if (!resolved.startsWith(tmpRoot + path.sep) || !path.basename(resolved).startsWith(prefix)) {
      throw new Error(`Refusing unsafe cleanup path: ${resolved}`);
    }
    if (fs.realpathSync(process.cwd()) === resolved) {
      throw new Error(`Refusing cleanup while inside target: ${resolved}`);
    }
    fs.rmSync(resolved, { recursive: true, force: false });
  });
}

describe("Theme 1: writeScope matching & WorkerCoordinator concurrency/dependency enforcement", () => {
  it("detects overlapping and disjoint writeScopes and rejects traversal entries", () => {
    expect(writeScopesOverlap(["src/a.ts"], ["src/b.ts"])).toBe(false);
    expect(writeScopesOverlap(["src/*.ts"], ["src/*.md"])).toBe(false);
    expect(writeScopesOverlap(["src/core/**"], ["src/core/loop.ts"])).toBe(true);
    expect(writeScopesOverlap(["src/core"], ["src/**/*.ts"])).toBe(true);
    expect(writeScopesOverlap(["src/core"], ["**/*.ts"])).toBe(true);
    expect(writeScopesOverlap(["src/core"], ["src/*/index.ts"])).toBe(true);
    expect(writeScopesOverlap(["src/core"], ["src/core/sub/a.ts"])).toBe(true);
    expect(writeScopesOverlap([], ["src/a.ts"])).toBe(true);

    expect(isPathWithinWriteScope("src/a.ts", ["src/a.ts"])).toBe(true);
    expect(isPathWithinWriteScope("src/b.ts", ["src/a.ts"])).toBe(false);
    expect(isPathWithinWriteScope("src/core/sub/x.ts", ["src/core/**"])).toBe(true);

    expect(normalizeWriteScope(["../escape.ts"]).ok).toBe(false);
    expect(normalizeWriteScope(["/etc/passwd"]).ok).toBe(false);
  });

  it("mechanically rejects overlapping concurrent workers in reject mode and serializes in serialize mode", async () => {
    // Reject mode
    const rejectCoord = new WorkerCoordinator("reject");
    const slotA = await rejectCoord.acquireSlot({
      workerId: "w-a",
      writeScope: ["src/core/**"],
    });
    expect(slotA.ok).toBe(true);

    const overlap = await rejectCoord.acquireSlot({
      workerId: "w-b",
      writeScope: ["src/core/app.ts"],
    });
    expect(overlap.ok).toBe(false);
    if (!overlap.ok) {
      expect(overlap.code).toBe("scope_overlap");
      expect(overlap.conflictingWorkerId).toBe("w-a");
    }

    // Disjoint worker allowed concurrently
    const disjoint = await rejectCoord.acquireSlot({
      workerId: "w-c",
      writeScope: ["docs/**"],
    });
    expect(disjoint.ok).toBe(true);
    if (slotA.ok) slotA.release({ ok: true });
    if (disjoint.ok) disjoint.release({ ok: true });

    // Serialize mode
    const serCoord = new WorkerCoordinator("serialize");
    const order: string[] = [];
    const s1 = await serCoord.acquireSlot({ workerId: "s1", writeScope: ["src/a.ts"] });
    expect(s1.ok).toBe(true);
    const p2 = serCoord.acquireSlot({ workerId: "s2", writeScope: ["src/a.ts"] }).then((res) => {
      order.push("s2-acquired");
      return res;
    });
    await new Promise((r) => setTimeout(r, 20));
    order.push("s1-releasing");
    if (s1.ok) s1.release({ ok: true });
    const s2 = await p2;
    expect(s2.ok).toBe(true);
    expect(order).toEqual(["s1-releasing", "s2-acquired"]);
    if (s2.ok) s2.release({ ok: true });
  });

  it("enforces dependsOn ordering and rejects missing or failed dependencies", async () => {
    const coord = new WorkerCoordinator("reject");
    const missing = await coord.acquireSlot({ workerId: "w2", dependsOn: ["nonexistent"] });
    expect(missing.ok).toBe(false);
    if (!missing.ok) expect(missing.code).toBe("dependency_not_found");

    const s1 = await coord.acquireSlot({ workerId: "w-fail", writeScope: ["src/a.ts"] });
    expect(s1.ok).toBe(true);
    if (s1.ok) s1.release({ ok: false });

    const depFailed = await coord.acquireSlot({
      workerId: "w-after-fail",
      writeScope: ["src/b.ts"],
      dependsOn: ["w-fail"],
    });
    expect(depFailed.ok).toBe(false);
    if (!depFailed.ok) expect(depFailed.code).toBe("dependency_failed");
  });
});

describe("Theme 1: worktree isolation, writeScope guard, pre-merge frozen verification, and conflict rejection", () => {
  it("runs worker in disposable worktree on its own branch, refuses out-of-scope edits, and integrates only after frozen verification passes", async () => {
    await withDisposableGitRepo("doppo-t1-happy-", async (repoDir) => {
      fs.mkdirSync(path.join(repoDir, "src"), { recursive: true });
      fs.writeFileSync(path.join(repoDir, "src/math.mjs"), "export const double = (x) => x + 1;\n", "utf8");
      fs.writeFileSync(path.join(repoDir, "src/other.mjs"), "export const keep = true;\n", "utf8");
      fs.writeFileSync(
        path.join(repoDir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './src/math.mjs';\nassert.equal(double(5), 10);\nconsole.log('INTEGRATION_PASS');\n",
        "utf8",
      );
      git(repoDir, ["add", "-A"]);
      git(repoDir, ["commit", "-m", "initial"]);

      // Freeze verification BEFORE editing
      const freezeCtrl = new VerificationFreezeController();
      const frozen = await freezeCtrl.freeze(
        {
          command: "node test.mjs",
          targets: ["src/math.mjs"],
          mustContain: ["INTEGRATION_PASS"],
          source: "harness",
        },
        repoDir,
        { bashApprovalMode: "never" },
      );
      expect(frozen.ok).toBe(true);
      if (!frozen.ok) return;

      const coordinator = new WorkerCoordinator("reject");
      const streamTurn = vi
        .fn()
        // First read both files
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("r1", "read_file", { path: "src/math.mjs" }),
            mkCall("r2", "read_file", { path: "src/other.mjs" }),
          ]),
        )
        // Attempt out-of-scope edit on src/other.mjs -> mechanically rejected by writeScope wrapper!
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("e-bad", "edit_file", {
              path: "src/other.mjs",
              search: "keep = true",
              replace: "keep = false",
            }),
          ]),
        )
        // Edit allowed src/math.mjs
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("e-good", "edit_file", {
              path: "src/math.mjs",
              search: "x + 1",
              replace: "x * 2",
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("src/math.mjs を修正しました。"));

      const workerRes = await runWorkerSubagent(
        {
          parentRootDir: repoDir,
          settings: { ...DEFAULT_SETTINGS, max_steps: 8, auto_compaction: false },
          llmClient: { streamTurn },
          logger: { filePath: "", write: async () => {} },
          abortSignal: new AbortController().signal,
          coordinator,
        },
        {
          task: "Fix double() in src/math.mjs",
          workerId: "math-fix",
          isolation: "worktree",
          writeScope: ["src/math.mjs"],
        },
      );

      expect(workerRes.ok, workerRes.output).toBe(true);
      expect(workerRes.isolation).toBe("worktree");
      expect(workerRes.applied).toBe(false); // Worker NEVER directly modifies main!
      expect(workerRes.branch).toMatch(/^doppo-worker\/math-fix-/);
      expect(workerRes.commitSha).toMatch(/^[a-f0-9]{40}$/);
      expect(workerRes.changedFiles).toEqual(["src/math.mjs"]);

      // Main tree is STILL untouched prior to main integration!
      expect(fs.readFileSync(path.join(repoDir, "src/math.mjs"), "utf8")).toContain("x + 1");
      expect(fs.readFileSync(path.join(repoDir, "src/other.mjs"), "utf8")).toContain("keep = true");

      // Main integrates via integrateWorkerBranch with pre-merge frozen verification
      const merged = await integrateWorkerBranch({
        repoDir,
        branch: workerRes.branch!,
        frozenSpec: frozen.spec,
      });
      expect(merged.ok).toBe(true);
      if (merged.ok) {
        expect(merged.verified).toBe(true);
        expect(merged.mergedCommitSha).toMatch(/^[a-f0-9]{40}$/);
      }
      expect(fs.readFileSync(path.join(repoDir, "src/math.mjs"), "utf8")).toContain("x * 2");
    });
  });

  it("refuses integration when pre-merge frozen verification fails or git merge conflicts occur", async () => {
    await withDisposableGitRepo("doppo-t1-reject-", async (repoDir) => {
      fs.writeFileSync(path.join(repoDir, "app.mjs"), "export const double = (x) => x + 1;\n", "utf8");
      fs.writeFileSync(
        path.join(repoDir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './app.mjs';\nassert.equal(double(5), 10);\n",
        "utf8",
      );
      git(repoDir, ["add", "-A"]);
      git(repoDir, ["commit", "-m", "initial"]);

      const freezeCtrl = new VerificationFreezeController();
      const frozen = await freezeCtrl.freeze(
        { command: "node test.mjs", targets: ["app.mjs"], source: "harness" },
        repoDir,
        { bashApprovalMode: "never" },
      );
      expect(frozen.ok).toBe(true);
      if (!frozen.ok) return;

      // Worker writes broken implementation
      const workerBroken = await runWorkerSubagent(
        {
          parentRootDir: repoDir,
          settings: { ...DEFAULT_SETTINGS, max_steps: 6, auto_compaction: false },
          llmClient: {
            streamTurn: vi
              .fn()
              .mockResolvedValueOnce(mkAnswer("", [mkCall("r1", "read_file", { path: "app.mjs" })]))
              .mockResolvedValueOnce(
                mkAnswer("", [
                  mkCall("e1", "edit_file", {
                    path: "app.mjs",
                    search: "x + 1",
                    replace: "x + 3",
                  }),
                ]),
              )
              .mockResolvedValueOnce(mkAnswer("Updated app.mjs")),
          },
          logger: { filePath: "", write: async () => {} },
          abortSignal: new AbortController().signal,
        },
        { task: "Break double", isolation: "worktree", writeScope: ["app.mjs"] },
      );
      expect(workerBroken.ok, workerBroken.output).toBe(true);

      // 1) Pre-merge frozen verification fails -> main stays untouched!
      const failedVerify = await integrateWorkerBranch({
        repoDir,
        branch: workerBroken.branch!,
        frozenSpec: frozen.spec,
      });
      expect(failedVerify.ok).toBe(false);
      if (!failedVerify.ok) {
        expect(failedVerify.reason).toBe("verification_failed");
      }
      expect(fs.readFileSync(path.join(repoDir, "app.mjs"), "utf8")).toContain("x + 1");

      // 2) Advance main with a conflicting edit -> merge conflict rejected (no silent overwrite!)
      fs.writeFileSync(path.join(repoDir, "app.mjs"), "export const double = (x) => x * 2;\n", "utf8");
      git(repoDir, ["add", "app.mjs"]);
      git(repoDir, ["commit", "-m", "main fix"]);

      const conflicted = await integrateWorkerBranch({
        repoDir,
        branch: workerBroken.branch!,
        frozenSpec: frozen.spec,
      });
      expect(conflicted.ok).toBe(false);
      if (!conflicted.ok) {
        expect(conflicted.reason).toBe("merge_conflict");
        expect(conflicted.conflictedFiles).toContain("app.mjs");
      }
      expect(fs.readFileSync(path.join(repoDir, "app.mjs"), "utf8")).toContain("x * 2");

      // 3) Safety guard: safeRemoveDisposableWorktree refuses live repo path!
      expect(() =>
        safeRemoveDisposableWorktree({
          repoRoot: repoDir,
          worktreeDir: repoDir,
          wrapperDir: repoDir,
        }),
      ).toThrow(/ABORT worktree cleanup/);
    });
  });
});
