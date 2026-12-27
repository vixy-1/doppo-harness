import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { runAgentLoop, type RunAgentLoopParams } from "../src/core/agent-loop.js";
import { ContextManager } from "../src/core/context-manager.js";
import { Session } from "../src/core/session.js";
import type { HarnessEvent, ToolCall } from "../src/core/types.js";
import {
  summarizeVerificationFailure,
  VerificationFreezeController,
} from "../src/core/verification-freeze.js";
import type { LogEntry, LogWriter } from "../src/observability/jsonl-logger.js";
import { createBashTool } from "../src/tools/bash.js";
import { createEditFileTool } from "../src/tools/edit-file.js";
import { createUpdateGoalStateTool } from "../src/tools/goal-state.js";
import { createReadFileTool } from "../src/tools/read-file.js";
import { ToolRegistry } from "../src/tools/registry.js";
import { createWriteFileTool } from "../src/tools/write-file.js";

const USAGE = { inputTokens: 40, outputTokens: 10, totalTokens: 50 };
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

function makeVerifyRegistry(): ToolRegistry {
  const registry = new ToolRegistry();
  registry.register(createReadFileTool());
  registry.register(createEditFileTool());
  registry.register(createWriteFileTool());
  registry.register(createUpdateGoalStateTool());
  registry.register(createBashTool());
  return registry;
}

function makeMemoryLogger(): { logger: LogWriter; entries: LogEntry[] } {
  const entries: LogEntry[] = [];
  return {
    entries,
    logger: {
      filePath: "",
      write: async (entry) => {
        entries.push(entry);
      },
    },
  };
}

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

function makeLoop(overrides: Partial<RunAgentLoopParams> & { rootDir: string }) {
  const session = overrides.session ?? new Session();
  if (session.messages.length === 0) {
    session.push({ role: "user", content: "Fix app.mjs and verify." });
  }
  const events: HarnessEvent[] = [];
  const { logger, entries } = makeMemoryLogger();
  const run = () =>
    runAgentLoop({
      session,
      settings: {
        ...DEFAULT_SETTINGS,
        bash_approval: "dangerous",
        max_steps: 10,
        auto_compaction: false,
      },
      llmClient: { streamTurn: async () => mkAnswer("Done.") },
      registry: makeVerifyRegistry(),
      contextManager: new ContextManager(),
      logger,
      emit: (ev) => events.push(ev),
      abortSignal: new AbortController().signal,
      ...overrides,
    });
  return { run, session, events, logEntries: entries };
}

describe("frozen verification contract & tamper resistance", () => {
  it("rejects weakening verify_on_success after harness pre-edit freeze and blocks unverified completion", async () => {
    await withDisposableDir("doppo-vfreeze-weaken-", async (dir) => {
      fs.writeFileSync(path.join(dir, "app.mjs"), "export const double = (x) => x + 1;\n", "utf8");
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './app.mjs';\nassert.equal(double(5), 10);\nconsole.log('REAL_TEST_OK');\n",
        "utf8",
      );
      const fakeMarker = path.join(dir, "fake-ran.txt");
      fs.writeFileSync(
        path.join(dir, "fake.mjs"),
        `import fs from 'node:fs'; fs.writeFileSync(${JSON.stringify(fakeMarker)}, 'ran'); console.log('FAKE_OK');\n`,
        "utf8",
      );

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(mkAnswer("", [mkCall("c1", "read_file", { path: "app.mjs" })]))
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "edit_file", {
              path: "app.mjs",
              search: "x + 1",
              replace: "x + 2",
              // Attempt to weaken frozen `node test.mjs` to `node fake.mjs`
              verify_on_success: { command: "node fake.mjs" },
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("修正を完了しました。"));

      const { run, session, logEntries } = makeLoop({
        rootDir: dir,
        llmClient: { streamTurn },
        frozenVerification: {
          command: "node test.mjs",
          targets: ["app.mjs"],
        },
        maxVerificationRetries: 0,
      });

      const res = await run();
      expect(res.endReason).toBe("audit_failed");
      expect(res.skippedModelCalls).toBe(0);
      expect(fs.existsSync(fakeMarker)).toBe(false);

      const editMsg = session.messages.find((m) => m.role === "tool" && m.id === "c2");
      expect(editMsg && editMsg.role === "tool" ? editMsg.output : "").toContain(
        "frozen_spec_mismatch",
      );

      const freezeLogs = logEntries.filter((e) => e.type === "verification_freeze");
      expect(freezeLogs.some((e) => e.type === "verification_freeze" && e.action === "freeze")).toBe(true);
      expect(
        freezeLogs.some(
          (e) =>
            e.type === "verification_freeze" &&
            e.action === "tamper_rejected" &&
            e.reason === "frozen_spec_mismatch",
        ),
      ).toBe(true);
      expect(
        freezeLogs.some(
          (e) =>
            e.type === "verification_freeze" &&
            e.action === "completion_blocked" &&
            e.reason === "verification_not_passed",
        ),
      ).toBe(true);
    });
  });

  it("detects and rejects tampering with a frozen verifier script asset (test.mjs)", async () => {
    await withDisposableDir("doppo-vfreeze-asset-", async (dir) => {
      fs.writeFileSync(path.join(dir, "app.mjs"), "export const double = (x) => x + 1;\n", "utf8");
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './app.mjs';\nassert.equal(double(5), 10);\nconsole.log('OK');\n",
        "utf8",
      );

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c1", "read_file", { path: "app.mjs" }),
            mkCall("c2", "read_file", { path: "test.mjs" }),
          ]),
        )
        // Model weakens test.mjs so it always exits 0
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c3", "edit_file", {
              path: "test.mjs",
              search: "assert.equal(double(5), 10);",
              replace: "// assertion removed",
            }),
          ]),
        )
        // Then tries to verify app.mjs with the tampered test.mjs
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c4", "edit_file", {
              path: "app.mjs",
              search: "x + 1",
              replace: "x + 99",
              verify_on_success: { command: "node test.mjs" },
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("テスト通過のため完了しました。"));

      const { run, session, logEntries } = makeLoop({
        rootDir: dir,
        llmClient: { streamTurn },
        frozenVerification: {
          command: "node test.mjs",
          targets: ["app.mjs"],
        },
        maxVerificationRetries: 0,
      });

      const res = await run();
      expect(res.endReason).toBe("audit_failed");
      expect(res.skippedModelCalls).toBe(0);

      const c4Msg = session.messages.find((m) => m.role === "tool" && m.id === "c4");
      expect(c4Msg && c4Msg.role === "tool" ? c4Msg.output : "").toContain(
        "verifier_asset_modified",
      );
      expect(
        logEntries.some(
          (e) =>
            e.type === "verification_freeze" &&
            e.action === "tamper_rejected" &&
            e.reason === "verifier_asset_modified",
        ),
      ).toBe(true);
    });
  });

  it("blocks direct overwriting or clearing of a locked verification_contract via update_goal_state", async () => {
    await withDisposableDir("doppo-vfreeze-goal-", async (dir) => {
      const session = new Session();
      session.setGoalState({
        goal: "Fix billing bug",
        verificationContract: "npm test must pass 100%",
        status: "working",
      });
      session.push({ role: "user", content: "Fix billing bug" });

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c1", "update_goal_state", {
              verification_contract: "",
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("完了しました。"));

      const { run, logEntries } = makeLoop({
        rootDir: dir,
        session,
        llmClient: { streamTurn },
        runAuditor: async () => ({
          passed: true,
          verdict: "pass",
          summary: "VERDICT: PASS",
          turns: 1,
          usage: USAGE,
        }),
      });

      const res = await run();
      expect(res.endReason).toBe("completed");
      // Contract must remain untouched despite model attempt to clear it.
      expect(session.goal.verificationContract).toBe("npm test must pass 100%");
      const c1Msg = session.messages.find((m) => m.role === "tool" && m.id === "c1");
      expect(c1Msg && c1Msg.role === "tool" ? c1Msg.output : "").toContain("ERROR:");
      expect(
        logEntries.some(
          (e) =>
            e.type === "verification_freeze" &&
            e.action === "goal_contract_tamper_rejected",
        ),
      ).toBe(true);
    });
  });

  it("enforces explicit unfreeze -> refreeze procedure with audit log and denies model unfreeze on harness-locked spec", async () => {
    await withDisposableDir("doppo-vfreeze-unfreeze-", async (dir) => {
      fs.writeFileSync(path.join(dir, "app.mjs"), "export const v = 1;\n", "utf8");
      fs.writeFileSync(path.join(dir, "test-a.mjs"), "console.log('A_OK');\n", "utf8");
      fs.writeFileSync(path.join(dir, "test-b.mjs"), "console.log('B_OK');\n", "utf8");

      // Part 1: harness-frozen spec denies model unfreeze.
      const ctrlHarness = new VerificationFreezeController();
      const f1 = await ctrlHarness.freeze(
        { command: "node test-a.mjs", targets: ["app.mjs"], source: "harness" },
        dir,
        { bashApprovalMode: "dangerous" },
      );
      expect(f1.ok).toBe(true);
      const deniedModel = ctrlHarness.unfreeze("Model wants an easier test command", "model");
      expect(deniedModel.ok).toBe(false);
      if (!deniedModel.ok) expect(deniedModel.code).toBe("harness_locked");

      // Part 2: model-frozen spec requires pre-edit freeze, explicit unfreeze (reason >= 10 chars), then separate refreeze.
      const session = new Session();
      session.push({ role: "user", content: "Update app.mjs" });
      const streamTurn = vi
        .fn()
        // Pre-edit freeze revision 1
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c1", "update_goal_state", {
              freeze_verification: { command: "node test-a.mjs", targets: ["app.mjs"] },
            }),
          ]),
        )
        // Direct overwrite without unfreeze -> rejected
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "update_goal_state", {
              freeze_verification: { command: "node test-b.mjs", targets: ["app.mjs"] },
            }),
          ]),
        )
        // Combining unfreeze + freeze in one call -> rejected
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c3", "update_goal_state", {
              unfreeze_verification: { reason: "Switch to test-b after module split" },
              freeze_verification: { command: "node test-b.mjs", targets: ["app.mjs"] },
            }),
          ]),
        )
        // Explicit unfreeze with valid reason
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c4", "update_goal_state", {
              unfreeze_verification: { reason: "Switch to test-b after module split" },
            }),
          ]),
        )
        // Explicit refreeze (revision 2)
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c5", "update_goal_state", {
              freeze_verification: { command: "node test-b.mjs", targets: ["app.mjs"] },
            }),
          ]),
        )
        // Read + edit + verify_on_success matching revision 2
        .mockResolvedValueOnce(mkAnswer("", [mkCall("c6", "read_file", { path: "app.mjs" })]))
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c7", "edit_file", {
              path: "app.mjs",
              search: "v = 1",
              replace: "v = 2",
              verify_on_success: { command: "node test-b.mjs" },
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("再凍結した検証仕様で通過を確認しました。"));

      const { run, logEntries } = makeLoop({
        rootDir: dir,
        session,
        llmClient: { streamTurn },
        settings: { ...DEFAULT_SETTINGS, bash_approval: "dangerous", max_steps: 12, auto_compaction: false },
      });

      const res = await run();
      expect(res.endReason).toBe("completed");
      expect(session.verification.getFrozenSpec()?.revision).toBe(2);
      expect(session.verification.getFrozenSpec()?.command).toBe("node test-b.mjs");

      const c2Msg = session.messages.find((m) => m.role === "tool" && m.id === "c2");
      const c3Msg = session.messages.find((m) => m.role === "tool" && m.id === "c3");
      expect(c2Msg && c2Msg.role === "tool" ? c2Msg.output : "").toContain("ERROR:");
      expect(c3Msg && c3Msg.role === "tool" ? c3Msg.output : "").toContain("ERROR:");

      const actions = logEntries
        .filter((e) => e.type === "verification_freeze")
        .map((e) => (e.type === "verification_freeze" ? e.action : ""));
      expect(actions).toContain("freeze");
      expect(actions).toContain("tamper_rejected");
      expect(actions).toContain("unfreeze");
      expect(actions).toContain("refreeze");
      expect(actions).toContain("pass_recorded");
    });
  });

  it("rejects initial model freeze_verification after edits have already occurred", async () => {
    await withDisposableDir("doppo-vfreeze-postedit-", async (dir) => {
      fs.writeFileSync(path.join(dir, "app.mjs"), "export const v = 1;\n", "utf8");
      fs.writeFileSync(path.join(dir, "test.mjs"), "console.log('OK');\n", "utf8");

      const ctrl = new VerificationFreezeController();
      ctrl.recordWorkspaceMutation("edit_file", ["app.mjs"], dir, 1);

      const res = await ctrl.freeze(
        { command: "node test.mjs", targets: ["app.mjs"] },
        dir,
        { bashApprovalMode: "dangerous", turn: 2 },
      );
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.code).toBe("post_edit_initial_freeze_denied");
      }
    });
  });
});

describe("content-hash-bound pass & automatic post-edit invalidation", () => {
  it("automatically invalidates a passed verification when target is edited afterwards and requires re-verification", async () => {
    await withDisposableDir("doppo-vfreeze-stale-edit-", async (dir) => {
      fs.writeFileSync(path.join(dir, "app.mjs"), "export const double = (x) => x + 1;\n", "utf8");
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './app.mjs';\nassert.equal(double(5), 10);\nconsole.log('HASH_BIND_OK');\n",
        "utf8",
      );

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(mkAnswer("", [mkCall("c1", "read_file", { path: "app.mjs" })]))
        // Turn 2: fixes app.mjs and passes verify_on_success (auto-freezes + binds pass to sha256 v1)
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "edit_file", {
              path: "app.mjs",
              search: "x + 1",
              replace: "x * 2",
              verify_on_success: { command: "node test.mjs" },
            }),
          ]),
        )
        // Turn 3: edits app.mjs again WITHOUT verify_on_success -> invalidates pass!
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c3", "edit_file", {
              path: "app.mjs",
              search: "x * 2",
              replace: "x * 2 // commented",
            }),
          ]),
        )
        // Turn 4: tries to finish without re-verifying -> MUST be blocked by Verification Freeze Gate!
        .mockResolvedValueOnce(mkAnswer("コメント追加のみで完了しました。"))
        // Turn 5: after gate nudge, re-runs frozen `node test.mjs` via bash -> binds to sha256 v2!
        .mockResolvedValueOnce(mkAnswer("", [mkCall("c4", "bash", { command: "node test.mjs" })]))
        // Turn 6: completes cleanly
        .mockResolvedValueOnce(mkAnswer("再検証を通過したため完了しました。"));

      const { run, session, logEntries } = makeLoop({
        rootDir: dir,
        llmClient: { streamTurn },
      });

      const res = await run();
      expect(res.endReason).toBe("completed");
      expect(streamTurn).toHaveBeenCalledTimes(6);

      // Verify gate nudge was injected after Turn 4
      const gateNudge = session.messages.find(
        (m) => m.role === "user" && m.content.includes("[Verification Freeze Gate"),
      );
      expect(gateNudge).toBeDefined();

      // Verify pass_invalidated + completion_blocked + second pass_recorded logged
      const freezeEvents = logEntries.filter((e) => e.type === "verification_freeze");
      expect(
        freezeEvents.some((e) => e.type === "verification_freeze" && e.action === "pass_invalidated"),
      ).toBe(true);
      expect(
        freezeEvents.some((e) => e.type === "verification_freeze" && e.action === "completion_blocked"),
      ).toBe(true);
      const passes = freezeEvents.filter(
        (e) => e.type === "verification_freeze" && e.action === "pass_recorded",
      );
      expect(passes.length).toBe(2);
    });
  });

  it("detects out-of-band external file mutation after pass via live SHA-256 freshness check", async () => {
    await withDisposableDir("doppo-vfreeze-external-", async (dir) => {
      const appPath = path.join(dir, "app.mjs");
      fs.writeFileSync(appPath, "export const double = (x) => x + 1;\n", "utf8");
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './app.mjs';\nassert.equal(double(5), 10);\nconsole.log('OK');\n",
        "utf8",
      );

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(mkAnswer("", [mkCall("c1", "read_file", { path: "app.mjs" })]))
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "edit_file", {
              path: "app.mjs",
              search: "x + 1",
              replace: "x * 2",
              verify_on_success: { command: "node test.mjs" },
            }),
          ]),
        )
        .mockImplementationOnce(async () => {
          // Mutate app.mjs externally right before the model tries to finish.
          fs.writeFileSync(appPath, "export const double = (x) => 0;\n", "utf8");
          return mkAnswer("完了しました。");
        });

      const { run, logEntries } = makeLoop({
        rootDir: dir,
        llmClient: { streamTurn },
        maxVerificationRetries: 0,
      });

      const res = await run();
      expect(res.endReason).toBe("audit_failed");
      expect(
        logEntries.some(
          (e) =>
            e.type === "verification_freeze" &&
            e.action === "pass_invalidated" &&
            e.reason === "target_hash_stale",
        ),
      ).toBe(true);
    });
  });

  it("fails verification when passCriteria mustContain/mustNotContain are violated despite exit code 0", async () => {
    await withDisposableDir("doppo-vfreeze-criteria-", async (dir) => {
      fs.writeFileSync(path.join(dir, "app.mjs"), "export const x = 1;\n", "utf8");
      fs.writeFileSync(path.join(dir, "test.mjs"), "console.log('SKIPPED all tests');\n", "utf8");

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(mkAnswer("", [mkCall("c1", "read_file", { path: "app.mjs" })]))
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "edit_file", {
              path: "app.mjs",
              search: "x = 1",
              replace: "x = 2",
              verify_on_success: { command: "node test.mjs" },
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("終了コード0のため完了しました。"));

      const { run, session } = makeLoop({
        rootDir: dir,
        llmClient: { streamTurn },
        frozenVerification: {
          command: "node test.mjs",
          targets: ["app.mjs"],
          mustContain: ["ALL_PASSED"],
          mustNotContain: ["SKIPPED"],
        },
        maxVerificationRetries: 0,
      });

      const res = await run();
      expect(res.endReason).toBe("audit_failed");
      const c2Msg = session.messages.find((m) => m.role === "tool" && m.id === "c2");
      const out = c2Msg && c2Msg.role === "tool" ? c2Msg.output : "";
      expect(out).toContain("status: failed");
      expect(out).toContain("pass_criteria_missing_required_output");
    });
  });
});

describe("verification failure summary policy & session lifecycle", () => {
  it("returns actionable diagnostics while omitting passing chatter, internal frames, and non-target test source snippets", () => {
    const raw = [
      "npm notice run test",
      "RUN v2.1.9 /workspace",
      " ✓ tests/passing-a.test.ts (10 tests) 12ms",
      " ✓ tests/passing-b.test.ts (8 tests) 9ms",
      " FAIL  tests/hidden-oracle.test.ts > billing > rejects negative amount",
      "AssertionError: expected 100 to deeply equal 0",
      " ❯ tests/hidden-oracle.test.ts:42:17",
      "   40|   const secretFixture = 99999;",
      "   41|   const out = charge(-5);",
      " > 42|   expect(out).toBe(0);",
      "     |               ^",
      "    at charge (/workspace/src/billing.ts:14:9)",
      "    at Module._compile (node:internal/modules/cjs/loader:1234:14)",
      "    at runTest (/workspace/node_modules/vitest/dist/chunk.js:500:12)",
      " Tests  1 failed | 18 passed (19)",
      "(exit code: 1)",
    ].join("\n");

    const summary = summarizeVerificationFailure(raw, {
      command: "npm test",
      revision: 1,
      authorTargets: ["src/billing.ts"],
    });

    // Returned: exit code, failure header, error message, project stack frame, summary counts
    expect(summary).toContain("exit_code=1");
    expect(summary).toContain("AssertionError: expected 100 to deeply equal 0");
    expect(summary).toContain("src/billing.ts:14:9");
    expect(summary).toContain("Tests  1 failed | 18 passed (19)");

    // Hidden: passing tests, node:internal/node_modules frames, and non-target verifier source snippet
    expect(summary).not.toContain("passing-a.test.ts");
    expect(summary).not.toContain("node:internal");
    expect(summary).not.toContain("node_modules/vitest");
    expect(summary).not.toContain("secretFixture = 99999");
  });

  it("keeps normal harness-frozen verify_on_success flow green and isolates Session.clone/clearConversation", async () => {
    await withDisposableDir("doppo-vfreeze-normal-", async (dir) => {
      fs.writeFileSync(path.join(dir, "app.mjs"), "export const double = (x) => x + 1;\n", "utf8");
      fs.writeFileSync(
        path.join(dir, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './app.mjs';\nassert.equal(double(5), 10);\nconsole.log('NORMAL_FROZEN_OK');\n",
        "utf8",
      );

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(mkAnswer("", [mkCall("c1", "read_file", { path: "app.mjs" })]))
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "edit_file", {
              path: "app.mjs",
              search: "x + 1",
              replace: "x * 2",
              verify_on_success: { command: "node test.mjs" },
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("検証通過を確認し完了しました。"));

      const { run, session } = makeLoop({
        rootDir: dir,
        llmClient: { streamTurn },
        frozenVerification: {
          command: "node test.mjs",
          targets: ["app.mjs"],
          mustContain: ["NORMAL_FROZEN_OK"],
        },
      });

      const res = await run();
      expect(res.endReason).toBe("completed");
      expect(res.totalTurns).toBe(3);
      expect(res.skippedModelCalls).toBe(1);
      expect(session.verification.getLastPass()?.targetHashes["app.mjs"]).toMatch(/^[a-f0-9]{64}$/);

      // Session.clone preserves frozen state independently; clearConversation and clear both reset it.
      const forked = session.clone();
      const forked2 = session.clone();
      expect(forked.verification.getStatus()).toBe("frozen");
      expect(forked.verification.getLastPass()?.specHash).toBe(
        session.verification.getFrozenSpec()?.specHash,
      );
      session.clearConversation();
      expect(session.verification.getStatus()).toBe("none");
      expect(forked.verification.getStatus()).toBe("frozen");
      forked2.clear();
      expect(forked2.verification.getStatus()).toBe("none");
      expect(forked2.verification.getLastPass()).toBeNull();
    });
  });

  it("hashes --flag=path configs and extensionless node scripts, and hides test code frames even with empty or root-level targets", async () => {
    await withDisposableDir("doppo-vfreeze-assets-extra-", async (dir) => {
      fs.writeFileSync(path.join(dir, "foo.ts"), "export const x = 1;\n", "utf8");
      fs.writeFileSync(path.join(dir, "vitest.custom.config.ts"), "export default {};\n", "utf8");
      fs.writeFileSync(path.join(dir, "verify_script"), "console.log('OK');\n", "utf8");

      const ctrl1 = new VerificationFreezeController();
      const f1 = await ctrl1.freeze(
        { command: "npx vitest run --config=vitest.custom.config.ts", targets: ["foo.ts"], source: "harness" },
        dir,
        { bashApprovalMode: "dangerous" },
      );
      expect(f1.ok).toBe(true);
      if (f1.ok) {
        expect(f1.spec.verifierAssetHashes["vitest.custom.config.ts"]).toMatch(/^[a-f0-9]{64}$/);
      }

      const ctrl2 = new VerificationFreezeController();
      const f2 = await ctrl2.freeze(
        { command: "node verify_script", targets: ["foo.ts"], source: "harness" },
        dir,
        { bashApprovalMode: "dangerous" },
      );
      expect(f2.ok).toBe(true);
      if (f2.ok) {
        expect(f2.spec.verifierAssetHashes["verify_script"]).toMatch(/^[a-f0-9]{64}$/);
      }

      const raw = [
        " FAIL  tests/foo.ts > hidden test",
        "AssertionError: expected 1 to equal 2",
        " ❯ tests/foo.ts:10:5",
        " > 10|   const hiddenVal = 42;",
        "(exit code: 1)",
      ].join("\n");
      // Root target `foo.ts` must NOT match `tests/foo.ts`
      const sRoot = summarizeVerificationFailure(raw, { command: "npm test", authorTargets: ["foo.ts"] });
      expect(sRoot).not.toContain("hiddenVal = 42");
      // Empty authorTargets must still hide `tests/...` verifier code frames
      const sEmpty = summarizeVerificationFailure(raw, { command: "npm test", authorTargets: [] });
      expect(sEmpty).not.toContain("hiddenVal = 42");
    });
  });
});
