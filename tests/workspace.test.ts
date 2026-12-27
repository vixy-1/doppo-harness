import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { CheckpointStore } from "../src/core/checkpoint-store.js";
import { normalizeGoalState } from "../src/core/goal-store.js";
import { ThreadStore } from "../src/core/thread-store.js";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { runWorkerSubagent } from "../src/core/worker-subagent.js";
import {
  createUnifiedDiff,
  STAGING_MARKER,
  WorkspaceSync,
} from "../src/core/workspace-sync.js";

describe("workspace and session data", () => {
  let root: string;

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-data-contract-"));
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  function fixture() {
    const source = path.join(root, "source");
    fs.mkdirSync(source);
    fs.writeFileSync(path.join(source, "a.txt"), "baseline A\n");
    fs.writeFileSync(path.join(source, "b.txt"), "baseline B\n");
    const sync = WorkspaceSync.build(source, path.join(root, "staging"));
    return { source, sync };
  }

  it("applies only selected files and preserves independently edited source files", () => {
    const { source, sync } = fixture();
    fs.writeFileSync(path.join(sync.stagingDir, "a.txt"), "new A\n");
    fs.writeFileSync(path.join(sync.stagingDir, "b.txt"), "new B\n");
    expect(sync.accept([]).changed).toEqual([]);
    expect(sync.accept(["a.txt"]).changed).toEqual(["a.txt"]);
    fs.writeFileSync(path.join(source, "b.txt"), "human B\n");
    const result = sync.accept(["b.txt"]);
    expect(result.conflicts).toEqual([expect.objectContaining({ path: "b.txt" })]);
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("new A\n");
    expect(fs.readFileSync(path.join(source, "b.txt"), "utf8")).toBe("human B\n");
  });

  it("rejects staging changes by refreshing from source and does not change source files", () => {
    const { source, sync } = fixture();
    fs.writeFileSync(path.join(sync.stagingDir, "a.txt"), "discard this\n");
    expect(sync.reject(["a.txt"]).changed).toEqual(["a.txt"]);
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("baseline A\n");
    expect(sync.getChanges()).toEqual([]);
  });

  it("refuses to diff or accept from an emptied staging copy and never deletes source files", () => {
    const { source, sync } = fixture();
    // Simulate the staging workspace being emptied outside the harness.
    for (const name of ["a.txt", "b.txt", STAGING_MARKER]) {
      fs.rmSync(path.join(sync.stagingDir, name));
    }
    // Fail closed: without the verified marker the staging->source diff would
    // report every Source file as deleted, so both operations must refuse.
    expect(() => sync.getChanges()).toThrow(/staging/);
    expect(() => sync.accept()).toThrow(/staging/);
    // Source files must survive intact.
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("baseline A\n");
    expect(fs.readFileSync(path.join(source, "b.txt"), "utf8")).toBe("baseline B\n");
  });

  it("refuses bulk accept when staging kept its marker but lost every file", () => {
    const { source, sync } = fixture();
    // Emptied staging that still carries a VALID marker: the marker check
    // alone would trust the diff, which now reports every baseline file as
    // deleted. Bulk accept must fail closed instead of mass-deleting Source.
    for (const name of ["a.txt", "b.txt"]) {
      fs.rmSync(path.join(sync.stagingDir, name));
    }
    expect(() => sync.accept()).toThrow(/mass deletion/);
    // Source files must survive intact.
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("baseline A\n");
    expect(fs.readFileSync(path.join(source, "b.txt"), "utf8")).toBe("baseline B\n");
    // An explicit per-file selection still works (user-confirmed deletion).
    expect(sync.accept(["a.txt"]).changed).toEqual(["a.txt"]);
    expect(fs.existsSync(path.join(source, "a.txt"))).toBe(false);
    expect(fs.readFileSync(path.join(source, "b.txt"), "utf8")).toBe("baseline B\n");
  });

  it("rollback of a new file preserves a directory that existed before the turn", () => {
    const checkpoints = new CheckpointStore();
    fs.mkdirSync(path.join(root, "empty-dir"));
    const id = checkpoints.beginTurn(1);
    checkpoints.snapshotFileIfNeeded(id, root, path.join("empty-dir", "new.txt"));
    fs.writeFileSync(path.join(root, "empty-dir", "new.txt"), "created\n");
    expect(checkpoints.finalizeTurn(id)).toBeTruthy();

    const result = checkpoints.rollbackTo(id, root);
    expect(result).toMatchObject({ ok: true, deleted: ["empty-dir/new.txt"] });
    expect(fs.existsSync(path.join(root, "empty-dir", "new.txt"))).toBe(false);
    // The directory pre-existed the turn: pruning must stop at it.
    expect(fs.statSync(path.join(root, "empty-dir")).isDirectory()).toBe(true);
  });

  it("rollback of a new file still prunes directories the turn itself created", () => {
    const checkpoints = new CheckpointStore();
    const id = checkpoints.beginTurn(1);
    checkpoints.snapshotFileIfNeeded(id, root, path.join("made-up", "new.txt"));
    fs.mkdirSync(path.join(root, "made-up"), { recursive: true });
    fs.writeFileSync(path.join(root, "made-up", "new.txt"), "created\n");

    expect(checkpoints.rollbackTo(id, root)).toMatchObject({ ok: true });
    expect(fs.existsSync(path.join(root, "made-up", "new.txt"))).toBe(false);
    // `made-up` did not exist before the turn, so the prune removes it.
    expect(fs.existsSync(path.join(root, "made-up"))).toBe(false);
  });

  it("rolls back only in the workspace that owns the checkpoint", () => {
    const { source, sync } = fixture();
    const checkpoints = new CheckpointStore();
    const id = checkpoints.beginTurn(1);
    checkpoints.snapshotFileIfNeeded(id, sync.stagingDir, "a.txt");
    fs.writeFileSync(path.join(sync.stagingDir, "a.txt"), "edited\n");
    expect(checkpoints.finalizeTurn(id)).toBeTruthy();
    const wrongRoot = checkpoints.rollbackTo(id, source);
    expect(wrongRoot).toMatchObject({ ok: false });
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("baseline A\n");
    expect(checkpoints.rollbackTo(id, sync.stagingDir)).toMatchObject({ ok: true, restored: ["a.txt"] });
    expect(fs.readFileSync(path.join(sync.stagingDir, "a.txt"), "utf8")).toBe("baseline A\n");
  });

  it("fails a rollback cleanly on a target conflict without half-rolling-back earlier files", () => {
    const checkpoints = new CheckpointStore();
    fs.writeFileSync(path.join(root, "a.txt"), "original A\n");
    fs.writeFileSync(path.join(root, "b.txt"), "original B\n");
    const id = checkpoints.beginTurn(1);
    checkpoints.snapshotFileIfNeeded(id, root, "a.txt");
    checkpoints.snapshotFileIfNeeded(id, root, "b.txt");
    expect(checkpoints.finalizeTurn(id)).toBeTruthy();

    fs.writeFileSync(path.join(root, "a.txt"), "edited A\n");
    fs.writeFileSync(path.join(root, "b.txt"), "edited B\n");
    // One rollback target is replaced by a directory: the pre-mutation
    // validation must abort the whole rollback.
    fs.rmSync(path.join(root, "a.txt"));
    fs.mkdirSync(path.join(root, "a.txt"));

    const result = checkpoints.rollbackTo(id, root);
    expect(result).toMatchObject({ ok: false });
    if (!result.ok) {
      expect(result.error).toContain("a.txt");
      expect(result.error).toContain("directory");
    }
    // No partial rollback: b.txt keeps its post-edit state.
    expect(fs.readFileSync(path.join(root, "b.txt"), "utf8")).toBe("edited B\n");
    expect(fs.statSync(path.join(root, "a.txt")).isDirectory()).toBe(true);
    // The checkpoint stays on the stack so the user can resolve and retry.
    expect(checkpoints.list(root).some((cp) => cp.files.includes("a.txt"))).toBe(true);
  });

  it("shows a small change in a large file with the correct hunk offset", () => {
    const before = Array.from({ length: 20_000 }, (_, i) => "line " + (i + 1));
    const after = before.slice();
    after[9999] = "replacement";
    const diff = createUnifiedDiff(before.join("\n"), after.join("\n"), "large.txt");
    expect(diff).toContain("-line 10000");
    expect(diff).toContain("+replacement");
    expect(diff).toMatch(/@@ -999\d,/);
  });

  it("persists tool pairing and keeps forked thread state independent", () => {
    const storePath = path.join(root, "threads.json");
    const store = new ThreadStore(storePath);
    const origin = store.recordUserMessage("Read notes");
    origin.session.push({
      role: "assistant", content: null, reasoning: "inspect notes",
      reasoningProviderMetadata: { anthropic: { signature: "sig-1" } },
      calls: [{
        id: "read-1", name: "read_file", arguments: "{}",
        providerMetadata: { google: { thoughtSignature: "thought-1" } },
      }],
    });
    origin.session.push({ role: "tool", output: "contents", name: "read_file", id: "read-1" });
    store.touchThread(origin.id);
    const loaded = new ThreadStore(storePath);
    const original = loaded.getThread(origin.id)!;
    const fork = loaded.forkThread(origin.id)!;
    fork.session.messages.pop();
    expect(original.session.messages.slice(-2)).toEqual([
      expect.objectContaining({
        role: "assistant",
        reasoning: "inspect notes",
        reasoningProviderMetadata: { anthropic: { signature: "sig-1" } },
        calls: [expect.objectContaining({
          id: "read-1",
          providerMetadata: { google: { thoughtSignature: "thought-1" } },
        })],
      }),
      expect.objectContaining({ role: "tool", id: "read-1" }),
    ]);
  });

  it("protects a parent file created while an isolated worker was editing its copy", async () => {
    const usage = { inputTokens: 20, outputTokens: 4, totalTokens: 24 };
    const result = await runWorkerSubagent({
      parentRootDir: root,
      settings: { ...DEFAULT_SETTINGS, auto_compaction: false },
      logger: { filePath: "", write: async () => {} },
      abortSignal: new AbortController().signal,
      llmClient: {
        async streamTurn({ messages }) {
          if (messages.some((message) => message.role === "tool")) {
            return { text: "Draft finished.", toolCalls: [], usage };
          }
          fs.writeFileSync(path.join(root, "draft.txt"), "human edit");
          return {
            text: "", usage,
            toolCalls: [{ id: "draft", name: "write_file", arguments: '{"path":"draft.txt","content":"worker edit"}' }],
          };
        },
      },
    }, { task: "Write a draft" });
    expect(result.applied).toBe(false);
    expect(result.conflicts).toEqual([expect.objectContaining({ path: "draft.txt" })]);
    expect(fs.readFileSync(path.join(root, "draft.txt"), "utf8")).toBe("human edit");
  });

  it("reports ok:false (not true) when a completed worker's apply hits a conflict", async () => {
    const usage = { inputTokens: 20, outputTokens: 4, totalTokens: 24 };
    const result = await runWorkerSubagent({
      parentRootDir: root,
      settings: { ...DEFAULT_SETTINGS, auto_compaction: false },
      logger: { filePath: "", write: async () => {} },
      abortSignal: new AbortController().signal,
      llmClient: {
        async streamTurn({ messages }) {
          if (messages.some((message) => message.role === "tool")) {
            return { text: "Draft finished.", toolCalls: [], usage };
          }
          // Human edit lands in the parent before the worker completes.
          fs.writeFileSync(path.join(root, "draft.txt"), "human edit");
          return {
            text: "", usage,
            toolCalls: [{ id: "draft", name: "write_file", arguments: '{"path":"draft.txt","content":"worker edit"}' }],
          };
        },
      },
    }, { task: "Write a draft", applyChanges: true });
    // The worker itself completed, but the conflicted apply must surface as a
    // failed tool result — never ok:true.
    expect(result.status).toBe("completed");
    expect(result.ok).toBe(false);
    expect(result.applied).toBe(false);
    expect(result.conflicts).toEqual([expect.objectContaining({ path: "draft.txt" })]);
    expect(fs.readFileSync(path.join(root, "draft.txt"), "utf8")).toBe("human edit");
  });

  it("refuses to apply partial worker edits when the worker fails to complete", async () => {
    const usage = { inputTokens: 20, outputTokens: 4, totalTokens: 24 };
    let turn = 0;
    const result = await runWorkerSubagent({
      parentRootDir: root,
      settings: { ...DEFAULT_SETTINGS, auto_compaction: false },
      logger: { filePath: "", write: async () => {} },
      abortSignal: new AbortController().signal,
      llmClient: {
        async streamTurn() {
          turn += 1;
          if (turn === 1) {
            return {
              text: "",
              usage,
              toolCalls: [
                {
                  id: "partial-1",
                  name: "write_file",
                  arguments: '{"path":"partial.txt","content":"half-baked"}',
                },
              ],
            };
          }
          // Unfinished stub on the final turn triggers max_steps instead of completed.
          return { text: "うーん", toolCalls: [], usage };
        },
      },
    }, { task: "Edit partially", maxSteps: 2 });

    expect(result.status).toBe("max_steps");
    expect(result.ok).toBe(false);
    expect(result.applied).toBe(false);
    expect(fs.existsSync(path.join(root, "partial.txt"))).toBe(false);
  });
});

describe("goal state boolean strictness", () => {
  it("treats autoContinue '0'/'no' and junk values as false, never true", () => {
    // Strict coercion: only real booleans and "true"/"false"/"1"/"0" are
    // honored; anything else falls back to false.
    expect(normalizeGoalState({ autoContinue: "0" }).autoContinue).toBe(false);
    expect(normalizeGoalState({ autoContinue: " no " }).autoContinue).toBe(false);
    expect(normalizeGoalState({ autoContinue: "false" }).autoContinue).toBe(false);
    expect(normalizeGoalState({ autoContinue: "yes" }).autoContinue).toBe(false);
    expect(normalizeGoalState({ autoContinue: 1 }).autoContinue).toBe(false);
    expect(normalizeGoalState({ autoContinue: [] }).autoContinue).toBe(false);
    expect(normalizeGoalState({}).autoContinue).toBe(false);
    // The two accepted truthy spellings.
    expect(normalizeGoalState({ autoContinue: "1" }).autoContinue).toBe(true);
    expect(normalizeGoalState({ autoContinue: "true" }).autoContinue).toBe(true);
    expect(normalizeGoalState({ autoContinue: true }).autoContinue).toBe(true);
  });
});
