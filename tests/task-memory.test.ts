import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { ContextManager } from "../src/core/context-manager.js";
import { Session } from "../src/core/session.js";
import { TaskMemoryStore } from "../src/core/task-memory.js";
import { buildResumeHandoff } from "../src/core/turn-recovery.js";
import { readBlockedReason, writeBlockedReason } from "../src/tools/safety/sensitive-paths.js";

function withDisposableDir<T>(prefix: string, fn: (dir: string) => Promise<T>): Promise<T> {
  const tmpRoot = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(tmpRoot, prefix));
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

describe("Theme 3: persistent task memory (traces, staleness, anchors, notebook, scoped lessons)", () => {
  it("appends traces to .doppo/task-memory/traces.jsonl, omits stale traces when file hashes change, and keeps .doppo blocked for agent file tools", async () => {
    await withDisposableDir("doppo-t3-traces-", async (dir) => {
      const target = path.join(dir, "app.mjs");
      fs.writeFileSync(target, "export const v = 1;\n", "utf8");

      const store = new TaskMemoryStore(dir);
      const t1 = store.appendTrace({
        id: "tr-edit-1",
        type: "edit",
        summary: "Initial edit of app.mjs",
        filePaths: ["app.mjs"],
        detail: "Full detailed diff body that must NOT appear in compaction anchor.",
      });
      const t2 = store.appendTrace({
        id: "tr-decision-1",
        type: "decision",
        summary: "Keep exported function signature stable",
        filePaths: [],
      });
      expect(fs.existsSync(store.tracesPath)).toBe(true);
      // Phase 1 security boundary: .doppo remains blocked for generic file tools!
      expect(readBlockedReason(store.tracesPath, dir)).not.toBeNull();
      expect(writeBlockedReason(store.tracesPath, dir)).not.toBeNull();

      // While app.mjs matches hash, both traces are active and appear in anchors (1-line only, no detail)
      const anchorsBefore = store.formatCompactionAnchors();
      expect(anchorsBefore).toEqual([
        "[tr-edit-1] (edit) Initial edit of app.mjs",
        "[tr-decision-1] (decision) Keep exported function signature stable",
      ]);
      expect(anchorsBefore.join("\n")).not.toContain("Full detailed diff body");
      expect(store.getTraceById("tr-edit-1")?.detail).toContain("Full detailed diff body");

      // Mutate app.mjs on disk -> tr-edit-1 becomes stale!
      fs.writeFileSync(target, "export const v = 2;\n", "utf8");
      const evaluated = store.loadTracesWithFreshness();
      const ev1 = evaluated.find((e) => e.id === t1.id);
      expect(ev1?.effectiveStatus).toBe("stale");
      expect(ev1?.staleFiles).toEqual(["app.mjs"]);

      // Default stalePolicy="omit" excludes stale trace; "annotate" tags it [STALE]
      const omitted = store.formatTracesForContext({ stalePolicy: "omit" });
      expect(omitted).not.toContain("tr-edit-1");
      expect(omitted).toContain(t2.id);

      const annotated = store.formatTracesForContext({ stalePolicy: "annotate" });
      expect(annotated).toContain("[tr-edit-1]");
      expect(annotated).toContain("[STALE: changed=app.mjs]");

      // Superseding t2 removes t2 from active injection
      store.appendTrace({
        id: "tr-decision-2",
        type: "decision",
        summary: "Updated signature decision",
        supersedes: t2.id,
      });
      const afterSupersede = store.formatTracesForContext();
      expect(afterSupersede).not.toContain(t2.id);
      expect(afterSupersede).toContain("tr-decision-2");

      // Compaction handoff carries ONLY compact trace anchors
      const handoff = buildResumeHandoff({
        scratchpad: "",
        fileChanges: [],
        recentAssistantText: null,
        traceAnchors: store.formatCompactionAnchors(),
      });
      expect(handoff).toContain("Task Memory Anchors");
      expect(handoff).toContain("[tr-decision-2]");
      expect(handoff).not.toContain("tr-edit-1");
    });
  });

  it("scaffolds notebook.md with 5 canonical sections and records harness milestones", async () => {
    await withDisposableDir("doppo-t3-notebook-", async (dir) => {
      const store = new TaskMemoryStore(dir);
      const initial = store.ensureNotebook("Implement Theme 3 task memory");
      expect(initial).toContain("## 目的");
      expect(initial).toContain("## 完了");
      expect(initial).toContain("## 未解決");
      expect(initial).toContain("## 決定");
      expect(initial).toContain("## 次の一手");

      const m1 = store.recordMilestone("edit_complete", "Edited src/core/task-memory.ts");
      const m2 = store.recordMilestone("verification_passed", "npm test 214/214 PASS");
      const m3 = store.recordMilestone("pre_compaction", "Continue with Theme 4");
      expect(m1).toContain("edit_complete");
      expect(m2).toContain("verification_passed");
      expect(m3).toContain("pre_compaction");

      const nb = fs.readFileSync(store.notebookPath, "utf8");
      expect(nb).toContain("Edited src/core/task-memory.ts");
      expect(nb).toContain("npm test 214/214 PASS");
      expect(nb).toContain("Continue with Theme 4");
    });
  });

  it("gates scoped lessons on verified failure->success pairs and injects lessons ONLY for matching scope", async () => {
    await withDisposableDir("doppo-t3-lessons-", async (dir) => {
      fs.writeFileSync(path.join(dir, "a.ts"), "export const a = 1;\n", "utf8");
      const store = new TaskMemoryStore(dir);

      const failTr = store.appendTrace({
        id: "tr-fail-1",
        type: "failure",
        summary: "git status trim stripped leading space",
        filePaths: ["a.ts"],
      });
      const unverifiedTr = store.appendTrace({
        id: "tr-edit-2",
        type: "edit",
        summary: "Changed trim to raw output",
        filePaths: ["a.ts"],
        verifiedPass: false,
      });

      // Rejected: unverified success trace
      const bad1 = store.recordLesson({
        scope: "doppo-git",
        lesson: "Never call .trim() on git status --porcelain output",
        failureTraceId: failTr.id,
        successTraceId: unverifiedTr.id,
      });
      expect(bad1.ok).toBe(false);
      if (!bad1.ok) expect(bad1.code).toBe("unverified_success_trace");

      // Rejected: missing failure trace
      const passTr = store.appendTrace({
        id: "tr-pass-1",
        type: "test",
        summary: "worker-coordination tests passed",
        filePaths: ["a.ts"],
        verifies: failTr.id,
        verifiedPass: true,
      });
      const bad2 = store.recordLesson({
        scope: "doppo-git",
        lesson: "Never call .trim() on git status --porcelain output",
        failureTraceId: "no-such-failure",
        successTraceId: passTr.id,
      });
      expect(bad2.ok).toBe(false);
      if (!bad2.ok) expect(bad2.code).toBe("missing_failure_trace");

      // Accepted: verified failure -> success pair with fresh hashes
      const ok = store.recordLesson({
        scope: "doppo-git",
        lesson: "Never call .trim() on git status --porcelain output",
        failureTraceId: failTr.id,
        successTraceId: passTr.id,
      });
      expect(ok.ok).toBe(true);

      // Tail context injects lessons ONLY when scope matches!
      const matchedCtx = store.buildTailContext({ scope: "doppo-git" });
      const otherScopeCtx = store.buildTailContext({ scope: "frontend-ui" });
      expect(matchedCtx).toContain("Never call .trim() on git status --porcelain output");
      expect(otherScopeCtx).not.toContain("Never call .trim() on git status --porcelain output");

      // Tail injection leaves static system prompt byte-identical
      const session = new Session();
      session.push({ role: "user", content: "Work on git utils" });
      session.setTaskMemoryContext(matchedCtx);
      const built = new ContextManager().buildPrompt(DEFAULT_SETTINGS.system_prompt, session);
      expect(built.system).toBe(DEFAULT_SETTINGS.system_prompt);
      const tail = built.messages[built.messages.length - 1];
      expect(tail && tail.role === "user" ? tail.content : "").toContain("<task-memory>");
    });
  });
});
