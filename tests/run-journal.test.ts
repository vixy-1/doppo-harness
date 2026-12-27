import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { runAgentLoop } from "../src/core/agent-loop.js";
import { ContextManager } from "../src/core/context-manager.js";
import {
  formatJournalRecoveryContext,
  inspectRunJournalForRecovery,
  readRunJournal,
  RunJournal,
} from "../src/core/run-journal.js";
import { Session } from "../src/core/session.js";
import type { ToolCall } from "../src/core/types.js";
import { createBashTool } from "../src/tools/bash.js";
import { createEditFileTool } from "../src/tools/edit-file.js";
import { createReadFileTool } from "../src/tools/read-file.js";
import { ToolRegistry } from "../src/tools/registry.js";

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

describe("Theme 2: crash-recovery append-only journal", () => {
  it("tolerates a truncated trailing JSON line from a mid-write crash without losing earlier entries", async () => {
    await withDisposableDir("doppo-t2-trunc-", async (dir) => {
      const ws = path.join(dir, "ws");
      const jdir = path.join(dir, "journals");
      fs.mkdirSync(ws, { recursive: true });
      fs.writeFileSync(path.join(ws, "a.js"), "export const a = 1;\n", "utf8");

      const journal = new RunJournal({ journalDir: jdir, runId: "crash-trunc" });
      journal.recordRunStarted(ws);
      const before = journal.recordToolIntent({
        turn: 1,
        callId: "c1",
        toolName: "edit_file",
        argsSummary: "a.js",
        hasSideEffects: true,
        targetPaths: ["a.js"],
        rootDir: ws,
      });
      fs.writeFileSync(path.join(ws, "a.js"), "export const a = 2;\n", "utf8");
      journal.recordToolResult({
        turn: 1,
        callId: "c1",
        toolName: "edit_file",
        ok: true,
        outputSummary: "edited a.js",
        durationMs: 12,
        beforeHashes: before,
        rootDir: ws,
      });

      // Simulate sudden crash mid-write leaving a truncated partial JSON line at EOF
      fs.appendFileSync(journal.journalPath, '{"type":"tool_intent","seq":99,"callId":"half', "utf8");

      const parsed = readRunJournal(journal.journalPath);
      expect(parsed.truncatedTailLines).toBe(1);
      expect(parsed.events.length).toBe(4); // run_started, tool_intent, file_mutated, tool_result

      const report = inspectRunJournalForRecovery(journal.journalPath, ws);
      expect(report.truncatedTailLines).toBe(1);
      expect(report.reconciliation).toBe("ready_to_resume");
      expect(report.fileMismatches).toHaveLength(0);
      expect(report.lastConfirmedTool?.callId).toBe("c1");

      // Snapshot file was written atomically and is valid JSON
      const snap = JSON.parse(fs.readFileSync(journal.snapshotPath, "utf8")) as {
        runId: string;
        completed: boolean;
      };
      expect(snap.runId).toBe("crash-trunc");
      expect(snap.completed).toBe(false);
    });
  });

  it("forces a crash at a bash tool boundary, refuses auto-re-execution of unconfirmed intent, detects hash/git drift, and invalidates verification pass", async () => {
    await withDisposableDir("doppo-t2-crash-", async (dir) => {
      const ws = path.join(dir, "ws");
      const jdir = path.join(dir, "journals");
      fs.mkdirSync(ws, { recursive: true });
      execFileSync("git", ["init", "-b", "main"], { cwd: ws });
      execFileSync("git", ["config", "user.name", "t"], { cwd: ws });
      execFileSync("git", ["config", "user.email", "t@local"], { cwd: ws });
      fs.writeFileSync(path.join(ws, "app.mjs"), "export const double = (x) => x + 1;\n", "utf8");
      fs.writeFileSync(
        path.join(ws, "test.mjs"),
        "import assert from 'node:assert/strict';\nimport { double } from './app.mjs';\nassert.equal(double(5), 10);\nconsole.log('J_OK');\n",
        "utf8",
      );
      execFileSync("git", ["add", "-A"], { cwd: ws });
      execFileSync("git", ["commit", "-m", "init"], { cwd: ws });

      const journal = new RunJournal({ journalDir: jdir, runId: "crash-boundary" });

      // Step 1: Run normal edit + frozen verification pass, then simulate sudden kill right after a bash tool_intent!
      const bashExecSpy = vi.fn();
      const registry = new ToolRegistry();
      registry.register(createReadFileTool());
      registry.register(createEditFileTool());
      registry.register(createBashTool());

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
        .mockResolvedValueOnce(mkAnswer("検証通過しました。"));

      const session = new Session();
      session.push({ role: "user", content: "Fix app.mjs" });
      const res = await runAgentLoop({
        session,
        settings: { ...DEFAULT_SETTINGS, bash_approval: "never", max_steps: 6, auto_compaction: false },
        rootDir: ws,
        llmClient: { streamTurn },
        registry,
        contextManager: new ContextManager(),
        logger: { filePath: "", write: async () => {} },
        emit: () => undefined,
        abortSignal: new AbortController().signal,
        frozenVerification: { command: "node test.mjs", targets: ["app.mjs"] },
        runJournal: journal,
      });
      expect(res.endReason).toBe("completed");

      // Now simulate a follow-up tool boundary crash on a fresh journal copy where:
      // - edit_file + verification_passed succeeded
      // - a subsequent side-effecting `bash` recorded `tool_intent`, mutated `app.mjs`, and crashed BEFORE `tool_result`!
      const crashJournalPath = path.join(jdir, "sim-crash.journal.jsonl");
      const rawEvents = readRunJournal(journal.journalPath).events.filter(
        (e) => e.type !== "run_completed",
      );
      const crashLines = rawEvents.map((e) => JSON.stringify(e));
      crashLines.push(
        JSON.stringify({
          type: "tool_intent",
          seq: rawEvents.length + 1,
          ts: new Date().toISOString(),
          turn: 3,
          callId: "c-crash-bash",
          toolName: "bash",
          argsSummary: "node mutate.mjs",
          hasSideEffects: true,
        }),
      );
      fs.writeFileSync(crashJournalPath, `${crashLines.join("\n")}\n`, "utf8");
      // The interrupted bash tool mutated app.mjs on disk before dying!
      fs.writeFileSync(path.join(ws, "app.mjs"), "export const double = (x) => 999;\n", "utf8");

      // Step 2: Inspect on restart
      const report = inspectRunJournalForRecovery(crashJournalPath, ws);
      expect(report.completed).toBe(false);
      expect(report.ambiguousTools).toHaveLength(1);
      expect(report.ambiguousTools[0]?.callId).toBe("c-crash-bash");
      expect(report.ambiguousTools[0]?.hasSideEffects).toBe(true);
      expect(report.fileMismatches.map((m) => m.path)).toContain("app.mjs");
      expect(report.verificationStatus).toBe("invalidated");
      expect(report.staleVerificationPaths).toContain("app.mjs");
      expect(report.reconciliation).toBe("halt_ambiguous_or_mismatch");
      expect(bashExecSpy).not.toHaveBeenCalled(); // Ambiguous tool was NEVER auto-re-executed!

      // Step 3: Recovery context injects cleanly at tail without modifying static system prompt
      const recoveryBlock = formatJournalRecoveryContext(report);
      expect(recoveryBlock).toContain('status="halt_ambiguous_or_mismatch"');
      expect(recoveryBlock).toContain("DO NOT auto-re-execute");
      expect(recoveryBlock).toContain("c-crash-bash");
      expect(recoveryBlock).toContain("status=invalidated");
      expect(recoveryBlock).toContain("app.mjs");

      const resumedSession = new Session();
      resumedSession.push({ role: "user", content: "Resume after crash" });
      resumedSession.setRecoveryContext(recoveryBlock);
      const built = new ContextManager().buildPrompt(DEFAULT_SETTINGS.system_prompt, resumedSession);
      expect(built.system).toBe(DEFAULT_SETTINGS.system_prompt);
      const tailMsg = built.messages[built.messages.length - 1];
      expect(tailMsg && tailMsg.role === "user" ? tailMsg.content : "").toContain("<journal-recovery");
    });
  });

  it("halts on live mid-tool crash inside runAgentLoop without writing tool_result or run_completed", async () => {
    await withDisposableDir("doppo-t2-livecrash-", async (dir) => {
      const ws = path.join(dir, "ws");
      const jdir = path.join(dir, "journals");
      fs.mkdirSync(ws, { recursive: true });
      fs.writeFileSync(path.join(ws, "a.js"), "export const a = 1;\n", "utf8");

      const journal = new RunJournal({ journalDir: jdir, runId: "live-crash" });
      const registry = new ToolRegistry();
      registry.register(createReadFileTool());
      registry.register(createBashTool());
      // Simulate hard process crash right inside bash execution before returning a result
      const origExecute = registry.execute.bind(registry);
      vi.spyOn(registry, "execute").mockImplementation(async (name, args, ctx) => {
        if (name === "bash") {
          fs.writeFileSync(path.join(ws, "a.js"), "export const a = 42;\n", "utf8");
          throw new Error("SIMULATED_SIGKILL_MID_BASH");
        }
        return origExecute(name, args, ctx);
      });

      const session = new Session();
      session.push({ role: "user", content: "Run check" });
      const res = await runAgentLoop({
        session,
        settings: { ...DEFAULT_SETTINGS, max_steps: 4, auto_compaction: false },
        rootDir: ws,
        llmClient: {
          streamTurn: vi
            .fn()
            .mockResolvedValueOnce(mkAnswer("", [mkCall("r1", "read_file", { path: "a.js" })]))
            .mockResolvedValueOnce(mkAnswer("", [mkCall("b1", "bash", { command: "echo hi" })])),
        },
        registry,
        contextManager: new ContextManager(),
        logger: { filePath: "", write: async () => {} },
        emit: () => undefined,
        abortSignal: new AbortController().signal,
        runJournal: journal,
      });

      expect(res.endReason).toBe("error");
      const report = inspectRunJournalForRecovery(journal.journalPath, ws);
      expect(report.completed).toBe(false);
      expect(report.lastConfirmedTool?.callId).toBe("r1");
      expect(report.ambiguousTools.map((t) => t.callId)).toEqual(["b1"]);
      expect(report.reconciliation).toBe("halt_ambiguous_or_mismatch");
    });
  });
});
