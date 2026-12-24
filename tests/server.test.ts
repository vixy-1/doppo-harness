import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { LlmClient } from "../src/core/llm-client.js";
import type { HarnessEvent } from "../src/core/types.js";
import { createHarnessApp } from "../src/server/app.js";

const usage = { inputTokens: 12, outputTokens: 3, totalTokens: 15 };
const final = { text: "Inspection completed.", toolCalls: [], usage };
const post = (body: unknown = {}) => ({
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});

async function events(response: Response): Promise<HarnessEvent[]> {
  return (await response.text()).split("\n")
    .filter((line) => line.startsWith("data: "))
    .map((line) => JSON.parse(line.slice(6)) as HarnessEvent);
}

describe("HTTP run and storage integration", () => {
  let root: string;

  beforeEach(() => {
    root = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-http-contract-"));
    fs.mkdirSync(path.join(root, "workspace"));
  });

  afterEach(() => {
    fs.rmSync(root, { recursive: true, force: true });
  });

  function makeApp(createLlmClient: () => LlmClient) {
    return createHarnessApp({
      rootDir: path.join(root, "workspace"),
      configPath: path.join(root, "config", "settings.json"),
      logsDir: path.join(root, "logs"),
      dataDir: path.join(root, "data"),
      uiDir: path.join(root, "ui"),
      createLlmClient,
      enableMcp: false,
    });
  }

  it("answers goal status without charging for another run or restarting goal work", async () => {
    const model = vi.fn(() => ({ streamTurn: async () => final }));
    const { app, state } = makeApp(model);
    state.session.setGoalState({ goal: "Check runtime", status: "working", autoContinue: true });
    state.session.addUsage(usage);

    const result = await app.request("/api/run", post({ text: "goalは何？" }));
    expect(result.headers.get("content-type")).toContain("text/event-stream");
    const frames = await events(result);
    expect(frames).toContainEqual({ type: "delta", text: expect.stringContaining("Check runtime") });
    expect(frames.at(-1)?.type).toBe("done");
    expect(model).not.toHaveBeenCalled();
    expect(state.session.goal.status).toBe("working");
    expect(state.session.totalUsage.totalTokens).toBe(15);
    expect((await (await app.request("/api/session")).json()).map((m: { role: string }) => m.role)).toEqual(["user", "assistant"]);
  });

  it("rejects a competing run and releases the lock as soon as Stop ends the stream", async () => {
    let started!: () => void;
    const inFlight = new Promise<void>((resolve) => { started = resolve; });
    let count = 0;
    const { app, state } = makeApp(() => ({
      async streamTurn({ abortSignal }) {
        if (count++ !== 0) return final;
        started();
        await new Promise<void>((resolve) => {
          if (abortSignal.aborted) resolve();
          else abortSignal.addEventListener("abort", () => resolve(), { once: true });
        });
        return final;
      },
    }));
    const first = await app.request("/api/run", post({ text: "Run first task" }));
    await inFlight;
    expect((await app.request("/api/run", post({ text: "Run overlapping task" }))).status).toBe(409);
    expect((await app.request("/api/stop", post())).status).toBe(200);
    const stopped = await events(first);
    expect(stopped).toContainEqual({ type: "notice", text: "停止しました" });
    expect(stopped.at(-1)?.type).toBe("done");
    expect(state.activeRuns.size).toBe(0);
    const resumed = await app.request("/api/run", post({ text: "続けて" }));
    expect(resumed.status).toBe(200);
    expect(await events(resumed)).toContainEqual({ type: "delta", text: final.text });
  });

  it("leaves edits staged when a run fails, even in auto-apply mode", async () => {
    let turns = 0;
    const { app, state } = makeApp(() => ({
      async streamTurn() {
        if (turns++ === 0) return {
          text: "",
          toolCalls: [{ id: "write-1", name: "write_file", arguments: '{"path":"result.txt","content":"partial"}' }],
          usage,
        };
        throw new Error("provider interrupted the task");
      },
    }));
    const source = path.join(root, "source");
    fs.mkdirSync(source);
    expect(state.workspace.selectDirectory(source).ok).toBe(true);
    state.settings = { ...state.settings, apply_mode: "auto" };
    const frames = await events(await app.request("/api/run", post({ text: "Write result.txt and verify" })));
    expect(frames).toContainEqual(expect.objectContaining({ type: "tool-end", id: "write-1", ok: true }));
    expect(frames).toContainEqual({ type: "error", text: "provider interrupted the task" });
    expect(frames.at(-1)?.type).toBe("done");
    expect(fs.readFileSync(path.join(state.workspace.getCurrentPath(), "result.txt"), "utf8")).toBe("partial");
    expect(fs.existsSync(path.join(source, "result.txt"))).toBe(false);
  });

  it("finishes the SSE response and releases the thread on a provider error", async () => {
    const streamTurn = vi.fn()
      .mockRejectedValueOnce(new Error("temporary provider failure"))
      .mockResolvedValueOnce(final);
    const { app, state } = makeApp(() => ({ streamTurn }));
    const failed = await events(await app.request("/api/run", post({ text: "Inspect runtime" })));
    expect(failed).toContainEqual({ type: "error", text: "temporary provider failure" });
    expect(failed.at(-1)?.type).toBe("done");
    expect(state.activeRuns.size).toBe(0);
    const retry = await app.request("/api/run", post({ text: "再試行して" }));
    expect(retry.status).toBe(200);
    expect(await events(retry)).toContainEqual({ type: "delta", text: final.text });
  });

  it("rejects malformed accept payloads instead of silently accepting all changes", async () => {
    const { app, state } = makeApp(() => ({ streamTurn: async () => final }));
    const source = path.join(root, "source");
    fs.mkdirSync(source);
    fs.writeFileSync(path.join(source, "a.txt"), "A\n");
    expect(state.workspace.selectDirectory(source).ok).toBe(true);

    // An object with unknown keys and no `paths` field must be a 400, never an
    // accidental "apply everything".
    expect((await app.request("/api/workspace/accept", post({ foo: 1 }))).status).toBe(400);
    // A non-object payload is equally invalid.
    expect((await app.request("/api/workspace/accept", post([1, 2]))).status).toBe(400);
    // A well-formed empty selection is accepted and applies nothing.
    const ok = await app.request("/api/workspace/accept", post({ paths: [] }));
    expect(ok.status).toBe(200);
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("A\n");
  });

  it("validates the memory scope strictly on GET and POST", async () => {
    const { app } = makeApp(() => ({ streamTurn: async () => final }));
    // An unknown scope is a client bug or probe, never a silent coercion into
    // the wrong store.
    expect((await app.request("/api/memory?scope=invalid")).status).toBe(400);
    expect((await app.request("/api/memory?scope=project")).status).toBe(200);
    expect(
      (await app.request("/api/memory", post({ content: "x", scope: "bogus" }))).status,
    ).toBe(400);
    // Valid scopes still read and write normally.
    const written = await app.request("/api/memory", post({ content: "検証メモ", scope: "global" }));
    expect(written.status).toBe(200);
    expect((await app.request("/api/memory?scope=global")).status).toBe(200);
  });

  it("returns 409 for workspace accept/resync while a run is active, then recovers", async () => {
    let started!: () => void;
    const inFlight = new Promise<void>((resolve) => { started = resolve; });
    let count = 0;
    const { app, state } = makeApp(() => ({
      async streamTurn({ abortSignal }) {
        if (count++ !== 0) return final;
        started();
        await new Promise<void>((resolve) => {
          if (abortSignal.aborted) resolve();
          else abortSignal.addEventListener("abort", () => resolve(), { once: true });
        });
        return final;
      },
    }));
    // Shadow workspace must be selected before the run starts.
    const source = path.join(root, "source");
    fs.mkdirSync(source);
    fs.writeFileSync(path.join(source, "a.txt"), "A\n");
    expect(state.workspace.selectDirectory(source).ok).toBe(true);

    const first = await app.request("/api/run", post({ text: "Run first task" }));
    await inFlight;
    expect((await app.request("/api/workspace/resync", post())).status).toBe(409);
    expect((await app.request("/api/workspace/accept", post())).status).toBe(409);
    expect((await app.request("/api/stop", post())).status).toBe(200);
    await events(first);
    expect(state.activeRuns.size).toBe(0);

    // Once the run is over the same endpoints are reachable again.
    const after = await app.request("/api/workspace/resync", post());
    expect(after.status).toBe(200);
    expect(fs.readFileSync(path.join(source, "a.txt"), "utf8")).toBe("A\n");
  });

  it("syncs checkpoint rollback immediately to Source in AUTO APPLY mode and preserves external Source conflicts", async () => {
    const sourceDir = path.join(root, "source-repo");
    fs.mkdirSync(sourceDir, { recursive: true });
    fs.writeFileSync(path.join(sourceDir, "existing.txt"), "original\n");

    let step = 0;
    const { app, state } = makeApp(() => ({
      async streamTurn() {
        step += 1;
        if (step === 1) {
          return {
            text: "",
            toolCalls: [{ id: "r1", name: "read_file", arguments: '{"path":"existing.txt"}' }],
            usage,
          };
        }
        if (step === 2) {
          return {
            text: "",
            toolCalls: [
              {
                id: "e1",
                name: "edit_file",
                arguments: JSON.stringify({
                  path: "existing.txt",
                  search: "original",
                  replace: "updated",
                }),
              },
              {
                id: "w1",
                name: "write_file",
                arguments: JSON.stringify({ path: "created.txt", content: "new file\n" }),
              },
            ],
            usage,
          };
        }
        return final;
      },
    }));

    expect(state.workspace.selectDirectory(sourceDir).ok).toBe(true);
    expect((await app.request("/api/workspace/apply-mode", post({ mode: "auto" }))).status).toBe(200);

    const runRes = await app.request("/api/run", post({ text: "Update existing and create new file" }));
    expect(runRes.status).toBe(200);
    await events(runRes);

    // AUTO APPLY mirrored both changes to Source.
    expect(fs.readFileSync(path.join(sourceDir, "existing.txt"), "utf8")).toBe("updated\n");
    expect(fs.existsSync(path.join(sourceDir, "created.txt"))).toBe(true);

    // Roll back the mutating turn checkpoint: Source immediately reflects both restore & deletion.
    const cpsBody = (await (await app.request("/api/checkpoints")).json()) as {
      checkpoints: Array<{ id: string }>;
    };
    expect(cpsBody.checkpoints.length).toBeGreaterThan(0);

    const rbRes = await app.request(`/api/checkpoints/${cpsBody.checkpoints[0]!.id}/rollback`, post());
    expect(rbRes.status).toBe(200);
    const rbBody = (await rbRes.json()) as {
      ok: boolean;
      sourceSync: { mode: string; synced: string[]; conflicts: Array<{ path: string }> };
    };
    expect(rbBody.ok).toBe(true);
    expect(rbBody.sourceSync.mode).toBe("synced");
    expect(rbBody.sourceSync.synced).toEqual(expect.arrayContaining(["existing.txt", "created.txt"]));
    expect(fs.readFileSync(path.join(sourceDir, "existing.txt"), "utf8")).toBe("original\n");
    expect(fs.existsSync(path.join(sourceDir, "created.txt"))).toBe(false);

    // Run again, then externally modify Source before rollback -> conflict preserved safely.
    step = 0;
    const run2 = await app.request("/api/run", post({ text: "Update again" }));
    await events(run2);
    expect(fs.readFileSync(path.join(sourceDir, "existing.txt"), "utf8")).toBe("updated\n");
    fs.writeFileSync(path.join(sourceDir, "existing.txt"), "human manual edit\n");

    const cps2 = (await (await app.request("/api/checkpoints")).json()) as {
      checkpoints: Array<{ id: string }>;
    };
    const rb2 = await app.request(`/api/checkpoints/${cps2.checkpoints[0]!.id}/rollback`, post());
    expect(rb2.status).toBe(200);
    const rb2Body = (await rb2.json()) as {
      ok: boolean;
      sourceSync: { mode: string; synced: string[]; conflicts: Array<{ path: string }> };
    };
    expect(rb2Body.ok).toBe(true);
    expect(rb2Body.sourceSync.mode).toBe("conflict");
    expect(rb2Body.sourceSync.conflicts).toEqual(
      expect.arrayContaining([expect.objectContaining({ path: "existing.txt" })]),
    );
    expect(fs.readFileSync(path.join(sourceDir, "existing.txt"), "utf8")).toBe("human manual edit\n");
    expect(fs.existsSync(path.join(sourceDir, "created.txt"))).toBe(false);
  });
});
