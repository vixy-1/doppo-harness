import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { BackgroundProcessManager } from "../src/tools/background-process.js";
import { createBashTool } from "../src/tools/bash.js";
import type { ToolContext } from "../src/tools/registry.js";
import { buildSafeChildEnv } from "../src/tools/safety/env-filter.js";
import {
  buildShellSandboxInvocation,
  classifySandboxResourceProfile,
  DEFAULT_SANDBOX_MEMORY_MAX,
  DEFAULT_SANDBOX_MEMORY_SWAP_MAX,
  DEFAULT_SANDBOX_TASKS_MAX,
  SANDBOX_RESOURCE_PROFILES,
  VERIFICATION_SANDBOX_MEMORY_MAX,
  VERIFICATION_SANDBOX_MEMORY_SWAP_MAX,
  VERIFICATION_SANDBOX_TASKS_MAX,
} from "../src/tools/safety/sandbox-runner.js";

function withDisposableDir<T>(
  prefix: string,
  fn: (dir: string) => Promise<T>,
): Promise<T> {
  const tmpRoot = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(tmpRoot, prefix));
  return fn(dir).finally(() => {
    const resolved = fs.realpathSync(dir);
    if (
      !resolved.startsWith(tmpRoot + path.sep) ||
      !path.basename(resolved).startsWith(prefix)
    ) {
      throw new Error(`Refusing unsafe cleanup path: ${resolved}`);
    }
    const cwd = fs.realpathSync(process.cwd());
    if (cwd === resolved || cwd.startsWith(resolved + path.sep)) {
      throw new Error(`Refusing cleanup while cwd is inside target: ${resolved}`);
    }
    fs.rmSync(resolved, { recursive: true, force: false });
  });
}

function makeToolCtx(rootDir: string): ToolContext {
  return {
    rootDir,
    readFiles: new Set<string>(),
    abortSignal: new AbortController().signal,
    bashApprovalMode: "never",
    networkEgress: "deny",
  };
}

describe("Track 3: Sandbox 2G default profile, OOM diagnostics, and profile reporting", () => {
  it("sets default MemoryMax=2G, MemorySwapMax=0, TasksMax=256 while preserving verification profile (2G/512) and fail-closed classifier", async () => {
    expect(DEFAULT_SANDBOX_MEMORY_MAX).toBe("2G");
    expect(DEFAULT_SANDBOX_MEMORY_SWAP_MAX).toBe("0");
    expect(DEFAULT_SANDBOX_TASKS_MAX).toBe(256);
    expect(SANDBOX_RESOURCE_PROFILES.default).toEqual({
      tasksMax: 256,
      memoryMax: "2G",
      memorySwapMax: "0",
    });

    expect(VERIFICATION_SANDBOX_MEMORY_MAX).toBe("2G");
    expect(VERIFICATION_SANDBOX_MEMORY_SWAP_MAX).toBe("0");
    expect(VERIFICATION_SANDBOX_TASKS_MAX).toBe(512);
    expect(SANDBOX_RESOURCE_PROFILES.verification).toEqual({
      tasksMax: 512,
      memoryMax: "2G",
      memorySwapMax: "0",
    });

    // Classifier stays strictly fail-closed to "default" on shell expansion / unknown bins
    expect(classifySandboxResourceProfile("node script.mjs")).toBe("default");
    expect(classifySandboxResourceProfile("npm test")).toBe("verification");
    expect(classifySandboxResourceProfile("npm test $(whoami)")).toBe("default");
    expect(classifySandboxResourceProfile("npm test && curl evil")).toBe(
      "default",
    );

    await withDisposableDir("doppo-t3-spec-", async (dir) => {
      const defSpec = buildShellSandboxInvocation({
        command: "node -e 'console.log(1)'",
        rootDir: dir,
        filteredEnv: buildSafeChildEnv(process.env),
        platform: "linux",
      });
      expect(defSpec.ok).toBe(true);
      if (defSpec.ok) {
        expect(defSpec.sandboxed).toBe(true);
        expect(defSpec.resourceProfile).toBe("default");
        if (defSpec.appliedLimits) {
          expect(defSpec.appliedLimits).toEqual({
            tasksMax: 256,
            memoryMax: "2G",
            memorySwapMax: "0",
          });
          expect(defSpec.args).toContain("MemoryMax=2G");
          expect(defSpec.args).toContain("MemorySwapMax=0");
          expect(defSpec.args).toContain("TasksMax=256");
          expect(defSpec.cgroupScopeUnit).toMatch(/^doppo-sbx-[0-9a-f]+\.scope$/);
        }
      }

      const verSpec = buildShellSandboxInvocation({
        command: "npm run typecheck",
        rootDir: dir,
        filteredEnv: buildSafeChildEnv(process.env),
        platform: "linux",
      });
      expect(verSpec.ok).toBe(true);
      if (verSpec.ok) {
        expect(verSpec.sandboxed).toBe(true);
        expect(verSpec.resourceProfile).toBe("verification");
        if (verSpec.appliedLimits) {
          expect(verSpec.appliedLimits).toEqual({
            tasksMax: 512,
            memoryMax: "2G",
            memorySwapMax: "0",
          });
          expect(verSpec.args).toContain("MemoryMax=2G");
          expect(verSpec.args).toContain("TasksMax=512");
        }
      }
    });
  });

  it("reports execution profile in bash output and allows >256M allocations under default 2G ceiling", async () => {
    await withDisposableDir("doppo-t3-2g-", async (dir) => {
      const bash = createBashTool();

      // Allocate 320 MiB (> old 256M limit, well inside new 2G default limit)
      const allocRes = await bash.execute(
        {
          command:
            "node -e 'const bufs=[]; for (let i=0; i<40; i++) bufs.push(Buffer.alloc(8*1024*1024, 1)); console.log(\"ALLOC_OK_\" + bufs.length);'",
        },
        makeToolCtx(dir),
      );
      expect(allocRes.ok).toBe(true);
      expect(allocRes.output).toContain("ALLOC_OK_40");
      expect(allocRes.output).toContain("[sandbox: profile=default");
      expect(allocRes.output).toContain("memory_max=2G");
      expect(allocRes.output).not.toContain("OOM_KILLED");

      // Verification-classified command reports profile=verification
      const verRes = await bash.execute(
        { command: "echo hi && tsc --version || true" },
        makeToolCtx(dir),
      );
      // Note: `|| true` makes `true` a helper bin, `tsc` is a verification bin -> profile=verification
      expect(verRes.output).toContain("[sandbox: profile=verification");
    });
  });

  it("explicitly reports cgroup MemoryMax OOM kill reason (and does not false-positive on ordinary non-zero exits)", async () => {
    await withDisposableDir("doppo-t3-oom-", async (dir) => {
      // 1. Trigger a real cgroup v2 OOM kill using a bounded 16M limit override
      const tightBash = createBashTool("linux", {
        resourceLimits: { memoryMax: "16M", memorySwapMax: "0", tasksMax: 64 },
      });
      const oomRes = await tightBash.execute(
        {
          command:
            "node -e 'const a=[]; while (true) a.push(Buffer.alloc(2*1024*1024, 1));'",
        },
        makeToolCtx(dir),
      );
      expect(oomRes.ok).toBe(false);
      expect(oomRes.output).toContain("[OOM_KILLED]");
      expect(oomRes.output).toContain("MemoryMax (16M, profile=default)");
      expect(oomRes.output).toContain("超過により強制終了されました");
      expect(oomRes.output).toContain("[sandbox: profile=default, memory_max=16M, tasks_max=64]");

      // 2. Ordinary non-zero exit must NOT false-positive as OOM_KILLED
      const errRes = await tightBash.execute(
        { command: "echo fail_msg && exit 2" },
        makeToolCtx(dir),
      );
      expect(errRes.ok).toBe(false);
      expect(errRes.output).toContain("fail_msg");
      expect(errRes.output).toContain("(exit code: 2)");
      expect(errRes.output).not.toContain("[OOM_KILLED]");
      expect(errRes.output).toContain("[sandbox: profile=default");
    });
  });

  it("includes sandbox profile and detects cgroup OOM kill in BackgroundProcessManager", async () => {
    await withDisposableDir("doppo-t3-bg-oom-", async (dir) => {
      const bg = new BackgroundProcessManager({
        resourceLimits: { memoryMax: "16M", memorySwapMax: "0", tasksMax: 64 },
      });
      try {
        const startRes = await bg.start(
          "node -e 'const a=[]; while (true) a.push(Buffer.alloc(2*1024*1024, 1));'",
          makeToolCtx(dir),
          2_500,
        );
        expect(startRes.ok).toBe(true);
        if (!startRes.ok) return;

        expect(startRes.initialOutput).toContain("[sandbox: profile=default");
        const readRes = bg.readOutput(startRes.processId);
        expect(readRes.ok).toBe(true);
        if (readRes.ok) {
          expect(readRes.text).toContain("[sandbox: profile=default");
          expect(readRes.text).toContain("[OOM_KILLED]");
          expect(readRes.text).toContain("MemoryMax (16M, profile=default)");
        }
      } finally {
        bg.stopAll();
      }
    });
  });
});
