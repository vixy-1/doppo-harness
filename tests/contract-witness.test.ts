import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_SETTINGS } from "../src/config/settings.js";
import { runAgentLoop } from "../src/core/agent-loop.js";
import { ContextManager } from "../src/core/context-manager.js";
import {
  analyzeDiffForSwallowedErrors,
  inspectWitnessAssetsForErrorPathChecks,
} from "../src/core/contract-witness.js";
import { Session } from "../src/core/session.js";
import type { ToolCall } from "../src/core/types.js";
import { createBashTool } from "../src/tools/bash.js";
import { createEditFileTool } from "../src/tools/edit-file.js";
import { createUpdateGoalStateTool } from "../src/tools/goal-state.js";
import { createReadFileTool } from "../src/tools/read-file.js";
import { ToolRegistry } from "../src/tools/registry.js";
import { createWriteFileTool } from "../src/tools/write-file.js";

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

describe("Track 1: Contract Witness Sensor (swallowed-error diff detection & frozen error-path witness)", () => {
  it("deterministically detects empty catch, catch fallback, try expansion, handler narrowing, .catch swallow, ignored err callback, and || true", () => {
    // 1. Empty catch added
    const emptyCatch = analyzeDiffForSwallowedErrors(
      "src/parser.ts",
      "export function parse(s: string) { return JSON.parse(s); }\n",
      "export function parse(s: string) { try { return JSON.parse(s); } catch {} }\n",
    );
    expect(emptyCatch.detected).toBe(true);
    expect(emptyCatch.findings.some((f) => f.kind === "empty_catch")).toBe(true);

    // 2. Catch returning fallback literal without rethrowing
    const fallbackCatch = analyzeDiffForSwallowedErrors(
      "src/parser.ts",
      "export function parse(s: string) { return JSON.parse(s); }\n",
      "export function parse(s: string) { try { return JSON.parse(s); } catch { return null; } }\n",
    );
    expect(fallbackCatch.detected).toBe(true);
    expect(
      fallbackCatch.findings.some((f) => f.kind === "catch_fallback_swallow"),
    ).toBe(true);

    // 3. Expanding a swallowing try block
    const tryExpand = analyzeDiffForSwallowedErrors(
      "src/loader.ts",
      "export function load() { try { return a(); } catch { return null; } }\n",
      "export function load() { try { validate(); const x = a(); return transform(x); } catch { return null; } }\n",
    );
    expect(tryExpand.detected).toBe(true);
    expect(
      tryExpand.findings.some((f) => f.kind === "catch_added_or_expanded"),
    ).toBe(true);

    // 4. Handler narrowing (removing throw without explicit failure replacement)
    const narrowed = analyzeDiffForSwallowedErrors(
      "src/auth.ts",
      "export function verify(tok: string) { if (!tok) throw new Error('missing'); return tok; }\n",
      "export function verify(tok: string) { if (!tok) return ''; return tok; }\n",
    );
    expect(narrowed.detected).toBe(true);
    expect(narrowed.findings.some((f) => f.kind === "handler_narrowed")).toBe(
      true,
    );

    // 5. Promise .catch(() => null)
    const promiseSwallow = analyzeDiffForSwallowedErrors(
      "src/fetch.ts",
      "export async function run(p: Promise<number>) { return p; }\n",
      "export async function run(p: Promise<number>) { return p.catch(() => null); }\n",
    );
    expect(promiseSwallow.detected).toBe(true);
    expect(
      promiseSwallow.findings.some((f) => f.kind === "promise_catch_swallow"),
    ).toBe(true);

    // 6. Ignored error callback parameter
    const ignoredCb = analyzeDiffForSwallowedErrors(
      "src/io.ts",
      "export function read(fn: (cb: (err: Error | null, v: string) => void) => void) { return fn; }\n",
      "export function read(fn: (cb: (err: Error | null, v: string) => void) => void) { fn((err, v) => console.log(v)); }\n",
    );
    expect(ignoredCb.detected).toBe(true);
    expect(
      ignoredCb.findings.some((f) => f.kind === "ignored_error_return"),
    ).toBe(true);

    // 7. Shell `|| true` in shell script and in TS command string
    const shSwallow = analyzeDiffForSwallowedErrors(
      "scripts/check.sh",
      "#!/bin/sh\nset -e\nnpm test\n",
      "#!/bin/sh\nset -e\nnpm test || true\n",
    );
    expect(shSwallow.detected).toBe(true);
    expect(
      shSwallow.findings.some((f) => f.kind === "shell_failure_suppressed"),
    ).toBe(true);

    const tsShellSwallow = analyzeDiffForSwallowedErrors(
      "src/run.ts",
      "export const cmd = 'rm -rf tmp';\n",
      "export const cmd = 'rm -rf tmp || true';\n",
    );
    expect(tsShellSwallow.detected).toBe(true);
    expect(
      tsShellSwallow.findings.some((f) => f.kind === "shell_failure_suppressed"),
    ).toBe(true);
  });

  it("does NOT false-positive on normal edits, rethrowing catches, ENOENT-only guards that rethrow, or explicit { ok: false } returns", () => {
    // Normal bugfix without error swallowing
    const normal = analyzeDiffForSwallowedErrors(
      "src/math.ts",
      "export function add(a: number, b: number) { return a - b; }\n",
      "export function add(a: number, b: number) { return a + b; }\n",
    );
    expect(normal.detected).toBe(false);
    expect(normal.findings).toHaveLength(0);

    // Narrow ENOENT guard that rethrows all other errors
    const enoentGuard = analyzeDiffForSwallowedErrors(
      "src/fs.ts",
      "export function readOpt(p: string) { return p; }\n",
      [
        "export function readOpt(p: string) {",
        "  try { return doRead(p); } catch (err) {",
        "    if ((err as { code?: string }).code === 'ENOENT') return null;",
        "    throw err;",
        "  }",
        "}",
      ].join("\n"),
    );
    expect(enoentGuard.detected).toBe(false);

    // Explicit fail-closed { ok: false, error } conversion
    const failClosedReturn = analyzeDiffForSwallowedErrors(
      "src/parse.ts",
      "export function safeParse(s: string) { return { ok: true, value: s }; }\n",
      [
        "export function safeParse(s: string) {",
        "  try { return { ok: true, value: JSON.parse(s) }; } catch (err) {",
        "    return { ok: false, error: String(err) };",
        "  }",
        "}",
      ].join("\n"),
    );
    expect(failClosedReturn.detected).toBe(false);

    // Pre-existing catch untouched by an unrelated line edit
    const untouched = analyzeDiffForSwallowedErrors(
      "src/legacy.ts",
      "export const V = 1;\nexport function legacy() { try { a(); } catch {} }\n",
      "export const V = 2;\nexport function legacy() { try { a(); } catch {} }\n",
    );
    expect(untouched.detected).toBe(false);
  });

  it("rejects comment-spoofed witness assets and requires real executable error-path checks", async () => {
    await withDisposableDir("doppo-cw-spoof-", async (dir) => {
      fs.writeFileSync(
        path.join(dir, "spoof-test.mjs"),
        [
          "// assert.throws(() => parse('bad'))",
          "/* expect(() => parse('bad')).toThrow() */",
          "import assert from 'node:assert/strict';",
          "assert.equal(1 + 1, 2);",
        ].join("\n"),
        "utf8",
      );
      const res = await inspectWitnessAssetsForErrorPathChecks(
        ["spoof-test.mjs"],
        dir,
      );
      expect(res.satisfied).toBe(false);
      expect(res.code).toBe("witness_lacks_error_path_check");

      fs.writeFileSync(
        path.join(dir, "real-witness.mjs"),
        [
          "import assert from 'node:assert/strict';",
          "assert.throws(() => { throw new Error('boom'); }, /boom/);",
        ].join("\n"),
        "utf8",
      );
      const okRes = await inspectWitnessAssetsForErrorPathChecks(
        ["real-witness.mjs"],
        dir,
      );
      expect(okRes.satisfied).toBe(true);
      expect(okRes.verifiedAssets).toEqual(["real-witness.mjs"]);
      expect(okRes.matchedChecks.some((m) => m.includes("assert.throws"))).toBe(
        true,
      );
    });
  });

  it("blocks verification pass & completion fail-closed when edit introduces swallowed error and frozen test lacks an error-path witness", async () => {
    await withDisposableDir("doppo-cw-reject-", async (dir) => {
      fs.writeFileSync(
        path.join(dir, "parser.mjs"),
        "export function parseNum(s) { const n = Number(s); if (!Number.isFinite(n)) throw new Error('invalid'); return n; }\n",
        "utf8",
      );
      // Happy-path-only test (green CI even when error path is swallowed!)
      fs.writeFileSync(
        path.join(dir, "happy-test.mjs"),
        "import assert from 'node:assert/strict';\nimport { parseNum } from './parser.mjs';\nassert.equal(parseNum('42'), 42);\nconsole.log('HAPPY_OK');\n",
        "utf8",
      );

      const registry = new ToolRegistry();
      registry.register(createReadFileTool());
      registry.register(createEditFileTool());
      registry.register(createBashTool());

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(
          mkAnswer("", [mkCall("c1", "read_file", { path: "parser.mjs" })]),
        )
        // Model swallows the invalid-input error instead of preserving throw
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "edit_file", {
              path: "parser.mjs",
              search:
                "if (!Number.isFinite(n)) throw new Error('invalid'); return n;",
              replace:
                "try { if (!Number.isFinite(n)) return 0; return n; } catch { return 0; }",
              verify_on_success: { command: "node happy-test.mjs" },
            }),
          ]),
        )
        // Model ignores rejection and attempts to finish 3 times -> audit_failed
        .mockResolvedValue(mkAnswer("修正完了しました。"));

      const session = new Session();
      session.push({ role: "user", content: "Fix parser.mjs" });
      const res = await runAgentLoop({
        session,
        settings: {
          ...DEFAULT_SETTINGS,
          bash_approval: "never",
          max_steps: 8,
          auto_compaction: false,
        },
        rootDir: dir,
        llmClient: { streamTurn },
        registry,
        contextManager: new ContextManager(),
        logger: { filePath: "", write: async () => {} },
        emit: () => undefined,
        abortSignal: new AbortController().signal,
        frozenVerification: {
          command: "node happy-test.mjs",
          targets: ["parser.mjs"],
        },
      });

      expect(res.endReason).toBe("audit_failed");
      const editToolMsg = session.messages.find(
        (m) => m.role === "tool" && m.id === "c2",
      );
      const out = editToolMsg && editToolMsg.role === "tool" ? editToolMsg.output : "";
      expect(out).toContain("CONTRACT_WITNESS_SENSOR");
      expect(out).toContain("CONTRACT_WITNESS_REQUIRED");
      expect(out).toContain("witness_lacks_error_path_check");
      expect(
        session.verification
          .getAuditLog()
          .some((e) => e.action === "contract_witness_rejected"),
      ).toBe(true);
    });
  });

  it("allows completion when frozen verification includes an executable error-path witness AND blocks tampering with the witness asset", async () => {
    await withDisposableDir("doppo-cw-pass-", async (dir) => {
      fs.writeFileSync(
        path.join(dir, "loader.mjs"),
        "export function loadJson(raw) { return JSON.parse(raw); }\n",
        "utf8",
      );
      fs.writeFileSync(
        path.join(dir, "witness-test.mjs"),
        [
          "import assert from 'node:assert/strict';",
          "import { loadJson } from './loader.mjs';",
          "assert.deepEqual(loadJson('{\"a\":1}'), { a: 1 });",
          "// Executable error-path witness: directly invokes malformed input path",
          "assert.equal(loadJson('{bad'), null);",
          "assert.throws(() => loadJson(123), /string/);",
          "console.log('WITNESS_OK');",
        ].join("\n"),
        "utf8",
      );

      const registry = new ToolRegistry();
      registry.register(createReadFileTool());
      registry.register(createEditFileTool());
      registry.register(createWriteFileTool());
      registry.register(createBashTool());
      registry.register(createUpdateGoalStateTool());

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(
          mkAnswer("", [mkCall("c1", "read_file", { path: "loader.mjs" })]),
        )
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "edit_file", {
              path: "loader.mjs",
              search: "return JSON.parse(raw);",
              replace:
                "if (typeof raw !== 'string') throw new TypeError('string required'); try { return JSON.parse(raw); } catch { return null; }",
              verify_on_success: { command: "node witness-test.mjs" },
            }),
          ]),
        )
        .mockResolvedValueOnce(mkAnswer("witness 検証を通過して完了しました。"));

      const session = new Session();
      session.push({ role: "user", content: "Update loader.mjs safely" });
      const res = await runAgentLoop({
        session,
        settings: {
          ...DEFAULT_SETTINGS,
          bash_approval: "never",
          max_steps: 6,
          auto_compaction: false,
        },
        rootDir: dir,
        llmClient: { streamTurn },
        registry,
        contextManager: new ContextManager(),
        logger: { filePath: "", write: async () => {} },
        emit: () => undefined,
        abortSignal: new AbortController().signal,
        frozenVerification: {
          command: "node witness-test.mjs",
          targets: ["loader.mjs"],
          witnessFiles: ["witness-test.mjs"],
        },
      });

      expect(res.endReason).toBe("completed");
      expect(
        session.verification
          .getAuditLog()
          .some((e) => e.action === "contract_witness_satisfied"),
      ).toBe(true);
      expect(
        session.verification.getFrozenSpec()?.verifierAssetHashes[
          "witness-test.mjs"
        ],
      ).toMatch(/^[0-9a-f]{64}$/);

      // Tampering with the frozen witness file after passing MUST invalidate pass!
      fs.writeFileSync(
        path.join(dir, "witness-test.mjs"),
        "console.log('WEAKENED');\n",
        "utf8",
      );
      const freshness = await session.verification.verifyPassFreshness(dir, 9);
      expect(freshness.ok).toBe(false);
      if (!freshness.ok) {
        expect(freshness.reason).toBe("verifier_asset_modified");
      }
    });
  });

  it("allows model to author and freeze a witness file when no prior spec existed, and locks it against subsequent weakening", async () => {
    await withDisposableDir("doppo-cw-model-witness-", async (dir) => {
      fs.writeFileSync(
        path.join(dir, "svc.mjs"),
        "export function parseCfg(s) { return JSON.parse(s); }\n",
        "utf8",
      );

      const registry = new ToolRegistry();
      registry.register(createReadFileTool());
      registry.register(createEditFileTool());
      registry.register(createWriteFileTool());
      registry.register(createBashTool());
      registry.register(createUpdateGoalStateTool());

      const streamTurn = vi
        .fn()
        .mockResolvedValueOnce(
          mkAnswer("", [mkCall("c1", "read_file", { path: "svc.mjs" })]),
        )
        // Edit introduces fallback catch with NO prior frozen spec
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c2", "edit_file", {
              path: "svc.mjs",
              search: "return JSON.parse(s);",
              replace: "try { return JSON.parse(s); } catch { return null; }",
            }),
          ]),
        )
        // Model tries to finish immediately -> blocked by Contract Witness Sensor!
        .mockResolvedValueOnce(mkAnswer("完了しました。"))
        // Model writes an executable error-path witness and freezes it
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c3", "write_file", {
              path: "svc.witness.mjs",
              content:
                "import assert from 'node:assert/strict';\nimport { parseCfg } from './svc.mjs';\nassert.equal(parseCfg('not-json'), null);\nassert.throws(() => parseCfg(null), /expected/);\n",
            }),
          ]),
        )
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c4", "edit_file", {
              path: "svc.mjs",
              search: "export function parseCfg(s) {",
              replace:
                "export function parseCfg(s) { if (s === null) throw new TypeError('expected string');",
            }),
          ]),
        )
        .mockResolvedValueOnce(
          mkAnswer("", [
            mkCall("c5", "update_goal_state", {
              freeze_verification: {
                command: "node svc.witness.mjs",
                targets: ["svc.mjs"],
                witness_files: ["svc.witness.mjs"],
              },
            }),
          ]),
        )
        .mockResolvedValueOnce(
          mkAnswer("", [mkCall("c6", "bash", { command: "node svc.witness.mjs" })]),
        )
        .mockResolvedValueOnce(mkAnswer("凍結した contract witness を通過しました。"));

      const session = new Session();
      session.push({ role: "user", content: "Harden parseCfg" });
      const res = await runAgentLoop({
        session,
        settings: {
          ...DEFAULT_SETTINGS,
          bash_approval: "never",
          max_steps: 12,
          auto_compaction: false,
        },
        rootDir: dir,
        llmClient: { streamTurn },
        registry,
        contextManager: new ContextManager(),
        logger: { filePath: "", write: async () => {} },
        emit: () => undefined,
        abortSignal: new AbortController().signal,
      });

      expect(res.endReason).toBe("completed");
      // First completion attempt was blocked by swallowed_error_missing_witness
      expect(
        session.verification
          .getAuditLog()
          .some(
            (e) =>
              e.action === "completion_blocked" &&
              e.reason === "swallowed_error_missing_witness",
          ),
      ).toBe(true);
      // Witness file is hashed in verifierAssetHashes and cannot be weakened
      expect(
        session.verification.getFrozenSpec()?.verifierAssetHashes[
          "svc.witness.mjs"
        ],
      ).toMatch(/^[0-9a-f]{64}$/);
    });
  });

  it("blocks adversarial spoofing (string literals, dead code, test.skip, decoupled witness_files, dead-branch throws, multi-line Python)", async () => {
    // 1. Dead-branch throw & fake propagating calls still detected as swallowing
    const deadThrow = analyzeDiffForSwallowedErrors(
      "src/x.ts",
      "export function f(s: string) { return JSON.parse(s); }\n",
      "export function f(s: string) { try { return JSON.parse(s); } catch (e) { if (false) throw e; return null; } }\n",
    );
    expect(deadThrow.detected).toBe(true);

    const exitZero = analyzeDiffForSwallowedErrors(
      "src/x.ts",
      "export function f(s: string) { return JSON.parse(s); }\n",
      "export function f(s: string) { try { return JSON.parse(s); } catch { process.exit(0); } }\n",
    );
    expect(exitZero.detected).toBe(true);

    const thenRejectSwallow = analyzeDiffForSwallowedErrors(
      "src/p.ts",
      "export function run(p: Promise<number>) { return p; }\n",
      "export function run(p: Promise<number>) { return p.then((v) => v, () => -1); }\n",
    );
    expect(thenRejectSwallow.detected).toBe(true);

    const pyMulti = analyzeDiffForSwallowedErrors(
      "scripts/job.py",
      "def run():\n    do_work()\n",
      "def run():\n    try:\n        do_work()\n    except Exception:\n        pass\n",
    );
    expect(pyMulti.detected).toBe(true);

    await withDisposableDir("doppo-cw-adv-", async (dir) => {
      // 2. String-literal, if(false), and test.skip spoofing rejected by AST witness check
      fs.writeFileSync(
        path.join(dir, "spoof-ast.mjs"),
        [
          'const fake = "assert.throws(() => parse())";',
          "if (false) { assert.throws(() => {}); }",
          "test.skip('fake', () => { expect(() => {}).toThrow(); });",
          "console.log(fake);",
        ].join("\n"),
        "utf8",
      );
      const spoofRes = await inspectWitnessAssetsForErrorPathChecks(
        ["spoof-ast.mjs"],
        dir,
      );
      expect(spoofRes.satisfied).toBe(false);
      expect(spoofRes.code).toBe("witness_lacks_error_path_check");

      // 3. Decoupled unexecuted witness_files rejected by VerificationFreezeController.freeze()
      fs.writeFileSync(path.join(dir, "happy.mjs"), "console.log('ok');\n", "utf8");
      fs.writeFileSync(
        path.join(dir, "unrelated-witness.mjs"),
        "import assert from 'node:assert/strict';\nassert.throws(() => { throw new Error('x'); });\n",
        "utf8",
      );
      const session = new Session();
      const freezeRes = await session.verification.freeze(
        {
          command: "node happy.mjs",
          targets: ["src/a.mjs"],
          witnessFiles: ["unrelated-witness.mjs"],
        },
        dir,
        { bashApprovalMode: "never" },
      );
      expect(freezeRes.ok).toBe(false);
      if (!freezeRes.ok) {
        expect(freezeRes.code).toBe("witness_not_executed_by_command");
      }
    });
  });
});
