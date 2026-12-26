import { spawn, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { z } from "zod";
import type { NetworkEgressMode } from "../config/settings.js";
import type { ImageAttachment } from "./types.js";
import type { HarnessTool, ToolExecutionResult } from "../tools/registry.js";
import { buildSafeChildEnv } from "../tools/safety/env-filter.js";
import { recordGateDecision } from "../tools/safety/pre-tool-gate.js";
import { buildMcpSandboxInvocation } from "../tools/safety/sandbox-runner.js";

export interface McpServerConfig {
  name: string;
  command: string;
  args: string[];
  env?: Record<string, string>;
  enabled: boolean;
}

export interface McpToolDescriptor {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
}

export type McpServerState = "disabled" | "connecting" | "ready" | "error";

export interface McpServerStatus {
  name: string;
  command: string;
  args: string[];
  enabled: boolean;
  state: McpServerState;
  toolCount: number;
  tools: string[];
  error?: string;
}

const DEFAULT_CONNECT_TIMEOUT_MS = 25_000;
const DEFAULT_TOOL_CALL_TIMEOUT_MS = 45_000;
const MAX_TOOL_OUTPUT_CHARS = 24_000;
const MAX_STDERR_CHARS = 1024;

interface PendingRequest {
  resolve: (value: unknown) => void;
  reject: (err: Error) => void;
  timer: NodeJS.Timeout;
}

export function buildMcpChildEnv(
  extraEnv?: Record<string, string>,
  sourceEnv: NodeJS.ProcessEnv = process.env,
): NodeJS.ProcessEnv {
  // Apply the same allowlist + secret-denylist policy as bash, then overlay
  // explicit per-server `config.env` entries so users opt in to MCP secrets.
  return buildSafeChildEnv(sourceEnv, extraEnv ? { overlay: extraEnv } : {});
}

// Reject double-quotes too when falling back to cmd.exe (`shell: true`),
// because cmd.exe does not treat `\"` as an escape sequence. `!`, `(`, and `)`
// round out the cmd.exe metacharacter set.
const WINDOWS_SHELL_METACHARS = /[&|<>^%\r\n`"!()]/;
const MAX_TOOL_NAME_LEN = 64;

function needsWindowsShell(
  command: string,
  platform: NodeJS.Platform = process.platform,
): boolean {
  if (platform !== "win32") return false;
  const base = path.basename(command).toLowerCase();
  return /^(npx|npm|pnpm|yarn|bunx)(\.cmd|\.bat)?$/.test(base);
}

/**
 * Resolves the spawn target for an MCP server command. On Windows, `npx` is
 * invoked directly via `node <nodeDir>/node_modules/npm/bin/npx-cli.js` when
 * available so `cmd.exe` (`shell: true`) is bypassed completely. Other `.cmd`
 * shims (pnpm/yarn/bunx) must still use `shell: true` on Node 20+ due to
 * CVE-2024-27980 (`EINVAL` on direct `.cmd` spawn), guarded by strict
 * metacharacter + quote rejection.
 */
export function resolveMcpSpawnTarget(
  command: string,
  args: string[],
  opts: {
    platform?: NodeJS.Platform;
    execPath?: string;
    existsSync?: (p: string) => boolean;
  } = {},
): { command: string; args: string[]; shell: boolean } {
  const platform = opts.platform ?? process.platform;
  const execPath = opts.execPath ?? process.execPath;
  const existsSync = opts.existsSync ?? fs.existsSync;

  if (platform === "win32") {
    const base = path.win32.basename(command).toLowerCase();
    if (base === "npx" || base === "npx.cmd") {
      const npxCli = path.win32.join(
        path.win32.dirname(execPath),
        "node_modules",
        "npm",
        "bin",
        "npx-cli.js",
      );
      if (existsSync(npxCli)) {
        return { command: execPath, args: [npxCli, ...args], shell: false };
      }
    }
  }

  return {
    command,
    args,
    shell: needsWindowsShell(command, platform),
  };
}

/**
 * Kills a child process and its entire descendant tree so `npx -> node ->
 * playwright-mcp -> Chromium` never leave orphan processes behind on Windows.
 */
function killProcessTree(child: ChildProcess): void {
  const pid = child.pid;
  if (pid && process.platform === "win32") {
    try {
      const killer = spawn("taskkill", ["/PID", String(pid), "/T", "/F"], {
        stdio: "ignore",
        windowsHide: true,
      });
      killer.on("error", () => undefined);
      killer.unref();
    } catch {
      // fall through to child.kill()
    }
  } else if (pid && process.platform !== "win32") {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      // fall through to child.kill()
    }
  }
  try {
    child.kill();
  } catch {
    // ignore
  }
}

/**
 * Sanitizes an MCP server/tool identifier into a safe function-calling name
 * matching `^[a-zA-Z0-9_-]+$`.
 */
export function sanitizeMcpIdentifier(raw: string): string {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9_-]+/g, "_").replace(/^_+|_+$/g, "");
  return cleaned || "tool";
}

/**
 * Builds a deterministic, OpenAI-compatible (<= 64 char) tool name for an MCP
 * server + tool pair, adding a short hash suffix when truncation is required.
 */
export function buildMcpToolName(serverName: string, toolName: string): string {
  const raw = `mcp_${sanitizeMcpIdentifier(serverName)}_${sanitizeMcpIdentifier(toolName)}`;
  if (raw.length <= MAX_TOOL_NAME_LEN) return raw;
  const hash = crypto
    .createHash("sha256")
    .update(`${serverName}\0${toolName}`)
    .digest("hex")
    .slice(0, 8);
  const prefix = raw.slice(0, MAX_TOOL_NAME_LEN - 9).replace(/_+$/, "");
  return `${prefix}_${hash}`;
}

const MAX_SCHEMA_DEPTH = 16;
const MAX_TOOLS_LIST_PAGES = 20;
/** Hard cap on total discovered tools across all `tools/list` pages. */
const MAX_DISCOVERED_TOOLS = 500;
/** Cap on a single incoming JSON-RPC stdout line before `JSON.parse`. */
const MAX_INCOMING_LINE_CHARS = 4 * 1024 * 1024;

/**
 * Converts a subset of JSON Schema (as returned by MCP `tools/list`) into a
 * Zod schema compatible with Vercel AI SDK tool definitions.
 */
export function jsonSchemaToZod(schema: unknown, depth = 0): z.ZodTypeAny {
  if (!schema || typeof schema !== "object" || depth >= MAX_SCHEMA_DEPTH) {
    return z.unknown();
  }
  const s = schema as Record<string, unknown>;
  const description = typeof s.description === "string" ? s.description : undefined;

  let out: z.ZodTypeAny;
  let nullable = false;

  if (Array.isArray(s.anyOf) && s.anyOf.length > 0) {
    const branches = s.anyOf.map((sub) => jsonSchemaToZod(sub, depth + 1));
    out =
      branches.length >= 2
        ? z.union(branches as [z.ZodTypeAny, z.ZodTypeAny, ...z.ZodTypeAny[]])
        : branches[0] ?? z.unknown();
  } else if (Array.isArray(s.oneOf) && s.oneOf.length > 0) {
    const branches = s.oneOf.map((sub) => jsonSchemaToZod(sub, depth + 1));
    out =
      branches.length >= 2
        ? z.union(branches as [z.ZodTypeAny, z.ZodTypeAny, ...z.ZodTypeAny[]])
        : branches[0] ?? z.unknown();
  } else if (Array.isArray(s.enum) && s.enum.length > 0) {
    const hasNull = s.enum.includes(null);
    const nonNull = s.enum.filter((v) => v !== null);
    if (nonNull.length === 0 && hasNull) {
      out = z.null();
    } else {
      const strings = nonNull.filter((v): v is string => typeof v === "string");
      if (strings.length === nonNull.length && strings.length >= 1) {
        out = z.enum(strings as [string, ...string[]]);
      } else {
        const literals = nonNull
          .filter(
            (v): v is string | number | boolean =>
              typeof v === "string" || typeof v === "number" || typeof v === "boolean",
          )
          .map((v) => z.literal(v));
        // Build the union from a guarded two-element destructure so neither an
        // explicit `any` nor an unchecked index access is needed.
        const [first, second] = literals;
        out =
          literals.length >= 2 && first && second
            ? z.union([first, second, ...literals.slice(2)])
            : literals.length === 1
              ? literals[0]!
              : z.unknown();
      }
      if (hasNull) nullable = true;
    }
  } else {
    const typeList = Array.isArray(s.type)
      ? s.type.filter((t): t is string => typeof t === "string")
      : typeof s.type === "string"
        ? [s.type]
        : [];
    const hasNullType = typeList.includes("null");
    const nonNullTypes = typeList.filter((t) => t !== "null");

    const buildSingleType = (rawType: string | undefined): z.ZodTypeAny => {
      switch (rawType) {
        case "string":
          return z.string();
        case "number":
          return z.number();
        case "integer":
          return z.number().int();
        case "boolean":
          return z.boolean();
        case "array":
          return z.array(jsonSchemaToZod(s.items, depth + 1));
        case "object": {
          const props =
            s.properties && typeof s.properties === "object"
              ? (s.properties as Record<string, unknown>)
              : {};
          const required = new Set(
            Array.isArray(s.required)
              ? s.required.filter((k): k is string => typeof k === "string")
              : [],
          );
          const shape: Record<string, z.ZodTypeAny> = {};
          for (const [key, propSchema] of Object.entries(props)) {
            const propZod = jsonSchemaToZod(propSchema, depth + 1);
            shape[key] = required.has(key) ? propZod : propZod.optional();
          }
          const base = z.object(shape);
          return s.additionalProperties === false ? base : base.passthrough();
        }
        case "null":
          return z.null();
        default:
          return z.unknown();
      }
    };

    if (nonNullTypes.length === 0 && hasNullType) {
      out = z.null();
    } else if (nonNullTypes.length > 1) {
      const branches = nonNullTypes.map((t) => buildSingleType(t));
      out = z.union(branches as [z.ZodTypeAny, z.ZodTypeAny, ...z.ZodTypeAny[]]);
      if (hasNullType) nullable = true;
    } else {
      out = buildSingleType(nonNullTypes[0]);
      if (hasNullType) nullable = true;
    }
  }

  if (nullable) {
    out = out.nullable();
  }
  return description ? out.describe(description) : out;
}

function topLevelInputSchema(schema: unknown): z.ZodTypeAny {
  if (
    schema &&
    typeof schema === "object" &&
    ((schema as Record<string, unknown>).type === "object" ||
      typeof (schema as Record<string, unknown>).properties === "object")
  ) {
    return jsonSchemaToZod({ ...(schema as Record<string, unknown>), type: "object" });
  }
  return z.object({}).passthrough();
}

function formatMcpCallResult(result: unknown): ToolExecutionResult {
  if (!result || typeof result !== "object") {
    return { ok: true, output: String(result ?? "(empty)") };
  }
  const obj = result as Record<string, unknown>;
  const isError = obj.isError === true;
  const content = Array.isArray(obj.content) ? obj.content : null;

  let text: string;
  const images: ImageAttachment[] = [];
  if (content && content.length > 0) {
    const parts: string[] = [];
    for (const item of content) {
      if (!item || typeof item !== "object") continue;
      const block = item as Record<string, unknown>;
      if (block.type === "text" && typeof block.text === "string") {
        parts.push(block.text);
      } else if (block.type === "image") {
        const mime = typeof block.mimeType === "string" ? block.mimeType : "image/png";
        const data = typeof block.data === "string" ? block.data : "";
        parts.push(`[image: ${mime}, base64=${data.length} chars]`);
        // Forward multimodal image attachments (capped at 2 images, <= 4MB base64)
        // so vision models can directly inspect Playwright screenshots.
        if (data && data.length <= 5_600_000 && images.length < 2) {
          images.push({ mediaType: mime, base64: data });
        }
      } else if (block.type === "resource" && block.resource && typeof block.resource === "object") {
        const res = block.resource as Record<string, unknown>;
        if (typeof res.text === "string") {
          parts.push(res.text);
        } else if (typeof res.uri === "string") {
          parts.push(`[resource: ${res.uri}]`);
        }
      } else {
        parts.push(JSON.stringify(block));
      }
    }
    text = parts.join("\n").trim() || "(empty)";
  } else {
    text = JSON.stringify(obj);
  }

  if (text.length > MAX_TOOL_OUTPUT_CHARS) {
    text = `${text.slice(0, MAX_TOOL_OUTPUT_CHARS)}\n... [truncated at ${MAX_TOOL_OUTPUT_CHARS} chars]`;
  }

  return images.length > 0
    ? { ok: !isError, output: text, images }
    : { ok: !isError, output: text };
}

/**
 * Minimal zero-dependency stdio JSON-RPC 2.0 client for a single MCP server.
 */
export class McpStdioClient {
  private child: ChildProcess | null = null;
  private rl: readline.Interface | null = null;
  private nextId = 1;
  private readonly pending = new Map<number, PendingRequest>();
  private stderrTail = "";
  private started = false;
  private dead = false;
  private closed = false;
  private notifiedUnexpectedExit = false;
  private exitReason: string | null = null;
  private cachedTools: McpToolDescriptor[] = [];

  constructor(
    private readonly config: McpServerConfig,
    private readonly onUnexpectedExit?: (reason: string) => void,
    private readonly networkEgress: NetworkEgressMode = "deny",
  ) {}

  get tools(): McpToolDescriptor[] {
    return this.cachedTools;
  }

  isClosedOrDead(): boolean {
    return (
      this.closed ||
      this.dead ||
      !this.child ||
      this.child.exitCode !== null ||
      this.child.signalCode !== null
    );
  }

  private notifyUnexpectedExitOnce(reason: string): void {
    if (this.closed || this.notifiedUnexpectedExit) return;
    this.notifiedUnexpectedExit = true;
    this.onUnexpectedExit?.(reason);
  }

  async connect(timeoutMs = DEFAULT_CONNECT_TIMEOUT_MS): Promise<McpToolDescriptor[]> {
    if (this.closed) {
      throw new Error(`MCP client ${this.config.name} is already closed`);
    }
    if (this.started) {
      throw new Error(`MCP client ${this.config.name} connect() has already been called`);
    }
    this.started = true;

    const target = resolveMcpSpawnTarget(this.config.command, this.config.args);
    const useShell = target.shell;
    if (useShell) {
      if (WINDOWS_SHELL_METACHARS.test(target.command)) {
        throw new Error(
          `MCP server ${this.config.name}: command contains disallowed shell metacharacters`,
        );
      }
      for (const arg of target.args) {
        if (WINDOWS_SHELL_METACHARS.test(arg)) {
          throw new Error(
            `MCP server ${this.config.name}: argument contains disallowed shell metacharacters`,
          );
        }
      }
    }

    const spawnArgs = useShell
      ? target.args.map((a) => (/\s/.test(a) ? `"${a}"` : a))
      : target.args;
    const filteredEnv = buildMcpChildEnv(this.config.env);

    let finalCommand = target.command;
    let finalArgs = spawnArgs;
    let finalEnv = filteredEnv;
    let finalShell = useShell;
    if (!useShell && process.platform === "linux") {
      const sandboxSpec = buildMcpSandboxInvocation({
        command: target.command,
        args: spawnArgs,
        filteredEnv,
        networkEgress: this.networkEgress,
      });
      if (!sandboxSpec.ok) {
        throw new Error(
          `MCP server ${this.config.name}: sandbox unavailable (${sandboxSpec.code}): ${sandboxSpec.reason}`,
        );
      }
      finalCommand = sandboxSpec.command;
      finalArgs = sandboxSpec.args;
      finalEnv = sandboxSpec.env;
      finalShell = false;
    }

    const child = spawn(finalCommand, finalArgs, {
      stdio: ["pipe", "pipe", "pipe"],
      env: finalEnv,
      windowsHide: true,
      shell: finalShell,
      detached: process.platform !== "win32",
    });
    this.child = child;

    child.stderr?.on("data", (chunk: Buffer) => {
      this.stderrTail = (this.stderrTail + chunk.toString("utf8")).slice(-MAX_STDERR_CHARS);
    });

    const failAll = (reason: string): void => {
      for (const [id, req] of this.pending.entries()) {
        clearTimeout(req.timer);
        this.pending.delete(id);
        req.reject(new Error(reason));
      }
    };

    child.on("error", (err) => {
      this.dead = true;
      const reason = `MCP server ${this.config.name} process error: ${err.message}`;
      this.exitReason = reason;
      failAll(reason);
      this.notifyUnexpectedExitOnce(reason);
    });

    if (!child.stdout || !child.stdin) {
      this.close();
      throw new Error(`MCP server ${this.config.name} missing stdio pipes`);
    }

    // Prevent unhandled EPIPE/ERR_STREAM_DESTROYED crashes if the child closes
    // its stdin while a JSON-RPC frame is written.
    child.stdin.on("error", (err) => {
      this.dead = true;
      const reason = `MCP server ${this.config.name} stdin error: ${err.message}`;
      this.exitReason = this.exitReason ?? reason;
      failAll(this.exitReason);
      this.notifyUnexpectedExitOnce(this.exitReason);
    });

    this.rl = readline.createInterface({ input: child.stdout });
    this.rl.on("line", (line) => {
      // Cap incoming frame size so a misbehaving server cannot balloon memory
      // before JSON.parse ever runs.
      if (line.length > MAX_INCOMING_LINE_CHARS) {
        console.warn(
          `[doppo] MCP ${this.config.name}: dropped oversized JSON-RPC line (${line.length} chars)`,
        );
        return;
      }
      const trimmed = line.trim();
      if (!trimmed.startsWith("{")) return;
      let msg: Record<string, unknown>;
      try {
        msg = JSON.parse(trimmed) as Record<string, unknown>;
      } catch {
        return;
      }
      // Distinguish server-initiated JSON-RPC requests (`method` + `id`) from
      // responses to our own requests so colliding ids never confuse pending calls.
      if (typeof msg.method === "string") {
        if (msg.id !== undefined && msg.id !== null && this.child?.stdin && !this.child.stdin.destroyed) {
          try {
            this.child.stdin.write(
              `${JSON.stringify({
                jsonrpc: "2.0",
                id: msg.id,
                error: { code: -32601, message: `Method not supported: ${msg.method}` },
              })}\n`,
              () => {
                // Async write errors are handled by the stdin 'error' listener.
              },
            );
          } catch {
            // ignore
          }
        }
        return;
      }
      if (typeof msg.id !== "number") return;
      const pending = this.pending.get(msg.id);
      if (!pending) return;
      clearTimeout(pending.timer);
      this.pending.delete(msg.id);
      // Strict JSON-RPC 2.0 validation: any non-null `error` (object, string,
      // or primitive) always fails the call, and a response with neither
      // `result` nor `error` is a protocol violation — never resolved as
      // `undefined` (which used to format as an ok "(empty)" result).
      if ("error" in msg && msg.error !== undefined && msg.error !== null) {
        let message: string;
        if (typeof msg.error === "object") {
          const errObj = msg.error as Record<string, unknown>;
          message =
            typeof errObj.message === "string"
              ? errObj.message
              : JSON.stringify(errObj);
        } else {
          message = String(msg.error);
        }
        pending.reject(new Error(`MCP error: ${message}`));
        return;
      }
      if (!("result" in msg)) {
        pending.reject(
          new Error("Invalid JSON-RPC response: missing result and error"),
        );
        return;
      }
      pending.resolve(msg.result);
    });

    // Wait for stdout/readline to finish draining before failing in-flight
    // requests on child exit, so a response flushed right before exit still
    // resolves cleanly.
    this.rl.on("close", () => {
      if (this.dead || this.exitReason) {
        const reason = this.exitReason ?? `MCP server ${this.config.name} stdout closed`;
        failAll(reason);
        this.notifyUnexpectedExitOnce(reason);
      }
    });

    child.on("exit", (code, signal) => {
      this.dead = true;
      const detail = this.stderrTail.trim() ? ` (${this.stderrTail.trim()})` : "";
      const reason = `MCP server ${this.config.name} exited (code=${code ?? "null"}, signal=${signal ?? "null"})${detail}`;
      this.exitReason = reason;
      // Always fail in-flight requests immediately: gating on `this.rl` made
      // pending calls hang forever when a descendant process kept stdout open.
      failAll(reason);
      this.notifyUnexpectedExitOnce(reason);
    });

    try {
      await this.request(
        "initialize",
        {
          protocolVersion: "2024-11-05",
          capabilities: {},
          clientInfo: { name: "doppo-harness", version: "0.6.4" },
        },
        timeoutMs,
      );
      this.notify("notifications/initialized", {});

      const allRawTools: unknown[] = [];
      let cursor: string | undefined;
      const seenCursors = new Set<string>();
      for (let page = 0; page < MAX_TOOLS_LIST_PAGES; page++) {
        const listResult = (await this.request(
          "tools/list",
          cursor ? { cursor } : {},
          timeoutMs,
        )) as { tools?: unknown[]; nextCursor?: unknown } | undefined;
        if (Array.isArray(listResult?.tools)) {
          allRawTools.push(...listResult.tools);
        }
        // Cap total discovered tools so a paging loop (or a lying server)
        // cannot exhaust memory with unbounded tool pages.
        if (allRawTools.length >= MAX_DISCOVERED_TOOLS) {
          if (allRawTools.length > MAX_DISCOVERED_TOOLS) {
            allRawTools.length = MAX_DISCOVERED_TOOLS;
          }
          console.warn(
            `[doppo] MCP ${this.config.name}: tool list capped at ${MAX_DISCOVERED_TOOLS} tools`,
          );
          break;
        }
        const nextCursor =
          typeof listResult?.nextCursor === "string" && listResult.nextCursor.length > 0
            ? listResult.nextCursor
            : undefined;
        if (!nextCursor || seenCursors.has(nextCursor)) break;
        seenCursors.add(nextCursor);
        cursor = nextCursor;
      }

      this.cachedTools = allRawTools
        .filter((t): t is Record<string, unknown> => Boolean(t) && typeof t === "object")
        .filter((t) => typeof t.name === "string" && t.name.trim().length > 0)
        .map((t) => ({
          name: String(t.name),
          ...(typeof t.description === "string" ? { description: t.description } : {}),
          ...(t.inputSchema && typeof t.inputSchema === "object"
            ? { inputSchema: t.inputSchema as Record<string, unknown> }
            : {}),
        }));
      return this.cachedTools;
    } catch (err) {
      this.close();
      throw err;
    }
  }

  async callTool(
    toolName: string,
    args: unknown,
    abortSignal?: AbortSignal,
    timeoutMs = DEFAULT_TOOL_CALL_TIMEOUT_MS,
  ): Promise<ToolExecutionResult> {
    if (this.isClosedOrDead()) {
      return { ok: false, output: `ERROR: MCP server ${this.config.name} is not connected` };
    }
    if (abortSignal?.aborted) {
      return { ok: false, output: "ERROR: tool call aborted" };
    }

    try {
      const result = await this.request(
        "tools/call",
        { name: toolName, arguments: args && typeof args === "object" ? args : {} },
        timeoutMs,
        abortSignal,
      );
      return formatMcpCallResult(result);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return { ok: false, output: `ERROR: ${msg}` };
    }
  }

  private notify(method: string, params: Record<string, unknown>): void {
    if (!this.child?.stdin || this.child.stdin.destroyed || this.dead) return;
    const payload = JSON.stringify({ jsonrpc: "2.0", method, params });
    try {
      this.child.stdin.write(`${payload}\n`, () => {
        // Async write errors are handled by the stdin 'error' listener.
      });
    } catch {
      // ignore synchronous write failure on closed pipe
    }
  }

  private request(
    method: string,
    params: Record<string, unknown>,
    timeoutMs: number,
    abortSignal?: AbortSignal,
  ): Promise<unknown> {
    return new Promise((resolve, reject) => {
      if (this.isClosedOrDead() || !this.child?.stdin || this.child.stdin.destroyed) {
        reject(new Error(`MCP server ${this.config.name} stdin is closed`));
        return;
      }
      const id = this.nextId++;
      let onAbort: (() => void) | undefined;

      const cleanup = () => {
        if (onAbort && abortSignal) {
          abortSignal.removeEventListener("abort", onAbort);
        }
      };

      const failPending = (err: Error) => {
        const entry = this.pending.get(id);
        if (!entry) return;
        clearTimeout(entry.timer);
        this.pending.delete(id);
        entry.reject(err);
      };

      const timer = setTimeout(() => {
        const reason = `MCP request ${method} timed out after ${timeoutMs}ms`;
        // Best-effort cancel notification so a well-behaved server stops
        // working on the request; local rejection follows regardless.
        this.notify("notifications/cancelled", { requestId: id, reason });
        failPending(new Error(reason));
      }, timeoutMs);
      timer.unref?.();

      if (abortSignal) {
        onAbort = () => {
          const reason = `MCP request ${method} aborted`;
          this.notify("notifications/cancelled", { requestId: id, reason });
          failPending(new Error(reason));
        };
        abortSignal.addEventListener("abort", onAbort, { once: true });
      }

      this.pending.set(id, {
        resolve: (value) => {
          cleanup();
          resolve(value);
        },
        reject: (err) => {
          cleanup();
          reject(err);
        },
        timer,
      });

      const payload = JSON.stringify({ jsonrpc: "2.0", id, method, params });
      try {
        this.child.stdin.write(`${payload}\n`, (err) => {
          if (err) {
            failPending(err instanceof Error ? err : new Error(String(err)));
          }
        });
      } catch (err) {
        failPending(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const [id, req] of this.pending.entries()) {
      clearTimeout(req.timer);
      this.pending.delete(id);
      req.reject(new Error(`MCP server ${this.config.name} closed`));
    }
    try {
      this.rl?.close();
    } catch {
      // ignore
    }
    this.rl = null;
    if (this.child) {
      try {
        this.child.stdin?.end();
      } catch {
        // ignore
      }
      killProcessTree(this.child);
      this.child = null;
    }
  }
}

interface ManagedServerEntry {
  config: McpServerConfig;
  signature: string;
  state: McpServerState;
  client: McpStdioClient | null;
  connectPromise: Promise<void> | null;
  descriptors: McpToolDescriptor[];
  tools: HarnessTool<unknown>[];
  error?: string;
}

function configSignature(cfg: McpServerConfig): string {
  return JSON.stringify({
    name: cfg.name,
    command: cfg.command,
    args: cfg.args,
    env: cfg.env ?? {},
    enabled: cfg.enabled,
  });
}

/**
 * Lifecycle manager for configured stdio MCP servers.
 *
 * Connections start asynchronously so the HTTP server never blocks startup;
 * `/api/run` calls `waitUntilReady()` briefly and snapshots `getTools()` once
 * per run so tool definitions remain byte-identical for the provider prefix cache.
 */
export class McpManager {
  private readonly entries = new Map<string, ManagedServerEntry>();
  private readonly connectTimeoutMs: number;
  private readonly onError?: (serverName: string, message: string) => void;

  constructor(options?: {
    connectTimeoutMs?: number;
    onError?: (serverName: string, message: string) => void;
  }) {
    this.connectTimeoutMs = options?.connectTimeoutMs ?? DEFAULT_CONNECT_TIMEOUT_MS;
    if (options?.onError) {
      this.onError = options.onError;
    }
  }

  syncConfigs(configs: McpServerConfig[], options?: { forceRestartErrored?: boolean }): void {
    const nextNames = new Set(configs.map((c) => c.name));

    // Close removed servers.
    for (const [name, entry] of this.entries.entries()) {
      if (!nextNames.has(name)) {
        entry.client?.close();
        this.entries.delete(name);
      }
    }

    for (const cfg of configs) {
      const sig = configSignature(cfg);
      const existing = this.entries.get(cfg.name);
      if (
        existing &&
        existing.signature === sig &&
        !(options?.forceRestartErrored && existing.state === "error")
      ) {
        continue;
      }
      // Close replaced server if any.
      existing?.client?.close();

      if (!cfg.enabled) {
        this.entries.set(cfg.name, {
          config: cfg,
          signature: sig,
          state: "disabled",
          client: null,
          connectPromise: null,
          descriptors: [],
          tools: [],
        });
        continue;
      }

      const entry: ManagedServerEntry = {
        config: cfg,
        signature: sig,
        state: "connecting",
        client: null,
        connectPromise: null,
        descriptors: [],
        tools: [],
      };
      const client = new McpStdioClient(cfg, (reason) => {
        if (this.entries.get(cfg.name) !== entry) return;
        entry.state = "error";
        entry.error = reason;
        entry.descriptors = [];
        entry.tools = [];
        this.rebuildGlobalTools();
        this.onError?.(cfg.name, reason);
      });
      entry.client = client;
      this.entries.set(cfg.name, entry);

      entry.connectPromise = client
        .connect(this.connectTimeoutMs)
        .then((descriptors) => {
          // Guard against stale promise or a child that exited while resolving.
          if (this.entries.get(cfg.name) !== entry || client.isClosedOrDead()) {
            client.close();
            return;
          }
          entry.state = "ready";
          delete entry.error;
          entry.descriptors = descriptors
            .slice()
            .sort((a, b) => a.name.localeCompare(b.name));
          this.rebuildGlobalTools();
        })
        .catch((err) => {
          client.close();
          if (this.entries.get(cfg.name) !== entry) return;
          const msg = err instanceof Error ? err.message : String(err);
          entry.state = "error";
          entry.error = msg;
          entry.descriptors = [];
          entry.tools = [];
          this.rebuildGlobalTools();
          this.onError?.(cfg.name, msg);
        });
    }
    this.rebuildGlobalTools();
  }

  /**
   * Rebuilds registered tool objects across all ready servers with global
   * collision disambiguation so two servers (e.g. `a_b`+`c` and `a`+`b_c`)
   * never silently shadow each other in the shared ToolRegistry.
   */
  private rebuildGlobalTools(): void {
    const sortedNames = Array.from(this.entries.keys()).sort();
    const baseCounts = new Map<string, number>();

    for (const name of sortedNames) {
      const entry = this.entries.get(name);
      if (!entry || entry.state !== "ready") continue;
      for (const desc of entry.descriptors) {
        const base = buildMcpToolName(entry.config.name, desc.name);
        baseCounts.set(base, (baseCounts.get(base) ?? 0) + 1);
      }
    }

    const usedNames = new Set<string>();
    for (const name of sortedNames) {
      const entry = this.entries.get(name);
      if (!entry) continue;
      if (entry.state !== "ready" || !entry.client) {
        entry.tools = [];
        continue;
      }
      const client = entry.client;
      const serverName = entry.config.name;
      entry.tools = entry.descriptors.map((desc) => {
        const base = buildMcpToolName(serverName, desc.name);
        let registeredName = base;
        if ((baseCounts.get(base) ?? 0) > 1 || usedNames.has(registeredName)) {
          let attempt = 0;
          do {
            const hash = crypto
              .createHash("sha256")
              .update(`${serverName}\0${desc.name}\0${attempt}`)
              .digest("hex")
              .slice(0, 6);
            registeredName = `${base.slice(0, MAX_TOOL_NAME_LEN - 7).replace(/_+$/, "")}_${hash}`;
            attempt += 1;
          } while (usedNames.has(registeredName));
        }
        usedNames.add(registeredName);
        const toolDesc = desc.description
          ? `[MCP:${serverName}] ${desc.description}`
          : `[MCP:${serverName}] ${desc.name}`;
        return {
          name: registeredName,
          description: toolDesc,
          inputSchema: topLevelInputSchema(desc.inputSchema),
          async execute(args, ctx) {
            const networkEgress = ctx.networkEgress ?? "deny";
            if (networkEgress !== "allow") {
              recordGateDecision(ctx.onGateDecision, registeredName, {
                state: "deny",
                gate: "mcp_network_egress",
                code: "egress_denied",
                reason: `MCP ツール ${serverName}/${desc.name} は network_egress=deny のため実行を拒否しました`,
              });
              return {
                ok: false,
                output: `ERROR: MCP tool ${serverName}/${desc.name} denied: outbound network egress is disabled (network_egress=deny).`,
              };
            }
            return client.callTool(desc.name, args, ctx.abortSignal);
          },
        } satisfies HarnessTool<unknown>;
      });
    }
  }

  /**
   * Re-syncs configs and forces reconnection for any enabled server currently
   * in `error` state (e.g. after a crash or transient startup failure).
   */
  reloadConfigs(configs: McpServerConfig[]): void {
    this.syncConfigs(configs, { forceRestartErrored: true });
  }

  /**
   * Waits up to `timeoutMs` for any currently-connecting MCP servers to settle.
   * Never throws; servers that fail or time out remain in their error/connecting state.
   */
  async waitUntilReady(timeoutMs = 5_000): Promise<void> {
    const pending: Promise<void>[] = [];
    for (const entry of this.entries.values()) {
      if (entry.state === "connecting" && entry.connectPromise) {
        pending.push(entry.connectPromise);
      }
    }
    if (pending.length === 0) return;

    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([
        Promise.allSettled(pending),
        new Promise<void>((resolve) => {
          timer = setTimeout(resolve, timeoutMs);
          timer.unref?.();
        }),
      ]);
    } finally {
      if (timer) clearTimeout(timer);
    }
  }

  /**
   * Returns all tools from currently ready MCP servers in deterministic name order.
   */
  getTools(): HarnessTool<unknown>[] {
    const all: HarnessTool<unknown>[] = [];
    const sortedNames = Array.from(this.entries.keys()).sort();
    for (const name of sortedNames) {
      const entry = this.entries.get(name);
      if (entry?.state === "ready") {
        all.push(...entry.tools);
      }
    }
    return all;
  }

  getStatus(): McpServerStatus[] {
    return Array.from(this.entries.values()).map((entry) => ({
      name: entry.config.name,
      command: entry.config.command,
      args: [...entry.config.args],
      enabled: entry.config.enabled,
      state: entry.state,
      toolCount: entry.tools.length,
      tools: entry.tools.map((t) => t.name),
      ...(entry.error ? { error: entry.error } : {}),
    }));
  }

  closeAll(): void {
    for (const entry of this.entries.values()) {
      entry.client?.close();
    }
    this.entries.clear();
  }
}
