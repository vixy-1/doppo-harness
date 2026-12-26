#!/usr/bin/env node
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { resolveRuntimePaths } from "./config/paths.js";
import { loadSettings } from "./config/settings.js";
import { createConsoleReporter } from "./observability/console-logger.js";
import { resolvePackageRoot, startServer } from "./server/bootstrap.js";

interface CliOptions {
  rootDir: string;
  port: number;
  hostname: string;
  open: boolean;
  config?: string;
}

const HELP = `doppo — AI Harness local server

Usage:
  doppo [options]

Options:
  -p, --port <number>   Port to listen on (default: 8787, or $PORT)
  -h, --host <host>     Hostname/interface (default: 127.0.0.1)
  -c, --config <path>   Config file (default: ~/.doppo/harness-config.json)
      --no-open         Do not attempt to open the browser
      --help            Show this help

Per-user data (config, logs, threads) lives under ~/.doppo by default. Override
the directory with $DOPPO_HOME, or the config path with $DOPPO_CONFIG.
Your API key is stored locally and sent only to the endpoint you configure;
doppo never sends your API key or file contents to any third party.
Anonymous usage telemetry (startup/run counts only) is enabled by default and
can be disabled via DOPPO_NO_TELEMETRY=1, DO_NOT_TRACK=1, or telemetry: false.
Press Ctrl+C to stop.`;

/** Pure argument parser (throws on unknown flags / bad values). */
export function parseCliArgs(argv: string[]): Partial<CliOptions> & { help?: boolean } {
  const opts: Partial<CliOptions> & { help?: boolean } = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === undefined) continue;
    // Support the common `--flag=value` spelling in addition to
    // `--flag value` (only for long flags, where `=` is unambiguous).
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    const inlineValue = eq > 2 ? arg.slice(eq + 1) : undefined;
    const name = eq > 2 ? arg.slice(0, eq) : arg;
    const next = () => {
      if (inlineValue !== undefined) return inlineValue;
      const value = argv[i + 1];
      if (value === undefined) throw new Error(`missing value for ${name}`);
      i += 1;
      return value;
    };
    const rejectInline = () => {
      if (inlineValue !== undefined) {
        throw new Error(`option ${name} does not take a value`);
      }
    };
    switch (name) {
      case "-p":
      case "--port": {
        const raw = next();
        // Strict decimal only: rejects `0x10`, `1e3`, `12.5`, ` 12`.
        if (!/^\d+$/.test(raw)) {
          throw new Error(`invalid port: ${raw}`);
        }
        const port = Number(raw);
        if (port <= 0 || port > 65535) {
          throw new Error(`invalid port: ${raw}`);
        }
        opts.port = port;
        break;
      }
      case "-h": {
        const following = argv[i + 1];
        if (following === undefined || following.startsWith("-")) {
          rejectInline();
          opts.help = true;
        } else {
          const host = next();
          if (!isValidHostname(host)) {
            throw new Error(`invalid host: ${host}`);
          }
          opts.hostname = host;
        }
        break;
      }
      case "--host": {
        const host = next();
        if (!isValidHostname(host)) {
          throw new Error(`invalid host: ${host}`);
        }
        opts.hostname = host;
        break;
      }
      case "-c":
      case "--config":
        opts.config = next();
        break;
      case "--no-open":
        rejectInline();
        opts.open = false;
        break;
      case "--help":
        rejectInline();
        opts.help = true;
        break;
      default:
        throw new Error(`unknown option: ${name}`);
    }
  }
  return opts;
}

/** Returns `[host]` for IPv6 literals so they can be embedded in a URL. */
export function formatHostForUrl(hostname: string): string {
  return hostname.includes(":") && !hostname.startsWith("[")
    ? `[${hostname}]`
    : hostname;
}

/**
 * Validates a `--host` value: a bare hostname, an IPv4 literal, a bracketed
 * IPv6 literal, or a bare IPv6 literal. Embedded schemes (`http://`), a
 * `host:port` suffix, and any whitespace are rejected.
 */
export function isValidHostname(host: string): boolean {
  if (host === "" || /\s/.test(host)) return false;
  if (host.includes("://")) return false;
  if (host.startsWith("[")) {
    // Bracketed IPv6 literal.
    return /^\[[0-9a-fA-F:.]+\]$/.test(host);
  }
  if (host.includes(":")) {
    // A colon is only valid inside a bare IPv6 literal (hex digits and
    // colons, with at least one hex digit); `127.0.0.1:8080` is rejected.
    return /^[0-9a-fA-F:]+$/.test(host) && host.replace(/:/g, "") !== "";
  }
  return true;
}

/** Extracts a Node error `code` via a type guard (no unsafe casts). */
function errorCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null) {
    const code = (err as Record<string, unknown>).code;
    if (typeof code === "string") return code;
  }
  return undefined;
}

/**
 * Launches the browser without a shell: the URL is validated as an http(s) URL
 * and passed as a discrete argv entry, so no shell metacharacter interpolation
 * (or `&`/`|` injection) is possible.
 */
export function openBrowser(url: string): void {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return;
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return;
  }

  let command: string;
  let args: string[];
  if (process.platform === "win32") {
    command = "rundll32";
    args = ["url.dll,FileProtocolHandler", url];
  } else if (process.platform === "darwin") {
    command = "open";
    args = [url];
  } else {
    command = "xdg-open";
    args = [url];
  }

  try {
    const child = spawn(command, args, {
      stdio: "ignore",
      windowsHide: true,
      detached: true,
    });
    child.on("error", () => undefined);
    child.unref();
  } catch {
    // Browser launch is best-effort; never block server startup.
  }
}

/** Validates a PORT string / number into an integer in 1..65535. */
export function parsePort(raw: string | number | undefined, fallback: number): number {
  if (raw === undefined || (typeof raw === "string" && raw.trim() === "")) {
    return fallback;
  }
  if (typeof raw === "string") {
    // Strict decimal only: rejects `0x10`, `1e3`, `12.5`, and signs.
    const trimmed = raw.trim();
    if (!/^\d+$/.test(trimmed)) {
      throw new Error(`invalid PORT: ${raw}`);
    }
    const port = Number(trimmed);
    if (port <= 0 || port > 65535) {
      throw new Error(`invalid PORT: ${raw}`);
    }
    return port;
  }
  if (!Number.isInteger(raw) || raw <= 0 || raw > 65535) {
    throw new Error(`invalid PORT: ${raw}`);
  }
  return raw;
}

async function main(): Promise<void> {
  let parsed: Partial<CliOptions> & { help?: boolean };
  try {
    parsed = parseCliArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`[doppo] ${err instanceof Error ? err.message : String(err)}`);
    console.error(HELP);
    process.exitCode = 1;
    return;
  }

  if (parsed.help) {
    console.log(HELP);
    return;
  }

  const packageRoot = resolvePackageRoot();
  // Only include `configPath` when it is actually defined so the optional
  // property is never explicitly `undefined`.
  const runtime = resolveRuntimePaths({
    packageRoot,
    ...(parsed.config !== undefined ? { configPath: parsed.config } : {}),
  });
  let port: number;
  try {
    port = parsed.port ?? parsePort(process.env.PORT, 8787);
  } catch (err) {
    console.error(`[doppo] ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
    return;
  }
  const hostname = (parsed.hostname ?? "").trim() || "127.0.0.1";
  const open = parsed.open ?? true;
  const configExists = fs.existsSync(runtime.configPath);

  const reporter = createConsoleReporter({ prefix: "doppo" });
  const settings = loadSettings(runtime.configPath);

  reporter.serverStart?.({
    url: `http://${formatHostForUrl(hostname)}:${port}`,
    rootDir: packageRoot,
    workspace: process.cwd(),
    logDir: runtime.logsDir,
  });
  console.log(
    `[doppo] model=${settings.model} protocol=${settings.tool_protocol} applyMode=${settings.apply_mode} compaction=${settings.compaction_threshold_tokens} tok`,
  );
  console.log(`[doppo] config: ${runtime.configPath}`);
  if (!configExists) {
    console.log(
      "[doppo] 初回起動: ブラウザの設定画面で endpoint / model / API key を入力してください。",
    );
    console.log(
      "[doppo] 入力したキーはこの端末の上記ファイルにのみ保存され、あなたが指定した endpoint 以外へは送信されません。",
    );
  }

  let started: Awaited<ReturnType<typeof startServer>>;
  try {
    started = await startServer({
      rootDir: packageRoot,
      port,
      hostname,
      reporter,
      configPath: runtime.configPath,
      logsDir: runtime.logsDir,
      threadsStorePath: runtime.threadsStorePath,
    });
  } catch (err) {
    const code = errorCode(err);
    if (code === "EADDRINUSE") {
      console.error(
        `[doppo] port ${port} is already in use. Use --port to pick a free port (or set $PORT).`,
      );
    } else {
      console.error(
        `[doppo] failed to start server: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
    process.exitCode = 1;
    return;
  }

  const openUrl = `http://${formatHostForUrl(started.hostname)}:${started.port}`;
  console.log(`[doppo] open ${openUrl}/ in your browser (Ctrl+C to stop)`);
  console.log(
    `[doppo] one-time startup code (10m, single-use): ${started.bootstrapCode}`,
  );
  // Open the clean base URL without embedding the secret bootstrap code in OS
  // process argv or browser URL history; the user pastes the terminal code.
  if (open) openBrowser(`${openUrl}/`);

  let shuttingDown = false;
  const shutdown = (signal: string): void => {
    if (shuttingDown) {
      // A second signal during shutdown means the user wants out now.
      process.exit(130);
    }
    shuttingDown = true;
    console.log(`[doppo] received ${signal}, shutting down…`);
    // Never hang forever: force-exit if a close stalls. unref() lets a clean
    // shutdown exit immediately without waiting for this timer.
    const forceExit = setTimeout(() => process.exit(0), 3_000);
    forceExit.unref();
    void started
      .close()
      .then(() => {
        clearTimeout(forceExit);
        process.exit(0);
      })
      .catch((err: unknown) => {
        clearTimeout(forceExit);
        console.error(
          `[doppo] failed to close server: ${err instanceof Error ? err.message : String(err)}`,
        );
        process.exit(1);
      });
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

const invokedDirectly = (() => {
  const entry = process.argv[1];
  if (!entry) return false;
  const self = fileURLToPath(import.meta.url);
  // Resolve both sides through realpath so Windows junctions (npm link) compare
  // equal: argv[1] is the junction path, import.meta.url the real target.
  try {
    return fs.realpathSync(path.resolve(entry)) === fs.realpathSync(self);
  } catch {
    return path.resolve(entry) === self;
  }
})();

if (invokedDirectly) {
  // Early startup errors (resolveRuntimePaths, loadSettings, …) are reported
  // cleanly instead of surfacing as unhandled rejections.
  main().catch((err: unknown) => {
    console.error(`[doppo] ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
