import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { serve } from "@hono/node-server";
import type { ServerType } from "@hono/node-server";
import { ensureRuntimeDirs, resolveRuntimePaths } from "../config/paths.js";
import { getDefaultWorkspaceRoot } from "../core/workspace-manager.js";
import { createHarnessApp, type HarnessState } from "./app.js";
import { isLoopbackHostname } from "./middleware/security.js";
import type { ConsoleReporter } from "../observability/console-logger.js";
import {
  formatUnsandboxedWarning,
  isUnsandboxedNonLinuxOptIn,
  UNSANDBOXED_OPT_IN_ENV,
} from "../tools/safety/sandbox-runner.js";

export interface StartServerOptions {
  /** Package install dir (bundled `dist/ui` + `skills`). Defaults to resolution. */
  rootDir?: string;
  port?: number;
  hostname?: string;
  reporter?: ConsoleReporter;
  /** Per-user config file. Defaults to `~/.doppo/harness-config.json`. */
  configPath?: string;
  /** Per-user logs dir. Defaults to `~/.doppo/logs`. */
  logsDir?: string;
  /** Per-user threads store. Defaults to `~/.doppo/data/threads.json`. */
  threadsStorePath?: string;
  /** Per-user skills dir. Defaults to `~/.doppo/skills`. */
  skillsDir?: string;
  defaultWorkspaceRoot?: string;
  /** Folder selected as the initial workspace. Defaults to the launch folder (`process.cwd()`). */
  initialWorkspacePath?: string;
}

export interface StartedServer {
  url: string;
  port: number;
  hostname: string;
  /** One-time startup code for establishing a local browser session. */
  bootstrapCode: string;
  close: () => Promise<void>;
}

/**
 * Locates the package root (the directory containing `package.json`) by walking
 * up from the compiled module. Used for bundled assets (`dist/ui`, `skills`), so
 * resolution does not depend on the launch cwd.
 */
export function resolvePackageRoot(
  moduleDir = path.dirname(fileURLToPath(import.meta.url)),
): string {
  let dir = moduleDir;
  for (let i = 0; i < 6; i++) {
    if (fs.existsSync(path.join(dir, "package.json"))) return dir;
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return moduleDir;
}

/**
 * Locates the built UI assets. Resolution is anchored to the compiled module
 * (`dist/server`) rather than the process cwd, so `doppo` started from any
 * directory still finds its bundled `dist/ui`. Falls back to the source tree for
 * `tsx`/dev runs, and finally to `<rootDir>/src/ui`.
 */
export function resolveUiDir(
  rootDir: string,
  moduleDir = path.dirname(fileURLToPath(import.meta.url)),
): string {
  const candidates = [
    path.join(moduleDir, "ui"), // dist/server/ui (unusual)
    path.join(moduleDir, "..", "ui"), // dist/ui  ← build output beside the bundle
    path.join(moduleDir, "..", "..", "src", "ui"), // package src/ui
    path.join(rootDir, "src", "ui"),
    path.join(rootDir, "ui"),
  ].map((p) => path.resolve(p));

  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, "index.html"))) return candidate;
  }
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  // No candidate directory exists at all (a packaging or build problem).
  // Fall back explicitly instead of asserting non-null, and warn loudly so the
  // breakage is visible in the terminal rather than as silent 404s.
  const fallback = candidates[1];
  if (fallback === undefined) {
    console.warn("[doppo] UI ディレクトリ候補が空です。UI を提供できません。");
    return path.resolve(rootDir, "src", "ui");
  }
  console.warn(
    `[doppo] index.html が見つかりません。フォールバック: ${fallback}`,
  );
  return fallback;
}

/** Brackets IPv6 literals so the result is a valid URL host. */
export function formatServerUrl(hostname: string, port: number): string {
  const host =
    hostname.includes(":") && !hostname.startsWith("[")
      ? `[${hostname}]`
      : hostname;
  return `http://${host}:${port}`;
}

/**
 * Emits and persists a startup security warning whenever non-Linux unsandboxed
 * opt-in (`DOPPO_ALLOW_UNSANDBOXED=1`) is active, and notes on Linux that OS
 * isolation always takes precedence over the env var.
 */
export function emitStartupSandboxNotice(opts: {
  logsDir: string;
  reporter?: ConsoleReporter;
  onWarning?: (message: string) => void;
  hostEnv?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
}): { warned: boolean; message?: string; logPath?: string } {
  const hostEnv = opts.hostEnv ?? process.env;
  const platform = opts.platform ?? process.platform;

  if (isUnsandboxedNonLinuxOptIn(hostEnv, platform)) {
    const message = formatUnsandboxedWarning(platform, "startup");
    // Always emit the full, untruncated warning to stderr (or test sink);
    // ConsoleReporter.notice truncates at 120 chars, so never rely on it alone.
    (opts.onWarning ?? console.warn)(message);
    opts.reporter?.notice?.(message);

    // Refuse symlinked logsDir or symlinked startup-warnings.jsonl (fail-closed).
    try {
      const dirStat = fs.lstatSync(opts.logsDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
        throw new Error(
          `Refusing to write startup warning into non-directory or symlink logsDir: ${opts.logsDir}`,
        );
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== "ENOENT") {
        throw err;
      }
      fs.mkdirSync(opts.logsDir, { recursive: true, mode: 0o700 });
    }

    const logPath = path.join(opts.logsDir, "startup-warnings.jsonl");
    try {
      const existingStat = fs.lstatSync(logPath);
      if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
        throw new Error(
          `Refusing to append startup warning to symlink or non-regular file: ${logPath}`,
        );
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException | undefined)?.code !== "ENOENT") {
        throw err;
      }
    }

    const entry = {
      type: "startup_warning",
      timestamp: new Date().toISOString(),
      code: "unsandboxed_non_linux_opt_in",
      platform,
      envVar: UNSANDBOXED_OPT_IN_ENV,
      message,
    };
    const openFlags =
      fs.constants.O_WRONLY |
      fs.constants.O_APPEND |
      fs.constants.O_CREAT |
      (typeof fs.constants.O_NOFOLLOW === "number"
        ? fs.constants.O_NOFOLLOW
        : 0);
    const fd = fs.openSync(logPath, openFlags, 0o600);
    try {
      if (!fs.fstatSync(fd).isFile()) {
        throw new Error(
          `Refusing to write startup warning to non-regular file descriptor: ${logPath}`,
        );
      }
      if (process.platform !== "win32") {
        fs.fchmodSync(fd, 0o600);
      }
      fs.writeSync(fd, `${JSON.stringify(entry)}\n`, null, "utf8");
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    return { warned: true, message, logPath };
  }

  if (platform === "linux" && hostEnv[UNSANDBOXED_OPT_IN_ENV] === "1") {
    const message = `[INFO] Linux 環境では OS レベル隔離（bwrap + cgroup v2）が常に優先されるため ${UNSANDBOXED_OPT_IN_ENV}=1 は無視されます。`;
    if (opts.reporter?.notice) {
      opts.reporter.notice(message);
    } else if (opts.onWarning) {
      opts.onWarning(message);
    } else {
      console.info(message);
    }
    return { warned: false, message };
  }

  return { warned: false };
}

/**
 * Boots the Hono harness server on localhost, wiring the console reporter for
 * real-time terminal visibility (requests, turns, tools, compaction).
 */
export function startServer(options: StartServerOptions): Promise<StartedServer> {
  const packageRoot = path.resolve(options.rootDir ?? resolvePackageRoot());

  // Config / logs / data are per-user (~/.doppo), never the package install dir.
  const runtime = resolveRuntimePaths({
    packageRoot,
    ...(options.configPath !== undefined
      ? { configPath: options.configPath }
      : {}),
  });
  const configPath = options.configPath
    ? path.resolve(options.configPath)
    : runtime.configPath;
  const logsDir = options.logsDir ? path.resolve(options.logsDir) : runtime.logsDir;
  const threadsStorePath = options.threadsStorePath
    ? path.resolve(options.threadsStorePath)
    : runtime.threadsStorePath;
  const skillsDir = options.skillsDir
    ? path.resolve(options.skillsDir)
    : runtime.skillsDir;
  ensureRuntimeDirs({
    ...runtime,
    configPath,
    logsDir,
    dataDir: path.dirname(threadsStorePath),
    skillsDir,
  });

  const uiDir = resolveUiDir(packageRoot);
  const defaultWorkspaceRoot =
    options.defaultWorkspaceRoot ?? getDefaultWorkspaceRoot();
  // Default workspace is the folder doppo was launched from.
  const initialWorkspacePath =
    options.initialWorkspacePath?.trim() || process.cwd();
  // An empty/blank hostname would produce a broken URL and bind all interfaces;
  // fall back to the loopback default instead, and reject non-loopback bind hosts.
  const hostname = (options.hostname ?? "").trim() || "127.0.0.1";
  if (!isLoopbackHostname(hostname)) {
    return Promise.reject(
      new Error(
        `セキュリティ上の理由により loopback アドレス (127.0.0.1 / localhost / ::1) 以外にはバインドできません: ${hostname}`,
      ),
    );
  }
  const port = options.port ?? 8787;
  const reporter = options.reporter;

  const { app, state } = createHarnessApp({
    rootDir: packageRoot,
    configPath,
    logsDir,
    uiDir,
    threadsStorePath,
    dataDir: runtime.dataDir,
    skillsDir,
    defaultWorkspaceRoot,
    initialWorkspacePath,
    ...(reporter !== undefined ? { consoleReporter: reporter } : {}),
  });

  // Log the shadow workspace wiring so `doppo` startup shows Staging / Source
  // and the current applyMode in the terminal.
  reporter?.workspace?.({
    applyMode: state.settings.apply_mode,
    stagingPath: state.workspace.getStagingPath(),
    sourcePath: state.workspace.getSourcePath(),
  });

  // Warn loudly (full stderr + reporter + logsDir/startup-warnings.jsonl) when
  // running on non-Linux with explicit `DOPPO_ALLOW_UNSANDBOXED=1` opt-in.
  try {
    emitStartupSandboxNotice({
      logsDir,
      ...(reporter !== undefined ? { reporter } : {}),
    });
  } catch (err) {
    return Promise.reject(err);
  }

  return new Promise<StartedServer>((resolve, reject) => {
    let server: ServerType;
    try {
      server = serve({ fetch: app.fetch, port, hostname }, (info) => {
        const baseUrl = formatServerUrl(hostname, info.port);
        const bootstrapCode = state.auth.getBootstrapCode();
        resolve({
          url: baseUrl,
          port: info.port,
          hostname,
          bootstrapCode,
          close: async () => {
            await state.shutdown();
            await new Promise<void>((done) => {
              server.close(() => done());
            });
          },
        });
      });
    } catch (err) {
      reject(err);
      return;
    }
    server.on?.("error", reject);
  });
}

/** Returns the live harness state for a started server (used by tests/CLI). */
export type { HarnessState };
