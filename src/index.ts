import { parsePort } from "./cli.js";
import { createConsoleReporter } from "./observability/console-logger.js";
import { startServer } from "./server/bootstrap.js";

/** Extracts a Node error `code` via a type guard (no unsafe casts). */
function errorCode(err: unknown): string | undefined {
  if (typeof err === "object" && err !== null) {
    const code = (err as Record<string, unknown>).code;
    if (typeof code === "string") return code;
  }
  return undefined;
}

const rootDir = process.cwd();
let port: number;
try {
  port = parsePort(process.env.PORT, 8787);
} catch (err) {
  console.error(`[doppo] ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
}
const hostname = "127.0.0.1";
const reporter = createConsoleReporter({ prefix: "doppo" });

const started = await startServer({ rootDir, port, hostname, reporter }).catch(
  (err: unknown) => {
    const code = errorCode(err);
    const message = err instanceof Error ? err.message : String(err);
    if (code === "EADDRINUSE") {
      console.error(
        `[doppo] port ${port} is already in use. Set PORT to a free port or stop the other process.`,
      );
    } else {
      console.error(`[doppo] failed to start server: ${message}`);
    }
    process.exit(1);
  },
);
console.log(`AI Harness: ${started.url}/`);
console.log(
  `[doppo] one-time startup code (10m, single-use): ${started.bootstrapCode}`,
);

let shuttingDown = false;
const shutdown = (signal: string): void => {
  if (shuttingDown) {
    // A second signal during shutdown means the user wants out now.
    process.exit(130);
  }
  shuttingDown = true;
  console.log(`[doppo] received ${signal}, shutting down…`);
  // Never hang on a stalled close: force-exit soon after, unref'd so a clean
  // shutdown still exits immediately.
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
