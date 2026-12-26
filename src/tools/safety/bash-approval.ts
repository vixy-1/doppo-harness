import path from "node:path";
import { resolveRealPathThroughLinks } from "./path-utils.js";
import { BashApprovalModeSchema } from "./pre-tool-gate.js";
import { isEnvSecretFile, writeBlockedReason } from "./sensitive-paths.js";

export type BashApprovalMode = "always" | "dangerous" | "never";

export interface BashClassification {
  dangerous: boolean;
  reasons: string[];
}

export interface ClassifyBashOptions {
  platform?: NodeJS.Platform;
  /**
   * Registered `/add-dir` directories. Read-only by contract: they are
   * deliberately NOT part of the writable `roots`, so any bash write into
   * them classifies as out-of-workspace (dangerous). Accepted for call-site
   * compatibility; write classification always ignores it.
   */
  extraDirs?: string[];
  doppoHome?: string;
}

type PathApi = typeof path.posix;

const REASON_RECURSIVE_DELETE = "再帰的または強制的な削除コマンドを検出しました";
const REASON_GIT_PUBLISH = "リモート公開や履歴を破壊するGit操作を検出しました";
const REASON_REMOTE_EXEC = "リモートコード実行または難読化されたシェル実行を検出しました";
const REASON_SYSTEM = "ディスク・OS・レジストリ・永続設定の変更を検出しました";
const REASON_DYNAMIC =
  "変数展開・動的なコマンド実行・インタプリタ経由の実行を検出しました";
const REASON_PS_FILE =
  "PowerShell / .NET API によるファイル書き込み・削除を検出しました";
const REASON_LINK_ESCAPE =
  "ワークスペース外を指すシンボリックリンクの作成を検出しました";

function pushReason(reasons: string[], reason: string): void {
  if (!reasons.includes(reason)) reasons.push(reason);
}

function normalizeCommand(command: string, platform: NodeJS.Platform): string {
  if (platform === "win32") {
    // Strip PowerShell line-continuations and backtick escapes.
    return command.replace(/`\r?\n/g, "").replace(/`/g, "");
  }
  // Join POSIX backslash-newline continuations.
  return command.replace(/\\\r?\n/g, "");
}

/**
 * Strips inline quotes and backslash-escapes around command/flag tokens so
 * obfuscated invocations like `"rm" -rf`, `r\m -rf`, or `r'm' -rf` cannot
 * bypass destructive-command detection.
 */
function deobfuscateForPatterns(command: string, platform: NodeJS.Platform): string {
  let out = command.replace(/['"]/g, "");
  if (platform !== "win32") {
    out = out.replace(/\\([A-Za-z0-9_-])/g, "$1");
  }
  return out;
}

function hasRecursiveDelete(command: string): boolean {
  return (
    /\brm\b[^\r\n;&|]*(?:\s-[a-z]*r[a-z]*|\s--recurs[a-z]*)\b/i.test(command) ||
    /\b(?:remove-item|ri)\b[^\r\n;&|]*\s-(?:rec(?:u(?:r(?:s(?:e)?)?)?)?|[a-z]*r[a-z]*)\b/i.test(command) ||
    /\b(?:rd|rmdir|del|erase)\b[^\r\n;&|]*\s\/s\b/i.test(command) ||
    /\bfind\b[^\r\n;&|]*\s-delete\b/i.test(command)
  );
}

function hasMutatingGitConfig(command: string): boolean {
  const configRe = /\bgit\b([^\r\n;&|]*?)\bconfig\b([^\r\n;&|]*)/gi;
  let match: RegExpExecArray | null;
  while ((match = configRe.exec(command)) !== null) {
    const tail = match[2] ?? "";
    const tokens = tokenize(tail);
    const hasReadOnlyFlag = tokens.some((t) =>
      /^(?:-l|--list|--get|--get-all|--get-regexp|--get-urlmatch|--show-origin|--show-scope)$/i.test(
        t,
      ),
    );
    const hasMutatingFlag = tokens.some((t) =>
      /^(?:--global|--system|--local|--worktree|--file|-f|--add|--replace-all|--unset|--unset-all|--rename-section|--remove-section|--edit|-e)$/i.test(
        t,
      ),
    );
    const positional = tokens.filter((t) => !t.startsWith("-"));
    // Only pure read-only queries (`git config --list`, `git config --get key`)
    // without mutating flags are safe; setting local/global/worktree config
    // (e.g. `git config core.hooksPath ...`) requires explicit approval.
    if (hasMutatingFlag || !hasReadOnlyFlag || positional.length >= 2) {
      return true;
    }
  }
  // Inline `-c key=val` overrides (case-sensitive so `-C <dir>` stays allowed).
  if (/\bgit\b[^\r\n;&|]*?\s-c(?:\s|=)/g.test(command)) {
    return true;
  }
  return false;
}

function hasDangerousGit(command: string): boolean {
  return (
    /\bgit\b[^\r\n;&|]*?\bpush\b/i.test(command) ||
    /\bgit\b[^\r\n;&|]*?\breset\b[^\r\n;&|]*?--hard\b/i.test(command) ||
    /\bgit\b[^\r\n;&|]*?\bclean\b[^\r\n;&|]*?(?:\s-[a-z]*f[a-z]*|--force)\b/i.test(command) ||
    hasMutatingGitConfig(command) ||
    /\b(?:npm|pnpm|yarn)\b[^\r\n;&|]*?\bpublish\b/i.test(command)
  );
}

function hasRemoteExec(command: string): boolean {
  return (
    /\b(?:curl|wget)\b[^\r\n;&]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b/i.test(command) ||
    /\b(?:invoke-expression|iex)\b/i.test(command) ||
    /(?:^|\s)-encodedcommand\b/i.test(command) ||
    /(?:^|\s)-enc(?:\s|$)/i.test(command) ||
    /\bstart-process\b[^\r\n;&|]*?-verb\s+runas\b/i.test(command) ||
    /(?:^|[\s;&|(])sudo\b/i.test(command)
  );
}

function hasSystemMutation(command: string): boolean {
  return (
    /\bdd\b[^\r\n;&|]*\bif=/i.test(command) ||
    /\bmkfs(?:\.\w+)?\b/i.test(command) ||
    /\bfdisk\b/i.test(command) ||
    /\bdiskpart\b/i.test(command) ||
    /(?:^|[;&|]\s*)format(?:\s|$)/i.test(command) ||
    /\breg\s+(?:add|delete|import)\b/i.test(command) ||
    /\bset-itemproperty\b[^\r\n;&|]*(?:hklm:|hkcu:)/i.test(command) ||
    /\bsetx\b/i.test(command) ||
    /\bschtasks\b/i.test(command) ||
    /\bcrontab\b/i.test(command) ||
    /\b(?:shutdown|reboot)\b/i.test(command) ||
    /\bchmod\s+(?:-[a-z]+\s+)*777\b/i.test(command) ||
    /\bchmod\b[^\r\n;&|]*\s-[a-z]*[Rr][a-z]*\b/i.test(command) ||
    /\b(?:chown|chgrp|takeown|icacls|setfacl|cacls|chattr|attrib)\b/i.test(command)
  );
}

/**
 * Detects commands whose real executable is hidden behind variable expansion or
 * a runtime interpreter, e.g. `R=rm; $R -rf dir`, `& $cmd`, `echo $(...)`, or
 * `node -e "require('fs').rmSync(...)"`. Static patterns alone can be evaded
 * this way, so the approval gate treats them as dangerous by default.
 */
function hasDynamicExec(command: string): boolean {
  // Command position that starts with a variable expansion / call operator.
  if (
    /(?:^|[;&|(\n]|&&|\|\|)\s*(?:&\s*)?(?:\$[\w{:@]|%[A-Za-z_])/.test(command)
  ) {
    return true;
  }
  // Command substitution evaluates arbitrary text at runtime.
  if (/\$\(|`[^`]+`/.test(command)) return true;
  // Interpreters that run inline code strings.
  if (
    /\b(?:node|deno|bun)\b[^\r\n;&|]*?\s(?:-e|--eval|eval)\b/i.test(command) ||
    /\b(?:python3?|py)\b[^\r\n;&|]*?\s-c\b/i.test(command) ||
    /\b(?:perl|ruby|php)\b[^\r\n;&|]*?\s(?:-[re]|--eval)\b/i.test(command)
  ) {
    return true;
  }
  return false;
}

/**
 * .NET static File/Directory methods (`[System.IO.File]::WriteAllText`,
 * `[IO.File]::Delete`, `[IO.Directory]::CreateDirectory`, ...) mutate the
 * filesystem while bypassing every redirect/cmdlet target tracker. Treat any
 * write/delete/move/copy/create call as dangerous by default.
 */
function hasDotNetFileMutation(command: string): boolean {
  return /\[\s*(?:system\s*\.\s*)?io\s*\.\s*(?:file|directory)\s*\]::\s*(?:write|append|delete|move|copy|create)\w*/i.test(
    command,
  );
}

/**
 * Staged download-and-execute chains: `curl`/`wget`/`iwr`/
 * `Invoke-WebRequest` saving a file (`-o`, `-O`, `--output`, `-OutFile`)
 * followed by a separator (`&&`, `;`, `|`, newline) and an interpreter
 * (`bash`, `sh`, `pwsh`, `powershell`, `node`, `python`) executing it.
 */
function hasStagedDownloadAndExecute(command: string): boolean {
  const downloadRe =
    /\b(?:curl|wget|iwr|invoke-webrequest|invoke-restmethod)\b[^;&|\r\n]*?(?:\s--output(?:\s|=)\S+|\s-o\s*\S+|\s-O\b|\s-out(?:file)?(?:\s*:\s*|\s+)\S+)/gi;
  let match: RegExpExecArray | null;
  while ((match = downloadRe.exec(command)) !== null) {
    const rest = command.slice(match.index + match[0].length);
    if (
      /(?:^|[;&|\r\n])\s*(?:bash|sh|zsh|pwsh|powershell|node|deno|bun|python3?|py)\b/i.test(
        rest,
      )
    ) {
      return true;
    }
  }
  return false;
}

function splitSegments(
  command: string,
  platform: NodeJS.Platform,
): { segments: string[]; unclosedQuote: boolean } {
  // Quote-aware splitting so `echo x > "/tmp/a|b"` never gets chopped inside a
  // quoted path, leaving an unbalanced quote that bypasses `isAbsolute`.
  const segments: string[] = [];
  let current = "";
  let inQuote: "'" | '"' | null = null;
  const flush = () => {
    if (current.length > 0) {
      segments.push(current);
      current = "";
    }
  };

  for (let i = 0; i < command.length; i++) {
    const ch = command[i]!;
    if (inQuote !== null) {
      if (inQuote === '"' && platform !== "win32" && ch === "\\" && i + 1 < command.length) {
        current += ch + command[i + 1]!;
        i += 1;
        continue;
      }
      if (ch === inQuote) {
        inQuote = null;
      }
      current += ch;
      continue;
    }
    if (ch === "'" || ch === '"') {
      inQuote = ch;
      current += ch;
      continue;
    }
    if (ch === "\\" && platform !== "win32" && i + 1 < command.length) {
      current += ch + command[i + 1]!;
      i += 1;
      continue;
    }
    if (ch === "\r" && command[i + 1] === "\n") {
      flush();
      i += 1;
      continue;
    }
    if (ch === "\n" || ch === "\r" || ch === ";" || ch === "(" || ch === ")") {
      flush();
      continue;
    }
    if (
      (ch === "&" && command[i + 1] === "&") ||
      (ch === "|" && command[i + 1] === "|")
    ) {
      flush();
      i += 1;
      continue;
    }
    if (ch === "|") {
      flush();
      continue;
    }
    current += ch;
  }
  flush();
  return { segments, unclosedQuote: inQuote !== null };
}

function tokenize(segment: string): string[] {
  const tokens: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|([^\s]+)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(segment)) !== null) {
    tokens.push(match[1] ?? match[2] ?? match[3] ?? "");
  }
  return tokens;
}

function stripQuotes(token: string): string {
  const trimmed = token.trim();
  if (trimmed.length >= 2) {
    const first = trimmed[0];
    const last = trimmed[trimmed.length - 1];
    if ((first === '"' && last === '"') || (first === "'" && last === "'")) {
      return trimmed.slice(1, -1);
    }
  }
  return trimmed;
}

function extractRedirectTargets(segment: string): string[] {
  const targets: string[] = [];
  // Matches >, >>, >|, &>, &>> (with optional leading fd like 1>, 2>>, 2>|).
  const re = /(?:^|[^<>=])(?:&>>|&>|>>|>\||>)\s*("[^"]*"|'[^']*'|[^\s;&|<>]+)/g;
  let match: RegExpExecArray | null;
  while ((match = re.exec(segment)) !== null) {
    const target = stripQuotes(match[1] ?? "");
    if (!target || target.startsWith("&")) continue;
    targets.push(target);
  }
  return targets;
}

function extractContentVerbTargets(segment: string): string[] {
  const targets: string[] = [];
  const verbRe = /\b(?:out-file|set-content|add-content)\b/gi;
  let verbMatch: RegExpExecArray | null;
  while ((verbMatch = verbRe.exec(segment)) !== null) {
    const rest = segment.slice(verbMatch.index + verbMatch[0].length);
    const chunk = rest;
    const tokens = tokenize(chunk);
    let found: string | undefined;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      const lower = tok.toLowerCase();
      if (lower === "-path" || lower === "-filepath" || lower === "-literalpath") {
        found = tokens[i + 1];
        break;
      }
      const colonMatch = /^-(?:path|filepath|literalpath):(.+)$/i.exec(tok);
      if (colonMatch?.[1]) {
        found = colonMatch[1];
        break;
      }
    }
    if (!found) {
      found = tokens.find((token) => !token.startsWith("-"));
    }
    if (found) targets.push(stripQuotes(found));
  }
  return targets;
}

function extractTeeTargets(segment: string): string[] {
  const targets: string[] = [];
  const teeRe = /\btee\b/gi;
  let match: RegExpExecArray | null;
  while ((match = teeRe.exec(segment)) !== null) {
    const rest = segment.slice(match.index + match[0].length);
    const chunk = rest;
    for (const token of tokenize(chunk)) {
      if (token.startsWith("-")) continue;
      targets.push(stripQuotes(token));
    }
  }
  return targets;
}

function extractDestinationTargets(segment: string): string[] {
  const targets: string[] = [];
  const commandRe =
    /\b(?:cp|mv|copy-item|move-item|copy|move|xcopy|robocopy|rsync|install|ln)\b/gi;
  let match: RegExpExecArray | null;
  while ((match = commandRe.exec(segment)) !== null) {
    const rest = segment.slice(match.index + match[0].length);
    const chunk = rest;
    const tokens = tokenize(chunk);
    let destination: string | undefined;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      const lower = tok.toLowerCase();
      if (lower === "-destination" || lower === "-t" || lower === "--target-directory") {
        destination = tokens[i + 1];
        break;
      }
      const colonMatch = /^-destination:(.+)$/i.exec(tok);
      if (colonMatch?.[1]) {
        destination = colonMatch[1];
        break;
      }
      const eqMatch = /^--target-directory=(.+)$/i.exec(tok);
      if (eqMatch?.[1]) {
        destination = eqMatch[1];
        break;
      }
      if (tok.startsWith("-t") && tok.length > 2) {
        destination = tok.slice(2);
        break;
      }
    }
    if (!destination) {
      const positional = tokens.filter((token) => !token.startsWith("-"));
      // robocopy takes `<source> <destination> ...`, everything else ends with
      // the destination as its last positional argument.
      destination =
        match[0].toLowerCase() === "robocopy" && positional.length >= 2
          ? positional[1]
          : positional[positional.length - 1];
    }
    if (destination) targets.push(stripQuotes(destination));
  }
  return targets;
}

/**
 * Extracts write targets that tools name through a flag or dedicated syntax
 * rather than a trailing positional argument: `unzip -d DIR`, `tar -C DIR`,
 * `Expand-Archive -DestinationPath P`, `New-Item -Path P`.
 */
function extractFlagTargets(segment: string): string[] {
  const targets: string[] = [];
  const specs: Array<{ re: RegExp; flags: string[] }> = [
    { re: /\b(?:unzip|expand-archive)\b/gi, flags: ["-d", "-destinationpath"] },
    { re: /\btar\b/gi, flags: ["-c", "--directory"] },
    { re: /\bnew-item\b/gi, flags: ["-path", "-name", "-filepath"] },
  ];
  for (const spec of specs) {
    spec.re.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = spec.re.exec(segment)) !== null) {
      const rest = segment.slice(match.index + match[0].length);
      const chunk = rest;
      const tokens = tokenize(chunk);
      let found: string | undefined;
      for (let i = 0; i < tokens.length; i++) {
        const tok = tokens[i]!;
        const lowered = tok.toLowerCase();
        if (spec.flags.includes(lowered)) {
          found = tokens[i + 1];
          break;
        }
        const inline = /^(-[a-z]+)(?::|=)(.+)$/i.exec(tok);
        if (inline?.[1] && inline[2] && spec.flags.includes(inline[1].toLowerCase())) {
          found = inline[2];
          break;
        }
      }
      if (!found) {
        found = tokens.find((token) => !token.startsWith("-"));
      }
      if (found) targets.push(stripQuotes(found));
    }
  }
  return targets;
}

/**
 * Extracts write/delete targets of PowerShell mutation cmdlets that name
 * their target through `-Path`/`-LiteralPath` or a positional argument:
 * `Set-Item`, `Clear-Content`, `Clear-Item`, `Remove-Item` (with aliases
 * `ri`/`rm`/`del`/`erase`). Recursive variants are already caught by
 * `hasRecursiveDelete`; these targets make the NON-recursive forms visible
 * to the out-of-workspace/sensitive-path evaluation too.
 */
function extractPowerShellMutationTargets(segment: string): string[] {
  const targets: string[] = [];
  const cmdRe = /\b(?:set-item|clear-content|clear-item|remove-item|ri|rm|del|erase)\b/gi;
  let match: RegExpExecArray | null;
  while ((match = cmdRe.exec(segment)) !== null) {
    const rest = segment.slice(match.index + match[0].length);
    const chunk = rest;
    const tokens = tokenize(chunk);
    let found: string | undefined;
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      const lower = tok.toLowerCase();
      if (lower === "-path" || lower === "-literalpath") {
        found = tokens[i + 1];
        break;
      }
      const colonMatch = /^-(?:path|literalpath):(.+)$/i.exec(tok);
      if (colonMatch?.[1]) {
        found = colonMatch[1];
        break;
      }
      if (!tok.startsWith("-")) {
        found = tok;
        break;
      }
    }
    if (found) targets.push(stripQuotes(found));
  }
  return targets;
}

/**
 * Extracts the paths created by `touch` and `mkdir`: every positional argument
 * is a write target, so `touch /tmp/outside` and `mkdir /tmp/outside` are
 * classified as out-of-workspace mutations. Flags that take a separate value
 * (`touch -d/-r/-t`, `mkdir -m`) are skipped together with their value so a
 * timestamp/mode argument is never mistaken for a created path.
 */
function extractCreationTargets(segment: string): string[] {
  const targets: string[] = [];
  const cmdRe = /\b(?:touch|mkdir)\b/gi;
  const valueFlags = new Set([
    "-d", "-r", "-t", "-m", "--date", "--reference", "--time", "--mode",
  ]);
  let match: RegExpExecArray | null;
  while ((match = cmdRe.exec(segment)) !== null) {
    const rest = segment.slice(match.index + match[0].length);
    const chunk = rest;
    const tokens = tokenize(chunk);
    let skipNext = false;
    for (const tok of tokens) {
      if (skipNext) {
        skipNext = false;
        continue;
      }
      if (tok.startsWith("-")) {
        if (valueFlags.has(tok.toLowerCase())) skipNext = true;
        continue;
      }
      targets.push(stripQuotes(tok));
    }
  }
  return targets;
}

/**
 * Extracts the link SOURCE of `ln [-s] SRC [DST]` commands. A symlink created
 * inside the workspace whose source points outside (e.g. `ln -s /tmp link`)
 * turns every later in-workspace write through it (`echo x > link/evil.txt`)
 * into an out-of-workspace mutation, so the source is checked separately from
 * the (in-workspace) destination.
 */
function extractLinkSources(segment: string): string[] {
  const sources: string[] = [];
  const lnRe = /\bln\b/gi;
  let match: RegExpExecArray | null;
  while ((match = lnRe.exec(segment)) !== null) {
    const rest = segment.slice(match.index + match[0].length);
    const chunk = rest;
    const tokens = tokenize(chunk);
    const positional: string[] = [];
    let skipNext = false;
    for (const tok of tokens) {
      if (skipNext) {
        skipNext = false;
        continue;
      }
      if (tok.startsWith("-")) {
        const lower = tok.toLowerCase();
        // `-t DIR` / `--target-directory DIR` name the destination dir;
        // their value is never a link source.
        if (lower === "-t" || lower === "--target-directory") skipNext = true;
        continue;
      }
      positional.push(stripQuotes(tok));
    }
    if (positional.length > 0) sources.push(positional[0]!);
  }
  return sources;
}

function hasDynamicExpansion(target: string): boolean {
  return (
    /\$env:|%[A-Za-z_][A-Za-z0-9_]*%|\$\{[^}]+\}|\$\([^)]*\)/i.test(target) ||
    /\$(?!null\b)[A-Za-z_][A-Za-z0-9_]*/i.test(target)
  );
}

/**
 * Tracks working-directory changes (`cd` / `Set-Location` / `sl` / `pushd`)
 * across segments so `cd /etc && echo x > passwd` evaluates `passwd` relative
 * to `/etc` instead of `rootDir`. Returns `null` when cwd becomes dynamic or
 * home-based (unknown absolute location).
 */
function updateCurrentDir(
  segment: string,
  currentDir: string | null,
  ctx: WriteContext,
): string | null {
  const tokens = tokenize(segment.trim());
  if (tokens.length === 0) return currentDir;
  const cmd = tokens[0]!.toLowerCase();
  if (
    cmd !== "cd" &&
    cmd !== "chdir" &&
    cmd !== "set-location" &&
    cmd !== "sl" &&
    cmd !== "pushd" &&
    cmd !== "push-location"
  ) {
    return currentDir;
  }
  let targetArg: string | undefined;
  for (let i = 1; i < tokens.length; i++) {
    const tok = tokens[i]!;
    const lower = tok.toLowerCase();
    if (lower === "-path" || lower === "-literalpath") {
      targetArg = tokens[i + 1];
      break;
    }
    const colonMatch = /^-(?:path|literalpath):(.+)$/i.exec(tok);
    if (colonMatch?.[1]) {
      targetArg = colonMatch[1];
      break;
    }
    if (!tok.startsWith("-")) {
      targetArg = tok;
      break;
    }
  }
  if (!targetArg || targetArg === "-") {
    // Bare `cd` goes to $HOME; `cd -` toggles to OLDPWD (unknown).
    return null;
  }
  const dest = stripQuotes(targetArg);
  if (!dest || /^~([\\/]|$)/.test(dest) || hasDynamicExpansion(dest) || /^\\\\|^\/\//.test(dest)) {
    return null;
  }
  if (ctx.p.isAbsolute(dest)) {
    return ctx.p.resolve(dest);
  }
  if (currentDir === null) return null;
  return ctx.p.resolve(currentDir, dest);
}

function makePathTools(platform: NodeJS.Platform): PathApi {
  return platform === "win32" ? path.win32 : path.posix;
}

function isInside(p: PathApi, root: string, target: string): boolean {
  const rel = p.relative(p.resolve(root), p.resolve(target));
  if (rel === "") return true;
  if (p.isAbsolute(rel)) return false;
  return rel !== ".." && !rel.startsWith(`..${p.sep}`);
}

function isNullSink(target: string): boolean {
  const lower = target.toLowerCase();
  return target === "/dev/null" || lower === "nul" || lower === "$null";
}

interface WriteContext {
  p: PathApi;
  platform: NodeJS.Platform;
  rootDir: string;
  roots: string[];
  doppoHome?: string;
}

function isDoppoWrite(
  raw: string,
  resolved: string | null,
  ctx: WriteContext,
): boolean {
  if (/\$env:DOPPO_HOME|%DOPPO_HOME%|\$\{DOPPO_HOME\}|\$DOPPO_HOME/i.test(raw)) {
    return true;
  }
  if (/(^|[\\/])\.doppo([\\/]|$)/i.test(raw)) return true;
  const rawBase = ctx.p.basename(raw.replace(/[\\/]+$/, ""));
  if (rawBase.toLowerCase() === "harness-config.json") return true;

  if (resolved) {
    if (/(^|[\\/])\.doppo([\\/]|$)/i.test(resolved)) return true;
    if (ctx.p.basename(resolved).toLowerCase() === "harness-config.json") return true;
    if (ctx.doppoHome && isInside(ctx.p, ctx.doppoHome, resolved)) return true;
  }
  return false;
}

/** Sensitive names bash writes must not touch even inside the workspace. */
const BASH_SENSITIVE_DIRS = new Set([".git", ".harness-backups", ".doppo"]);

/**
 * PowerShell provider/drive-qualified paths (`HKLM:\...`, `registry::...`,
 * `env:FOO`, `Cert:\...`) are never workspace files.
 */
function isProviderQualifiedPath(target: string, ctx: WriteContext): boolean {
  // A Windows drive path like `C:\x` is a normal absolute path on win32.
  if (/^[A-Za-z]:[\\/]/.test(target) && ctx.platform === "win32") return false;
  // `registry::HKEY_...` style provider-qualified paths.
  if (/^[A-Za-z][A-Za-z0-9_-]{0,20}::/i.test(target)) return true;
  // `HKLM:\Software`, `env:PATH`, `Cert:\LocalMachine\My`, `wsman:...`.
  return /^(?:registry|hklm|hkcu|env|cert|wsman|function|variable|alias|temp|drive):/i.test(
    target,
  );
}

function evaluateWriteTarget(
  rawTarget: string,
  ctx: WriteContext,
  currentDir: string | null,
): string | null {
  const target = stripQuotes(rawTarget.trim());
  if (!target || isNullSink(target)) return null;

  const envExpansion = hasDynamicExpansion(target);
  const homeRelative = /^~([\\/]|$)/.test(target);
  const unc = /^\\\\/.test(target) || /^\/\//.test(target);
  const absolute = ctx.p.isAbsolute(target);
  const providerPath = isProviderQualifiedPath(target, ctx);

  const resolved =
    envExpansion || homeRelative || unc || providerPath
      ? null
      : absolute
        ? ctx.p.resolve(target)
        : currentDir !== null
          ? ctx.p.resolve(currentDir, target)
          : null;

  if (isDoppoWrite(target, resolved, ctx)) {
    return `DOPPO の設定またはホームディレクトリへの書き込みを検出しました: ${target}`;
  }

  if (
    envExpansion ||
    homeRelative ||
    unc ||
    providerPath ||
    (!absolute && currentDir === null)
  ) {
    return `ワークスペース外への書き込みを検出しました: ${target}`;
  }
  if (!resolved) return null;

  if (!ctx.roots.some((root) => isInside(ctx.p, root, resolved))) {
    return `ワークスペース外への書き込みを検出しました: ${target}`;
  }
  // Symlink escape double-check: `resolved` is inside the workspace only
  // LEXICALLY so far. A symlink/junction on the path (e.g. `link -> /tmp`
  // with target `link/evil.txt`) redirects the write outside the workspace,
  // so the real filesystem location must be verified against the real root
  // too. Fail closed when resolution is impossible (loop, permissions).
  let realResolved: string;
  let realRoot: string;
  try {
    realRoot = resolveRealPathThroughLinks(ctx.rootDir);
    realResolved = resolveRealPathThroughLinks(resolved);
  } catch {
    return `ワークスペース外への書き込みを検出しました: ${target}`;
  }
  if (!isInside(ctx.p, realRoot, realResolved)) {
    return `ワークスペース外への書き込みを検出しました: ${target}`;
  }
  // The real location may also land in a sensitive directory (e.g.
  // `link -> .git` with target `link/evil.txt`), which the shared
  // sensitive-path check catches including 8.3-name and symlinked variants.
  const blockedReason = writeBlockedReason(resolved, ctx.rootDir);
  if (blockedReason) {
    return blockedReason;
  }
  // Sensitive targets (git internals, backup store, dotenv/credential secrets)
  // stay blocked even when they resolve inside the workspace.
  const relToRoot = ctx.p.relative(ctx.p.resolve(ctx.rootDir), resolved);
  const segments =
    relToRoot && !ctx.p.isAbsolute(relToRoot)
      ? relToRoot.split(/[\\/]+/).filter((s) => s.length > 0)
      : [];
  if (
    segments[0] !== ".." &&
    segments.some((part) => BASH_SENSITIVE_DIRS.has(part.toLowerCase()))
  ) {
    return `機密パスへの書き込みを検出しました: ${target}`;
  }
  const resolvedBase = ctx.p.basename(resolved).toLowerCase();
  if (
    isEnvSecretFile(resolvedBase) ||
    resolvedBase === "harness-config.json" ||
    resolvedBase === ".npmrc" ||
    resolvedBase === ".netrc" ||
    resolvedBase === ".git-credentials" ||
    resolvedBase === "id_rsa" ||
    resolvedBase === "id_ed25519"
  ) {
    return `機密ファイルへの書き込みを検出しました: ${target}`;
  }
  return null;
}

/**
 * Whether the SOURCE of an `ln [-s] SRC [DST]` command points outside the
 * writable roots. Such a symlink redirects later in-workspace writes outside
 * the workspace, so creating it is dangerous on its own.
 */
function evaluateLinkSource(
  rawSource: string,
  ctx: WriteContext,
  currentDir: string | null,
): string | null {
  const source = stripQuotes(rawSource.trim());
  if (!source || isNullSink(source)) return null;

  const envExpansion = hasDynamicExpansion(source);
  const homeRelative = /^~([\\/]|$)/.test(source);
  const unc = /^\\\\/.test(source) || /^\/\//.test(source);
  const providerPath = isProviderQualifiedPath(source, ctx);
  if (envExpansion || homeRelative || unc || providerPath) {
    return `${REASON_LINK_ESCAPE}: ${source}`;
  }
  const absolute = ctx.p.isAbsolute(source);
  const resolved = absolute
    ? ctx.p.resolve(source)
    : currentDir !== null
      ? ctx.p.resolve(currentDir, source)
      : null;
  // Unknown cwd or an escape relative to it: fail closed.
  if (resolved === null || !ctx.roots.some((root) => isInside(ctx.p, root, resolved))) {
    return `${REASON_LINK_ESCAPE}: ${source}`;
  }
  // Realpath check: an existing in-workspace symlink pointing outside must not
  // be allowed as the source of another symlink. Fail closed on resolution errors.
  try {
    const realRoot = resolveRealPathThroughLinks(ctx.rootDir);
    const realResolved = resolveRealPathThroughLinks(resolved);
    if (!isInside(ctx.p, realRoot, realResolved)) {
      return `${REASON_LINK_ESCAPE}: ${source}`;
    }
  } catch {
    return `${REASON_LINK_ESCAPE}: ${source}`;
  }
  return null;
}

export function classifyBashCommand(
  command: string,
  rootDir: string,
  opts: ClassifyBashOptions = {},
): BashClassification {
  const platform = opts.platform ?? process.platform;
  const normalized = normalizeCommand(command, platform);
  const patternTarget = deobfuscateForPatterns(normalized, platform);
  const reasons: string[] = [];

  if (hasRecursiveDelete(patternTarget)) pushReason(reasons, REASON_RECURSIVE_DELETE);
  if (hasDangerousGit(patternTarget)) pushReason(reasons, REASON_GIT_PUBLISH);
  if (hasRemoteExec(patternTarget)) pushReason(reasons, REASON_REMOTE_EXEC);
  if (hasSystemMutation(patternTarget)) pushReason(reasons, REASON_SYSTEM);
  if (hasDynamicExec(patternTarget)) pushReason(reasons, REASON_DYNAMIC);
  if (hasDotNetFileMutation(normalized)) {
    pushReason(reasons, REASON_PS_FILE);
  }
  if (hasStagedDownloadAndExecute(patternTarget)) {
    pushReason(reasons, REASON_REMOTE_EXEC);
  }

  const ctx: WriteContext = {
    p: makePathTools(platform),
    platform,
    rootDir,
    // `/add-dir` directories are strictly READ-ONLY: they must never appear
    // in the writable roots, so a bash write into them is classified as
    // out-of-workspace (dangerous) instead of silently allowed.
    roots: [rootDir],
    ...(opts.doppoHome !== undefined ? { doppoHome: opts.doppoHome } : {}),
  };

  let currentDir: string | null = rootDir;
  const { segments, unclosedQuote } = splitSegments(normalized, platform);
  if (unclosedQuote) {
    pushReason(reasons, "コマンド内の引用符が閉じていないため解析不能（要承認）");
  }
  for (const segment of segments) {
    const targets = [
      ...extractRedirectTargets(segment),
      ...extractContentVerbTargets(segment),
      ...extractTeeTargets(segment),
      ...extractDestinationTargets(segment),
      ...extractFlagTargets(segment),
      ...extractPowerShellMutationTargets(segment),
      ...extractCreationTargets(segment),
    ];
    for (const target of targets) {
      const reason = evaluateWriteTarget(target, ctx, currentDir);
      if (reason) pushReason(reasons, reason);
    }
    for (const source of extractLinkSources(segment)) {
      const reason = evaluateLinkSource(source, ctx, currentDir);
      if (reason) pushReason(reasons, reason);
    }
    currentDir = updateCurrentDir(segment, currentDir, ctx);
  }

  return { dangerous: reasons.length > 0, reasons };
}

export interface BashApprovalCheckResult {
  required: boolean;
  reasons: string[];
  /** Present when the approval gate itself could not reach a valid verdict (fail-closed Deny). */
  indeterminate?: {
    code: "invalid_mode" | "classifier_error";
    reason: string;
    error?: string;
  };
}

export function needsBashApproval(
  mode: BashApprovalMode,
  command: string,
  rootDir: string,
  opts: ClassifyBashOptions = {},
): BashApprovalCheckResult {
  const parsedMode = BashApprovalModeSchema.safeParse(mode);
  if (!parsedMode.success) {
    return {
      required: true,
      reasons: [`bash 承認モードが不正なため判定不能 (mode=${String(mode)})`],
      indeterminate: {
        code: "invalid_mode",
        reason: `bash 承認モードが不正なため実行を拒否しました (mode=${String(mode)})`,
      },
    };
  }
  let classification: BashClassification;
  try {
    classification = classifyBashCommand(command, rootDir, opts);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      required: true,
      reasons: [`bash 安全性判定で例外が発生しました: ${msg}`],
      indeterminate: {
        code: "classifier_error",
        reason: "bash 安全性判定で例外が発生したため実行を拒否しました",
        error: msg,
      },
    };
  }
  if (parsedMode.data === "never") {
    return { required: false, reasons: classification.reasons };
  }
  if (parsedMode.data === "always") {
    return {
      required: true,
      reasons:
        classification.reasons.length > 0
          ? classification.reasons
          : ["bash 実行の承認が必要です（mode=always）"],
    };
  }
  return { required: classification.dangerous, reasons: classification.reasons };
}
