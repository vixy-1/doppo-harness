export interface BuildSafeChildEnvOptions {
  platform?: NodeJS.Platform;
  extraAllowlist?: string[];
  overlay?: Record<string, string>;
}

const DENY_PREFIXES = [
  "DOPPO_",
  "AWS_",
  "GITHUB_",
  "OPENAI_",
  "ANTHROPIC_",
  "GEMINI_",
  "DEEPSEEK_",
  "OPENROUTER_",
  "AZURE_",
  "GCP_",
  "STRIPE_",
  "SLACK_",
  "DISCORD_",
  "VERCEL_",
];

const DENY_EXACT = new Set(["GH_TOKEN", "NPM_TOKEN", "GOOGLE_API_KEY"]);

const DENY_SUFFIXES = [
  "_API_KEY",
  "_TOKEN",
  "_SECRET",
  "_PASSWORD",
  "_PASSWD",
  "_PRIVATE_KEY",
  "_PAT",
  "_CREDENTIAL",
  "_CREDENTIALS",
  "_DSN",
  "_AUTH_TOKEN",
];

const ALLOW_EXACT = new Set([
  "PATH",
  "USER",
  "LOGNAME",
  "SHELL",
  "TERM",
  "COLORTERM",
  "TMP",
  "TMPDIR",
  "TEMP",
  "LANG",
  "LANGUAGE",
  "TZ",
  "EDITOR",
  "VISUAL",
  "PAGER",
  "GIT_PAGER",
  "GIT_TERMINAL_PROMPT",
  "CI",
  "NO_COLOR",
  "FORCE_COLOR",
  "SYSTEMROOT",
  "WINDIR",
  "COMSPEC",
  "PATHEXT",
  "SYSTEMDRIVE",
  "PROGRAMDATA",
  "PROGRAMFILES",
  "PROGRAMFILES(X86)",
  "COMMONPROGRAMFILES",
  "COMMONPROGRAMFILES(X86)",
  "PSMODULEPATH",
  "PROCESSOR_ARCHITECTURE",
  "NUMBER_OF_PROCESSORS",
  "OS",
  "COMPUTERNAME",
  "USERNAME",
  "NODE_ENV",
  "NODE_OPTIONS",
  "NODE_PATH",
  "NODE_EXTRA_CA_CERTS",
  "VIRTUAL_ENV",
  "PYTHONPATH",
  "GOROOT",
  "GOPATH",
  "GOMODCACHE",
  "CARGO_HOME",
  "RUSTUP_HOME",
  "JAVA_HOME",
  "SSL_CERT_FILE",
  "SSL_CERT_DIR",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "NO_PROXY",
]);

const ALLOW_PREFIXES = [
  "LC_",
  "NVM_",
  "FNM_",
  "VOLTA_",
  "BUN_",
  "DENO_",
  "PYENV_",
  "CONDA_",
  "DOTNET_",
];

function isHardDenied(key: string): boolean {
  const upper = key.toUpperCase();
  if (upper.startsWith("DOPPO_")) return true;
  if (DENY_PREFIXES.some((prefix) => prefix !== "DOPPO_" && upper.startsWith(prefix))) {
    return true;
  }
  if (DENY_EXACT.has(upper)) return true;
  if (DENY_SUFFIXES.some((suffix) => upper.endsWith(suffix))) return true;
  if (upper.includes("_SECRET_")) return true;
  if (upper.includes("COOKIE")) return true;
  if (
    upper.includes("_AUTH_") ||
    upper.endsWith("_AUTH") ||
    upper.includes("_INDEX_URL") ||
    upper.includes("_CRED")
  ) {
    return true;
  }
  if (upper.startsWith("NPM_CONFIG_")) {
    const rest = upper.slice("NPM_CONFIG_".length);
    if (/(TOKEN|AUTH|PASSWORD|SECRET)/.test(rest)) return true;
  }
  return false;
}

function isAllowed(key: string): boolean {
  const upper = key.toUpperCase();
  if (ALLOW_EXACT.has(upper)) return true;
  return ALLOW_PREFIXES.some((prefix) => upper.startsWith(prefix));
}

function hasKey(
  env: NodeJS.ProcessEnv,
  key: string,
  caseInsensitive: boolean,
): boolean {
  if (!caseInsensitive) return env[key] !== undefined;
  const target = key.toUpperCase();
  return Object.keys(env).some((existing) => existing.toUpperCase() === target);
}

function setKey(
  env: NodeJS.ProcessEnv,
  key: string,
  value: string,
  caseInsensitive: boolean,
): void {
  if (caseInsensitive) {
    const target = key.toUpperCase();
    for (const existing of Object.keys(env)) {
      if (existing.toUpperCase() === target) delete env[existing];
    }
  }
  env[key] = value;
}

export function buildSafeChildEnv(
  source: NodeJS.ProcessEnv = process.env,
  opts: BuildSafeChildEnvOptions = {},
): NodeJS.ProcessEnv {
  const platform = opts.platform ?? process.platform;
  const caseInsensitive = platform === "win32";
  const extraAllowlist = new Set(opts.extraAllowlist ?? []);
  // Windows environment variables are case-insensitive, so the extra
  // allowlist must match case-insensitively there too (`bash_env_allowlist:
  // ["My_Var"]` must admit a `MY_VAR` entry and vice versa).
  const extraAllowUpper = caseInsensitive
    ? new Set([...extraAllowlist].map((k) => k.toUpperCase()))
    : null;
  const result: NodeJS.ProcessEnv = {};
  const seen = new Set<string>();

  for (const [key, value] of Object.entries(source)) {
    if (value === undefined) continue;

    const upper = key.toUpperCase();
    const doppoKey = upper.startsWith("DOPPO_");
    const allowOverride =
      extraAllowlist.has(key) || (extraAllowUpper?.has(upper) ?? false);

    let keep: boolean;
    if (doppoKey) {
      keep = false;
    } else if (allowOverride) {
      keep = true;
    } else if (isHardDenied(key)) {
      keep = false;
    } else {
      keep = isAllowed(key);
    }
    if (!keep) continue;

    if (caseInsensitive) {
      if (seen.has(upper)) continue;
      seen.add(upper);
    }
    result[key] = value;
  }

  const defaults: Record<string, string> = {
    GIT_TERMINAL_PROMPT: "0",
    GIT_PAGER: "cat",
    PAGER: "cat",
  };
  for (const [key, value] of Object.entries(defaults)) {
    if (!hasKey(result, key, caseInsensitive)) {
      setKey(result, key, value, caseInsensitive);
    }
  }

  if (opts.overlay) {
    for (const [key, value] of Object.entries(opts.overlay)) {
      setKey(result, key, value, caseInsensitive);
    }
  }

  return result;
}
