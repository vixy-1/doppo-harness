[日本語](README.md) | English

# doppo

![doppo UI](docs/assets/ui.png)

A locally running, multi-provider AI coding agent harness.  
Built with Vercel AI SDK Core + Hono, it connects from a browser UI to multiple cloud / local LLMs and lets you safely investigate, edit, and verify code on a shadow workspace.

> **Security note**: Because it provides shell execution (PowerShell / sh) and file read/write tools, use it only connected to trusted models and endpoints.

## Main features

- **Multi-provider & quick model selection**
  - Connect to OpenAI / Command Code / Anthropic / Google Gemini / DeepSeek / OpenRouter / xAI / Groq / Mistral / Together AI simply by entering an API key (keys are held securely per provider).
  - **Local model support** (Ollama / LM Studio / vLLM / Custom) lets you specify an endpoint, an optional API key, and a compatible provider.
  - Automatically fetches `/models` from connected providers, and lets you search and scroll-select from the right panel or the quick selector below the chat input field.
  - Automatically adapts to the **Reasoning Effort** levels supported by each provider/model (for example, providers that do not have `medium`).
- **Model-Adaptive Harness (automatic optimization for all models)**
  - Automatically detects the Claude / OpenAI / Gemini / DeepSeek / Local model families and automatically applies static prompt optimization (preserving the Prefix Cache), an automatic `max_tokens` floor for reasoning models, automatic presentation of nearby snippets when `edit_file`/`apply_patch` fails, resending thinking across the whole history (DeepSeek family: `reasoning_content`, OpenRouter: `reasoning`, Anthropic: signed thinking blocks, Gemini: tool-call `thoughtSignature`), JSON Schema sanitization for Gemini, and automatic prompt caching for Claude via OpenRouter (`cache_control: ephemeral`; note that Anthropic's direct OpenAI-compatible endpoint does not support caching and is therefore excluded).
- **Persistent TODO bar & independent Verification Auditor**
  - Displays task progress created by the agent in real time in a collapsible TODO bar directly above the chat input field.
  - When a `Verification Contract` is set, an independent Auditor session with no edit permissions verifies the completion conditions by actual measurement (fail-closed).
- **Tool set & Playwright MCP**
  - `repo_overview` / `read_file` / `read_files` / `find_files` / `grep_search` / `edit_file` / `apply_patch` / `write_file` / `bash` / `read_url` (with DNS-pinned SSRF protection) / `spawn_subagent` (read-only parallel investigation, with automatic effort capping).
  - Supports Playwright MCP (`@playwright/mcp`), which can be turned ON/OFF in one click from the **`Playwright`** toggle below the input field (turn it OFF when no browser is needed to save tokens).
- **Shadow workspace (APPROVAL / AUTO APPLY)**
  - Copies the selected local folder to staging under `~/workspace/doppo-workspace/` (`node_modules` is shared via a junction/symbolic link), so changes made by the file editing tools (`write_file` / `edit_file` / `apply_patch`) are not applied directly to the production files, and can instead be diff-reviewed (Accept / Reject) or applied automatically.
  - Files with high host-execution risk (`package.json`, lockfiles, CI/Git hooks, configuration files, etc.) are held back and not automatically applied even in `AUTO APPLY` mode.
  - `bash` / `start_background_process` run **on Linux inside OS-level isolation (`bwrap` + `cgroup v2`)**, blocking filesystem access outside the workspace, writes to `.git`, and network communication by default. On non-Linux environments the default is fail-closed (execution refused), and unsandboxed execution is allowed, with warnings, only with the explicit opt-in `DOPPO_ALLOW_UNSANDBOXED=1` (see "Supported platforms and OS isolation (Sandbox)" for details). In addition, `bash_approval` (default `dangerous`; switchable to `always` / `never`) shows an approval dialog in the browser before dangerous commands are executed.

## Supported platforms and OS isolation (Sandbox)

| Platform | Default behavior for `bash`-type tools | Recommended use |
| --- | --- | --- |
| **Linux (native)** | **Fully supported**: OS-level isolation via `bwrap` (bubblewrap) + `cgroup v2` (filesystem isolation, read-only `.git`, network default-deny) is always applied | Use as-is (if `bwrap` is unavailable, it stops fail-closed) |
| **Windows (WSL2)** | **Recommended**: The Linux isolation above is available on WSL2 (Linux kernel) | **On Windows, running on WSL2 is strongly recommended** |
| **Windows (native)** | **Fail-closed by default**: `bash` / `start_background_process` are refused because OS-level isolation is unavailable | Use WSL2. Use the explicit opt-in only when unavoidable |
| **macOS** | **Fail-closed by default**: `bash` / `start_background_process` are refused because Linux `bwrap` isolation is unavailable | Use the explicit opt-in only when unavoidable |

### Explicit opt-in on non-Linux (unsandboxed execution)

If you need to use `bash` / `start_background_process` on Windows (native) or macOS, explicitly set the environment variable **`DOPPO_ALLOW_UNSANDBOXED=1`** at startup (only exactly `"1"` is valid; it is disabled by default).

```bash
# macOS / non-Linux POSIX shell
DOPPO_ALLOW_UNSANDBOXED=1 doppo
```

```powershell
# Windows PowerShell (running on WSL2 is normally recommended)
$env:DOPPO_ALLOW_UNSANDBOXED="1"
doppo
```

- **Risks of unsandboxed execution and protections that remain in place**:
  - Enabling `DOPPO_ALLOW_UNSANDBOXED=1` disables **OS-level forced isolation of the filesystem, network, and process tree**, and `bash`-type commands are executed directly in the host shell (Windows: `powershell.exe`, macOS: `/bin/sh`). Do not enable it except with trusted workspaces and models.
  - When enabled, warnings are recorded **at startup (terminal output + `~/.doppo/logs/startup-warnings.jsonl`)** and **for each execution of `bash` / `start_background_process` (at the head of the tool output, as a standard-error warning, and as a `gate_decision` in the session JSONL)**.
  - Even when the opt-in is enabled, all application-layer security protections remain in place (allowlist-based environment variable filtering, blocking of `DOPPO_*`, per-execution temporary `HOME`/`TMPDIR` separation, `bash_approval` and the `git config` dangerous-command gate, `read_url` network default-deny, and holding back automatic application of execution-risk files). In addition, stdio MCP servers remain fail-closed on non-Linux (they cannot be started without isolation).
  - **On Linux, `DOPPO_ALLOW_UNSANDBOXED=1` is ignored even if set, and OS-level isolation always takes priority** (if `bwrap` is not found on Linux, it does not fall back to unsandboxed execution and stops fail-closed).

## Quick start

```bash
# Install from npm
npm install -g doppo-harness
doppo

# Install directly from GitHub (git) (latest main, or specify a release)
npm install -g github:vixy-1/doppo-harness
npm install -g github:vixy-1/doppo-harness#v0.6.5
doppo
```

`http://127.0.0.1:8787` opens in your browser. You can get started simply by choosing a provider from the **MODEL** tab in the right panel (or the settings screen), entering an API key, and connecting.

### Running from the repository

```bash
npm install
npm run build
npm link   # Register the `doppo` command (or use `npm run dev`)
```

### CLI options

```text
doppo [options]
  -p, --port <number>   Listening port (default 8787 / $PORT)
  -h, --host <host>     Host (default 127.0.0.1)
  -c, --config <path>   Configuration file (default ~/.doppo/harness-config.json)
      --no-open         Do not open the browser automatically
```

## Security & key handling

- API keys are stored locally in `~/.doppo/harness-config.json` (on POSIX environments, readable only by the owner, `0o600`), and are never exposed in browser API responses or logs.
  - **Anonymous usage statistics (opt-out available)**: Only when a collector URL is configured, it sends only a locally generated anonymous UUID, the app version, OS, Node major version, provider type, and number of turns. It never collects API keys, prompts, code, file paths, workspace names, or custom URLs. You can disable it completely at any time from "Anonymous usage statistics (Telemetry)" in the settings screen, or with the environment variables `DOPPO_NO_TELEMETRY=1` / `DO_NOT_TRACK=1`.
  - **Environment variable fallback**: Instead of storing a key in the configuration file, you can also supply it from `DOPPO_API_KEY_<PROVIDER>` (for example `DOPPO_API_KEY_OPENAI` / `DOPPO_API_KEY_COMMANDCODE` / `DOPPO_API_KEY_OPENROUTER` / `DOPPO_API_KEY_GEMINI` / `DOPPO_API_KEY_DEEPSEEK`, or the common `DOPPO_API_KEY`) (it is not written back to the file).
  - Note — **Windows**: On Windows NTFS, POSIX `chmod 0o600` permission restrictions do not take effect, so supplying keys via environment variables is recommended on shared PCs and the like.
- The environment variables of child processes for `bash` and MCP servers are inherited only minimally, on an **allowlist basis** (`PATH` / `HOME` / `USERPROFILE` / `TEMP` / `LANG` / various development runtime variables, etc.), and `GITHUB_TOKEN` / `NPM_TOKEN` / `AWS_SECRET_ACCESS_KEY` / `SSH_AUTH_SOCK` / `DOPPO_*`, etc. are automatically excluded. If there are additional variables you want to pass through, specify them explicitly in the `bash_env_allowlist` setting (array) or in each MCP server's individual `env`.
- `/api/*` is protected by loopback Host/Origin/Sec-Fetch-Site validation, plus an `X-Doppo-Token` header issued per process.
- The storage locations can be changed with the environment variables `DOPPO_HOME` / `DOPPO_CONFIG` / `DOPPO_LOGS_DIR`.

## Skills

If you place `~/.doppo/skills/<name>/SKILL.md` (or `$DOPPO_HOME/skills/<name>/SKILL.md` if `$DOPPO_HOME` is set; created automatically on first startup), only an index of names and trigger conditions is placed statically in the system prompt, and the body is loaded on demand with `read_skill` (preserving the Prefix Cache).

## Development

```bash
npm run dev        # tsx watch development server
npm run typecheck  # TypeScript type checking
npm run build      # Build dist/ and dist/ui/
npm test           # Regular regression tests
```

The regular tests focus on continuation after tool failures, stopping and resending, history consistency, and applying/restoring the working copy, and can be run without an API key. Regression tests are grouped by execution path, and are added after checking whether the same behavior needs to be verified redundantly across multiple layers.

## Changelog

### v0.6.5
- **Breaking change (fail-closed by default on non-Linux environments)**: On non-Linux environments (native Windows / macOS) where Linux OS-level isolation (`bwrap` + `cgroup v2`) is unavailable, unsandboxed execution of `bash` / `start_background_process` is now refused by default (fail-closed).
- **Explicit opt-in for non-Linux (`DOPPO_ALLOW_UNSANDBOXED=1`)**: Only when the environment variable `DOPPO_ALLOW_UNSANDBOXED=1` is explicitly set is unsandboxed execution allowed, after leaving warnings at startup (`startup-warnings.jsonl`) and for each `bash`-type execution (tool output, warning log, and session JSONL `gate_decision`). On Windows, **running on WSL2, where OS isolation works, is strongly recommended**. On Linux this environment variable is ignored, and OS isolation (and fail-closed behavior when `bwrap` is absent) is always maintained.
- **Linux OS isolation, authentication, and hardening**: Implemented `bwrap` + `cgroup v2` isolation (`MemoryMax=2G` for both `default` and `verification`, `MemorySwapMax=0`, `TasksMax=256/512`, execution profile output, and explicit cgroup OOM diagnostics), a local authentication gate (one-time bootstrap code exchange, Cookie + CSRF, and a lock against weakening settings while running), `read_url` / MCP network default-deny, and holding back automatic application of execution-risk files.
- **Verification, safety, and recovery features**: Support for pre-edit frozen verification (automatic invalidation on SHA-256 change), a Contract Witness Sensor that detects error-swallowing diffs and requires an error-path witness, an Async Safety contract (turn epochs, single-use tool approval tokens, and tool call/result history invariants), a crash recovery journal, behavioral rubric recording, and persistence and resending of provider thinking signatures (Anthropic thinking signature / Gemini `thoughtSignature`).
- **Direct git installation support**: By adding a `prepare` build hook and normalizing the runtime `typescript` dependency, direct installation from `npm install -g github:vixy-1/doppo-harness` (and with the `#v0.6.5` tag specified) is now supported.

### v0.6.2
- **Browser UI refresh (`horizon-night` default theme)**: Introduced WebGL2 multi-pass HDR atmospheric horizon rendering with no additional package dependencies (three-stage anisotropic Kawase optical bokeh, ACES Filmic tone mapping, and indigo light that follows the center of the workspace), compatible with `sky-twilight` / `sky-day` switching and custom wallpapers (`data/theme/custom.css`).
- **Unified controls with dark smoked glass**: Unified the texture of the composer, send/stop buttons, sidebar, top bar (`AUTO APPLY` / model badge), and inspector with `--glass-control-*` tokens, and harmonized the sidebar/inspector boundaries with feather masks.
- **Redesigned model selection popover**: Removed the double borders per row, the thick blue border on auto-focus, and the white scrollbar, and refreshed it into a native-style menu with a flush search bar, provider tabs with a fade at the right edge, and segmented Effort switching.
- **Home screen and usability improvements**: Reorganized the empty-thread screen to remove the heading and central icon so it can focus on quick candidates and the input field, and improved drawer control for mobile/tablet and keyboard operation (Escape priority organization and `:focus-visible`).

### v0.6.1
- **Security enhancements**: Implemented allowlist environment variable filtering for `bash` / MCP child processes, an interactive `bash` approval gate with dangerous-command detection, loopback Host / strict CSP header validation, and theme asset authentication.
- **Tool/harness expansion**: Added `file_outline`, line-anchored `edit_file`, per-model tool optimization, deferred MCP loading, post-edit TypeScript diagnostics, Anthropic / OpenAI / Gemini native SDK transports, background process management, multimodal image input, and micro-compaction.
- **Hardening and verification**: Added a 12-task deterministic benchmark and strengthened the stability of the core loop, security guards, MCP, workspace synchronization, and UI.

### v0.6.0
- Initial open-source release (multi-provider support, Model-Adaptive Harness, shadow workspace, persistent TODO bar, independent Verification Auditor, Playwright MCP, skill system).

## License

MIT
