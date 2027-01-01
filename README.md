# doppo

日本語 | [English](README.en.md)

![doppo UI](docs/assets/ui.png)

ローカルで動くマルチプロバイダー対応の AI コーディングエージェントハーネスです。  
Vercel AI SDK Core + Hono 製で、ブラウザ UI から複数のクラウド／ローカル LLM に接続し、シャドウワークスペース上で安全にコード調査・編集・検証を進められます。

> **セキュリティ注意**: シェル実行（PowerShell / sh）とファイル読み書きツールを備えるため、信頼できるモデル・エンドポイントに接続して利用してください。

## 主な機能

- **マルチプロバイダー & クイックモデル選択**
  - OpenAI / Command Code / Anthropic / Google Gemini / DeepSeek / OpenRouter / xAI / Groq / Mistral / Together AI に API キー入力だけで接続可能（プロバイダー別にキーを安全保持）。
  - **ローカルモデル対応**（Ollama / LM Studio / vLLM / Custom）ではエンドポイント・任意 API キー・互換プロバイダーを指定可能。
  - 接続プロバイダーの `/models` を自動取得し、右パネルまたはチャット入力欄下部のクイックセレクタから検索・スクロール選択。
  - プロバイダー／モデルごとの対応 **Reasoning Effort**（例: `medium` の無いプロバイダーなど）に自動適合。
- **Model-Adaptive Harness（全モデル自動最適化）**
  - Claude / OpenAI / Gemini / DeepSeek / Local のモデルファミリーを自動判定し、静的プロンプト最適化（Prefix Cache 維持）・推論モデル向け `max_tokens` 自動下限・`edit_file`/`apply_patch` 失敗時の近傍スニペット自動提示・履歴全体の thinking 再送（DeepSeek系は `reasoning_content`、OpenRouter は `reasoning`、Anthropic は署名付き thinking block、Gemini は tool call の `thoughtSignature`）・Gemini 向け JSON Schema サニタイズ・OpenRouter 経由 Claude 向けの自動プロンプトキャッシュ（`cache_control: ephemeral`、※Anthropic 直接の OpenAI 互換エンドポイントはキャッシュ非対応のため対象外）を自動適用。
- **常設 TODO バー & 独立 Verification Auditor**
  - エージェントが作成したタスク進捗をチャット入力欄直上の折りたたみ TODO バーにリアルタイム表示。
  - `Verification Contract` が設定されている場合、編集権限を持たない独立 Auditor セッションで完了条件を実測検証（fail-closed）。
- **ツール群 & Playwright MCP**
  - `repo_overview` / `read_file` / `read_files` / `find_files` / `grep_search` / `edit_file` / `apply_patch` / `write_file` / `bash` / `read_url`（DNS 固定 SSRF 防御付き）/ `spawn_subagent`（読み取り専用並列調査・effort 自動キャップ）。
  - Playwright MCP（`@playwright/mcp`）に対応し、入力欄下部の **`Playwright`** トグルから 1 クリックで ON/OFF（ブラウザ不要時は OFF でトークン節約）。
- **シャドウワークスペース（APPROVAL / AUTO APPLY）**
  - 選択したローカルフォルダを `~/workspace/doppo-workspace/` の staging へ複製（`node_modules` はジャンクション/シンボリックリンク共有）し、ファイル編集ツール（`write_file` / `edit_file` / `apply_patch`）による変更を本番ファイルへ直接反映せず差分レビュー（Accept / Reject）または自動反映できます。
  - ホスト実行リスクが高いファイル（`package.json`、lockfile、CI/Git フック、設定ファイル等）は `AUTO APPLY` 時も自動適用せず保留されます。
  - `bash` / `start_background_process` は **Linux では OS レベル隔離（`bwrap` + `cgroup v2`）** 内で実行され、ワークスペース外 FS・`.git` 書き込み・デフォルトのネットワーク通信を遮断します。非 Linux 環境では既定 fail-closed（実行拒否）で、`DOPPO_ALLOW_UNSANDBOXED=1` の明示 opt-in 時のみ警告付きで非隔離実行を許可します（詳細は「対応プラットフォームと OS 隔離」を参照）。あわせて `bash_approval`（既定 `dangerous`、`always` / `never` 切替可）により危険コマンド実行前にブラウザ上で承認ダイアログを表示します。

## 対応プラットフォームと OS 隔離（Sandbox）

| プラットフォーム | `bash` 系の既定動作 | 推奨運用 |
| --- | --- | --- |
| **Linux（ネイティブ）** | **完全対応**: `bwrap`（bubblewrap）+ `cgroup v2` による OS レベル隔離（FS 隔離・`.git` 読み取り専用・ネットワーク default-deny）を常に適用 | そのまま利用（`bwrap` が利用不可の場合は fail-closed で停止） |
| **Windows（WSL2）** | **推奨**: WSL2（Linux カーネル）上で上記 Linux 隔離を利用可能 | **Windows では WSL2 上での実行を強く推奨** |
| **Windows（ネイティブ）** | **既定 fail-closed**: OS レベル隔離が使えないため `bash` / `start_background_process` を拒否 | WSL2 を利用。やむを得ない場合のみ明示 opt-in |
| **macOS** | **既定 fail-closed**: Linux `bwrap` 隔離が使えないため `bash` / `start_background_process` を拒否 | やむを得ない場合のみ明示 opt-in |

### 非 Linux での明示 opt-in（非隔離実行）

Windows（ネイティブ）または macOS で `bash` / `start_background_process` を使う必要がある場合は、起動時の環境変数 **`DOPPO_ALLOW_UNSANDBOXED=1`**（厳密に `"1"` のみ有効、既定は無効）を明示的に設定してください。

```bash
# macOS / 非 Linux POSIX シェル
DOPPO_ALLOW_UNSANDBOXED=1 doppo
```

```powershell
# Windows PowerShell（通常は WSL2 上での実行を推奨）
$env:DOPPO_ALLOW_UNSANDBOXED="1"
doppo
```

- **非隔離実行のリスクと維持される保護**:
  - `DOPPO_ALLOW_UNSANDBOXED=1` を有効化すると、ファイルシステム・ネットワーク・プロセスツリーの **OS レベル強制隔離は無効** になり、`bash` 系コマンドはホストのシェル（Windows: `powershell.exe`、macOS: `/bin/sh`）で直接実行されます。信頼できるワークスペース・モデル以外では有効化しないでください。
  - 有効時は **起動時（端末出力 + `~/.doppo/logs/startup-warnings.jsonl`）** および **`bash` / `start_background_process` の実行ごと（ツール出力先頭・標準エラー警告・セッション JSONL の `gate_decision`）** に警告を記録します。
  - opt-in が有効であっても、アプリ層のセキュリティ保護（許可リスト方式の環境変数フィルタ、`DOPPO_*` 遮断、実行ごとの一時 `HOME`/`TMPDIR` 分離、`bash_approval`・`git config` 危険コマンドゲート、`read_url` ネットワーク default-deny、execution-risk ファイルの自動適用保留）はすべて維持されます。また、stdio MCP サーバーは非 Linux では引き続き fail-closed（隔離なし起動不可）のままです。
  - **Linux 環境では `DOPPO_ALLOW_UNSANDBOXED=1` を設定しても無視され、常に OS レベル隔離が優先されます**（Linux で `bwrap` が見つからない場合も非隔離へフォールバックせず fail-closed で停止します）。

## クイックスタート

```bash
# npm からインストール
npm install -g doppo-harness
doppo

# GitHub (git) から直接インストール（最新 main またはリリース指定）
npm install -g github:vixy-1/doppo-harness
npm install -g github:vixy-1/doppo-harness#v0.6.5
doppo
```

ブラウザで `http://127.0.0.1:8787` が開きます。右パネルの **MODEL** タブ（または設定画面）からプロバイダーを選んで API キーを入力して接続するだけで始められます。

### リポジトリから動かす場合

```bash
npm install
npm run build
npm link   # `doppo` コマンドを登録（または `npm run dev`）
```

### CLI オプション

```text
doppo [options]
  -p, --port <number>   待ち受けポート（既定 8787 / $PORT）
  -h, --host <host>     ホスト（既定 127.0.0.1）
  -c, --config <path>   設定ファイル（既定 ~/.doppo/harness-config.json）
      --no-open         ブラウザを自動で開かない
```

## セキュリティ & キーの扱い

- API キーは `~/.doppo/harness-config.json`（POSIX 環境では所有者のみ読み取り可 `0o600`）にローカル保存され、ブラウザ API レスポンスやログには一切露出しません。
  - **匿名利用統計（オプトアウト可）**: コレクター URL が設定されている場合のみ、ローカル生成の匿名 UUID・アプリバージョン・OS・Node メジャーバージョン・プロバイダ種別・ターン数のみを送信します。API キー・プロンプト・コード・ファイルパス・ワークスペース名・カスタム URL は一切収集しません。設定画面の「匿名利用統計（Telemetry）」または環境変数 `DOPPO_NO_TELEMETRY=1` / `DO_NOT_TRACK=1` でいつでも完全に無効化できます。
  - **環境変数フォールバック**: 設定ファイルにキーを保存せず、`DOPPO_API_KEY_<PROVIDER>`（例: `DOPPO_API_KEY_OPENAI` / `DOPPO_API_KEY_COMMANDCODE` / `DOPPO_API_KEY_OPENROUTER` / `DOPPO_API_KEY_GEMINI` / `DOPPO_API_KEY_DEEPSEEK`、または共通 `DOPPO_API_KEY`）からも供給できます（ファイルへは書き戻されません）。
  - ※ **Windows 注意**: Windows の NTFS では POSIX の `chmod 0o600` による権限制限が効かないため、共有 PC などでは環境変数での供給を推奨します。
- `bash` および MCP サーバーの子プロセス環境変数は**許可リスト方式**（`PATH` / `HOME` / `USERPROFILE` / `TEMP` / `LANG` / 各種開発ランタイム変数など）で最小限のみ継承し、`GITHUB_TOKEN` / `NPM_TOKEN` / `AWS_SECRET_ACCESS_KEY` / `SSH_AUTH_SOCK` / `DOPPO_*` 等は自動的に除外されます。追加で引き継ぎたい変数がある場合は設定の `bash_env_allowlist`（配列）または MCP サーバー個別の `env` で明示指定してください。
- `/api/*` はループバック Host/Origin/Sec-Fetch-Site 検証に加え、プロセスごとに発行される `X-Doppo-Token` ヘッダーで保護されています。
- 保存先は環境変数 `DOPPO_HOME` / `DOPPO_CONFIG` / `DOPPO_LOGS_DIR` で変更できます。

## スキル

`~/.doppo/skills/<name>/SKILL.md`（`$DOPPO_HOME` を設定している場合は `$DOPPO_HOME/skills/<name>/SKILL.md`、初回起動時に自動作成）を配置すると、名前と発火条件の索引のみがシステムプロンプトへ静的に載り、本文は `read_skill` でオンデマンド読み込みされます（Prefix Cache を維持）。

## 開発

```bash
npm run dev        # tsx watch 開発サーバ
npm run typecheck  # TypeScript 型チェック
npm run build      # dist/ および dist/ui/ のビルド
npm test           # 通常の回帰テスト
```

通常のテストは、ツールの失敗後の継続、停止と再送信、履歴の整合性、作業コピーの反映・復元を中心に、API キーなしで実行できます。回帰テストは実行経路ごとにまとめ、同じ動作を複数の層で重ねて検証する必要があるかを確認してから追加します。

## 更新履歴

### v0.6.5
- **破壊的変更（非 Linux 環境での既定 fail-closed）**: Linux OS レベル隔離（`bwrap` + `cgroup v2`）が利用できない非 Linux 環境（Windows ネイティブ / macOS）では、`bash` / `start_background_process` の非隔離実行を既定で拒否（fail-closed）するように変更しました。
- **非 Linux 向け明示 opt-in（`DOPPO_ALLOW_UNSANDBOXED=1`）**: 環境変数 `DOPPO_ALLOW_UNSANDBOXED=1` を明示設定した場合に限り、起動時（`startup-warnings.jsonl`）および各 `bash` 系実行ごと（ツール出力・警告ログ・セッション JSONL `gate_decision`）に警告を残したうえで非隔離実行を許可します。Windows 環境では OS 隔離が機能する **WSL2 上での実行を強く推奨** します。Linux 環境では本環境変数を無視し、常に OS 隔離（および `bwrap` 不在時の fail-closed）を維持します。
- **Linux OS 隔離・認証・ハードニング**: `bwrap` + `cgroup v2` 隔離（`default` / `verification` 双方 `MemoryMax=2G`, `MemorySwapMax=0`, `TasksMax=256/512`、実行プロファイル出力、cgroup OOM 明示診断）、ローカル認証ゲート（ワンタイムブートストラップコード交換・Cookie+CSRF・実行中設定弱体化ロック）、`read_url` / MCP ネットワーク default-deny、execution-risk ファイル自動適用保留を実装。
- **検証・安全性・復旧機能**: 編集前凍結検証（SHA-256 変更自動失効）、エラー飲み込み差分を検知してエラー経路 witness を要求する Contract Witness Sensor、Async Safety 契約（turn epoch・単回使用ツール承認トークン・tool call/result 履歴不変条件）、クラッシュ復旧ジャーナル、行動ルーブリック記録、プロバイダ思考署名（Anthropic thinking signature / Gemini `thoughtSignature`）の永続化と再送に対応。
- **git 直接インストール対応**: `prepare` ビルドフック追加および実行時 `typescript` 依存の正規化により、`npm install -g github:vixy-1/doppo-harness`（および `#v0.6.5` タグ指定）からの直接インストールに対応。

### v0.6.2
- **ブラウザ UI 刷新（`horizon-night` 既定テーマ）**: 依存パッケージ追加なしの WebGL2 マルチパス HDR 大気ホライズン描画（3段異方性 Kawase 光学ボケ・ACES Filmic トーンマップ・ワークスペース中央追従インディゴ光）を導入し、`sky-twilight` / `sky-day` 切替やカスタム壁紙（`data/theme/custom.css`）とも両立。
- **ダークスモークガラスによる操作系統一**: コンポーザー・送信／停止ボタン・サイドバー・トップバー（`AUTO APPLY` / モデルバッジ）・インスペクターの質感を `--glass-control-*` トークンで統一し、サイドバー／インスペクター境界をフェザーマスクで調和。
- **モデル選択ポップオーバーのリデザイン**: 行ごとの二重枠・自動フォーカス時の青い太枠・白スクロールバーを廃止し、フラッシュ検索バー・右端フェード付きプロバイダタブ・セグメント式 Effort 切替を備えたネイティブ調メニューへ刷新。
- **ホーム画面と操作性の改善**: 空スレッド画面から見出し・中央アイコンを除いてクイック候補と入力欄に集中できる構成へ整理し、モバイル／タブレット向けドロワー制御およびキーボード操作（Escape 優先度整理・`:focus-visible`）を改善。

### v0.6.1
- **セキュリティ強化**: `bash` / MCP 子プロセス向けの許可リスト環境変数フィルタ、危険コマンド検出付きの対話式 `bash` 承認ゲート、ループバック Host / 厳格 CSP ヘッダー検証およびテーマ資産認証を実装。
- **ツール・ハーネス拡張**: `file_outline`、行アンカー付き `edit_file`、モデル別ツール最適化、遅延 MCP 読み込み、編集後 TypeScript 診断、Anthropic / OpenAI / Gemini ネイティブ SDK トランスポート、バックグラウンドプロセス管理、マルチモーダル画像入力、マイクロコンパクションを追加。
- **堅牢化・検証**: 12 タスク決定論的ベンチマークを追加し、コアループ・セキュリティガード・MCP・ワークスペース同期・UI の安定性を強化。

### v0.6.0
- 初回オープンソースリリース（マルチプロバイダー対応、Model-Adaptive Harness、シャドウワークスペース、常設 TODO バー、独立 Verification Auditor、Playwright MCP、スキルシステム）。

## License

MIT
