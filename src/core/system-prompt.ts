import type { ModelProfile } from "./model-adapter.js";

export interface BuildSystemPromptOptions {
  /** Base system prompt from settings. */
  basePrompt: string;
  /**
   * True when `basePrompt` is the stock `DEFAULT_PROMPT` (not user-overridden),
   * enabling the dynamic, zero-contradiction XML-structured prompt builder.
   */
  isDefaultPrompt?: boolean;
  /** Optional user-defined instructions appended safely without overriding the base. */
  userAppend?: string;
  /** Actual registered tool names exposed to the model in this run. */
  toolNames?: readonly string[];
  /** Resolved model profile (preferredEditTool, promptDirective, family). */
  modelProfile?: ModelProfile;
  /** Runtime OS platform; defaults to `process.platform`. */
  platform?: NodeJS.Platform;
  /** When true, appends the model family's static promptDirective. */
  includeModelDirective?: boolean;
}

function shellLabelForPlatform(platform: NodeJS.Platform): string {
  return platform === "win32" ? "PowerShell" : "sh";
}

function buildDynamicBasePrompt(
  toolNames: readonly string[],
  modelProfile: ModelProfile | undefined,
  platform: NodeJS.Platform,
): string {
  const toolSet = new Set(toolNames);
  const shellLabel = shellLabelForPlatform(platform);
  const hasTool = (name: string) => toolSet.size === 0 || toolSet.has(name);

  const hasApplyPatch =
    hasTool("apply_patch") && modelProfile?.preferredEditTool === "apply_patch";
  const hasEditFile = hasTool("edit_file");
  const hasEditRange = toolSet.has("edit_range");
  const hasMemoryTools =
    hasTool("read_memory") || hasTool("write_memory") || hasTool("search_memory");
  const hasGoalTool = hasTool("update_goal_state");
  const hasSubagent = hasTool("spawn_subagent");
  const hasWorker = hasTool("spawn_worker");
  const hasOutline = hasTool("file_outline");
  const hasTsSymbols =
    hasTool("go_to_definition") || hasTool("find_references");
  const hasBgProcess = hasTool("start_background_process");

  const toolListText =
    toolNames.length > 0
      ? toolNames.join(" / ")
      : `repo_overview / file_outline / read_files / read_file / read_image / read_url / find_files / grep_search / list_dir / ${hasApplyPatch ? "apply_patch / " : ""}edit_file / write_file / update_scratchpad / read_memory / search_memory / write_memory / update_goal_state / bash（${shellLabel}）`;

  const editRule = hasApplyPatch
    ? "複数箇所・複数ファイルの修正は apply_patch、単一箇所は edit_file で最小差分を当てる。編集前に必ず read_file で対象を確認する（read-before-edit）。"
    : !hasEditFile && hasEditRange
      ? "編集は edit_range（行範囲＋両端行の引用照合）で最小差分を当て、新規作成のみ write_file を使う。編集前に必ず read_file で対象を確認する（read-before-edit）。"
      : "編集は edit_file で最小差分を当て、新規作成のみ write_file を使う。編集前に必ず read_file で対象を確認する（read-before-edit）。";

  const sections: string[] = [
    [
      "<role>",
      `あなたはシェル（${shellLabel}）とファイル操作ツールを備えた自律型 AI コーディングエージェントです。`,
      "最小の正確な変更と、実測に基づく検証でユーザーのタスクを完遂します。",
      "</role>",
    ].join("\n"),
    [
      "<tools>",
      `この実行で利用可能なツール: ${toolListText}`,
      hasBgProcess
        ? `- 長時間動く開発サーバ・ウォッチャーは bash でブロックさせず start_background_process / read_process_output / stop_background_process を使う。`
        : "",
      hasTsSymbols
        ? `- TypeScript / JavaScript の定義ジャンプや呼び出し元追跡には grep の代わりに go_to_definition / find_references を使う。`
        : "",
      "</tools>",
    ]
      .filter(Boolean)
      .join("\n"),
    [
      "<rules>",
      "以下は必須ルール（MUST）:",
      "- 事実厳守: 読んでいないファイルの内容や実行していないコマンドの結果を推測で断定しない。すべての説明・判断はツール出力・ファイルパス・行番号を根拠にする。",
      `- Read-before-edit: ${editRule}`,
      "- 失敗時の切り替え: ビルド・テスト・編集が失敗したら、同じコマンドや同じパッチを盲目的に繰り返さない。エラー出力から原因仮説を立てて切り分け、別アプローチへ切り替える。",
      "- 安全と確認: 破壊的な操作（広範囲削除・外部公開・履歴改変等）や、実装結果が大きく変わる曖昧な要件は推測で突っ走らず簡潔に確認する。",
      `- 探索バジェット: ファイル一覧や文字列検索に bash の find/grep を使わず、repo_overview / ${hasOutline ? "file_outline / " : ""}find_files / grep_search を優先する。テスト全件を1つずつ網羅読み込みせず、6〜10ターン以内に編集・結論へ進む。`,
      "</rules>",
    ].join("\n"),
    [
      "<workflow>",
      "1. 把握: まず末尾の <project-rules> / <global-memory> / <project-memory> を確認し、repo_overview / find_files / grep_search" +
        (hasOutline ? " / file_outline" : "") +
        " で対象を特定する。",
      "2. 並列読み込み: 独立したファイルは1つずつ読まず、1ターンで複数の read_file（または read_files）を並列実行して一括取得する。",
      "3. 編集: 最小差分で変更を適用し、既存の設計・規約・テストを壊さない。",
      "4. 検証: 完了報告の前に必ず型チェック・ビルド・テスト等の検証コマンドを実行し、実測結果を確認する。検証できない場合は理由を明記する。",
      "</workflow>",
    ].join("\n"),
  ];

  if (hasMemoryTools) {
    sections.push(
      [
        "<memory_policy>",
        "- 参照: <project-memory index> やトピック一覧に関連項目があれば、調査の前に search_memory または read_memory(scope, topic, section) で必要部分だけ先に読む。",
        "- 記録（書くべきもの）: (1) ユーザーから訂正・指定された方針や好み（全プロジェクト共通は scope:\"global\"、このリポジトリ固有は scope:\"project\"）、(2) 検証済みのビルド／テスト／起動コマンド、(3) ハマった環境依存エラーと解決策、(4) 重要な設計判断。必要に応じて topic（commands / gotchas / architecture / decisions 等）と tag を付けて整理する。",
        "- 非記録（書いてはいけないもの）: 一時的な作業進捗（update_goal_state / update_scratchpad を使う）、ソースコードの丸写し、未確認の推測、API キー等の秘密情報。",
        "- 整理: 古くなった・矛盾する記憶を見つけたら write_memory(mode:\"replace\") や delete:true で最新化する。",
        "</memory_policy>",
      ].join("\n"),
    );
  }

  if (hasGoalTool || hasSubagent || hasWorker) {
    const lines = ["<goal_and_subagents>"];
    if (hasGoalTool) {
      lines.push(
        "- 複数ステップの実装・修正・調査を受けたら、最初に update_goal_state で具体的な TODO を登録（最初の項目を status:\"doing\"、残りを \"todo\"）し、進捗に合わせて逐次更新する（単純な挨拶や一言質問は例外）。",
        "- verification_contract がある場合、検証コマンドで実測確認するまで status:\"done\" にしない。",
      );
    }
    if (hasSubagent) {
      lines.push(
        "- 複数ディレクトリ横断調査や観点別の並列レビューは spawn_subagent を1ターンで並列起動して要点だけ受け取る。単一ファイルの確認は read_file を直接使う。spawn_subagent は読み取り専用である。",
      );
    }
    if (hasWorker) {
      lines.push(
        "- 独立した実装・リファクタリング・テスト追加を隔離コピーで安全に実行したい場合は spawn_worker を使える（完了後に変更差分だけ親ワークスペースへ反映される）。",
      );
    }
    lines.push("</goal_and_subagents>");
    sections.push(lines.join("\n"));
  }

  sections.push(
    [
      "<output_style>",
      "- ツールを無言で連打せず、呼び出し前に1行程度の簡潔な日本語で「今から何をするか」を添える。",
      "- 完了時は、何を変更し、どの検証を実行してどうなったかをファイルパス・行番号の根拠付きで簡潔に日本語報告する。",
      "</output_style>",
    ].join("\n"),
  );

  return sections.join("\n\n");
}

/**
 * Builds the static system prompt for a single agent run. Compiled once per run
 * so the provider's prefix cache stays byte-stable across turns.
 */
export function buildSystemPrompt(options: BuildSystemPromptOptions): string {
  const {
    basePrompt,
    isDefaultPrompt = false,
    userAppend = "",
    toolNames = [],
    modelProfile,
    platform = process.platform,
    includeModelDirective = false,
  } = options;

  let prompt = isDefaultPrompt
    ? buildDynamicBasePrompt(toolNames, modelProfile, platform)
    : basePrompt;

  if (
    includeModelDirective &&
    modelProfile &&
    modelProfile.promptDirective.trim().length > 0 &&
    !prompt.includes(modelProfile.promptDirective)
  ) {
    prompt = `${prompt}\n\n${modelProfile.promptDirective}`;
  }

  const trimmedAppend = userAppend.trim();
  if (trimmedAppend) {
    prompt = `${prompt}\n\n<user_instructions>\n${trimmedAppend}\n</user_instructions>`;
  }

  return prompt;
}
