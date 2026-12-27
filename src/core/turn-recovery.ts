import { COMPACTION_RESUME_HEADING } from "./context-manager.js";
import type { FileChangeRecord, Msg } from "./types.js";

export { COMPACTION_RESUME_HEADING };

export const MAX_EMPTY_TURN_RETRIES = 2;

export const EMPTY_TURN_NUDGE =
  "タスクはまだ完了していません。次のツールを実行するか、最終レポートを出力して完了してください。途中経過の短いコメントを添えてからツールを呼び出してください。";

export const COMPACTION_RESUME_PROMPT =
  "コンテキスト圧縮が完了しました。上記の要約の「## 5. 再開手順」に従い、直ちに次のアクションを実行してください。";

/**
 * Words/phrasings that signal a genuine final statement (report, completion,
 * concluded statement). Deliberately excludes bare "〜します" intent narration,
 * which is what a model emits right before it should call a tool, and overly
 * broad standalone words ("です", "テスト") that also appear in mid-task
 * narration such as "この修正には追加のテストが必要です。".
 */
const CONCLUSION_MARKERS = [
  "完了",
  "終了",
  "まとめ",
  "レポート",
  "報告",
  "結果",
  "以上",
  "変更点",
  "差分",
  "検証",
  "修正しました",
  "実装しました",
  "対応しました",
  "でした",
  "ました",
  "ありません",
  "done",
  "finished",
  "completed",
  "passed",
  "failed",
  "verdict:",
  "let me know",
  "lgtm",
];

/**
 * Forward-looking narration ("I'll check X", "Let me look", "次に読む") that a
 * model emits when it means to act next but forgot to call the tool.
 *
 * Strictly excludes bare `します` and reporting/closing verbs (`報告します`,
 * `回答します`, `完了します`, `問題ありません`, `Let me know`, etc.) so a
 * complete final report is never misclassified as an empty turn.
 */
const INTENT_PATTERN =
  /(?:確認|実行|調査|修正|実装|検証|テスト|作成|更新|編集|削除)します[。．!！]?$|(?:調べます|見ます|読みます|進めます|進みます|始めます|やります|続けます|移ります|取り組みます)[。．!！]?$|(?:確認|実行|調査|修正|実装|検証|テスト|作成|更新|編集|削除|進め)る[。．!！]?$|しよう(?:と思います)?[。．!！]?$|する予定です?[。．!！]?$|^(?:次に|次は|これから|まず|では|それでは)[\s、,]*(?:.+?(?:します|する|見ます|読みます|調べます|進めます|進みます|始めます|続けます|移ります|取り組みます))[。．!！]?$|\b(?:let me (?:check|read|inspect|look|run|search|verify|edit|fix|update|open|review|examine)|i(?:'ll| will| am going to|'m going to) (?:check|read|inspect|look|run|search|verify|edit|fix|update|open|review|examine|start|continue|now\b))\b/i;

const REPORTING_OR_CLOSING_ENDING =
  /(?:報告|回答|共有|説明|判断|完了|終了|記載|提示|通知|お伝え)します[。．!！)）」』]*$|(?:しません|行いません|必要(?:は|が)ありません|問題ありません)[。．!！)）」』]*$|\blet me know\b/i;

/**
 * Conditional clauses that explicitly wait for the user's next input before
 * starting work (e.g. "ご依頼をいただければ、まず対象箇所を把握するところから始めます。").
 * Deliberately excludes autonomous mid-task conditions like "問題なければ修正します。".
 */
const CONDITIONAL_AWAITING_USER_PATTERN =
  /(?:(?:ご?依頼|ご?指示|ご?連絡|ご?要望|ご?希望|ご?確認|ご?相談|詳細|内容|対象|情報|ファイル|条件|エラー|ログ)?を?(?:いただければ|いただけたら|頂ければ|頂けたら|お申し付けいただければ|お申し付けいただけたら|教えてくれれば|教えてくれたら|指定していただければ|指定していただけたら|共有していただければ|共有していただけたら|送っていただければ|送っていただけたら)|(?:ご?要望|ご?希望|ご?依頼|ご?指示|ご?質問|ご?不明点|何か|他に)があれば|よろしければ|(?:変更|修正|実行|削除|更新|適用)して(?:も)?よければ)|(?:^|,\s*)(?:if|once|when|whenever)\s+you\s+(?:want|would|share|provide|tell|give|let|have|need|are|'re|'d)\b/i;

const FILLER_ONLY_PATTERN = /^(?:うーん|ふむ|hmm|uh)[。.!?]*$/iu;

/**
 * Pure greeting / acknowledgement / small-talk / capability-check user inputs
 * that require no workspace investigation or tool call on their own.
 */
const GREETING_OR_SMALL_TALK_PATTERN =
  /^(?:こんにちは|こんばんは|おはよう(?:ございます)?|はじめまして|お疲れ(?:さま|様)(?:です|でした)?|ありがとう(?:ございます|ございました)?|どうも(?:ありがとう(?:ございます)?)?|よろしく(?:お願いします|お願いいたします)?|おやすみ(?:なさい)?|さようなら|またね|了解(?:しました|です)?|承知(?:しました|いたしました)?|わかりました|分かりました|はい|いいえ|うん|なるほど|元気ですか|調子はどうですか|あなたは誰ですか|何ができますか|何ができる|自己紹介して(?:ください)?|hello|hi|hey|good\s+(?:morning|afternoon|evening)|thanks|thank\s+you|ok|okay|bye|goodbye|got\s+it|nice\s+to\s+meet\s+you|how\s+are\s+you|who\s+are\s+you|what\s+can\s+you\s+do)[\s、。!！?？.?,〜~]*$/i;

const SYNTHETIC_USER_PREFIXES = [
  "TOOL RESULT",
  "[COMPACTED CONVERSATION SUMMARY]",
  "[Auto-Continue",
  "[Auditor Feedback",
] as const;

export function isBlankOrFillerReply(text: string): boolean {
  const trimmed = text.trim();
  return !trimmed || FILLER_ONLY_PATTERN.test(trimmed);
}

export function isGreetingOrSmallTalkUserMessage(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  return GREETING_OR_SMALL_TALK_PATTERN.test(trimmed);
}

/**
 * Returns the most recent genuine user message, skipping harness-injected
 * prompts (tool results, empty-turn nudges, compaction summaries/resumes,
 * auto-continue, and auditor feedback).
 */
export function lastRealUserText(messages: readonly Msg[]): string | null {
  for (let i = messages.length - 1; i >= 0; i--) {
    const m = messages[i]!;
    if (m.role !== "user") continue;
    const content = m.content;
    if (
      content === EMPTY_TURN_NUDGE ||
      content === COMPACTION_RESUME_PROMPT ||
      SYNTHETIC_USER_PREFIXES.some((prefix) => content.startsWith(prefix))
    ) {
      continue;
    }
    return content;
  }
  return null;
}

/**
 * Explicit mid-task pending-work statements (e.g. "この修正には追加のテストが必要です。",
 * "作業が残っています。", "確認中です。") that indicate work is still open even after
 * prior tool calls. Avoids catching factual requirements ("このAPIには認証が必要です。")
 * or negated statements ("No jobs are in progress").
 */
const PENDING_WORK_STATEMENT =
  /(?:追加|さらに|まだ|引き続き)[^\n。]*(?:が必要(?:です|になります)?|残っています)[。．!！]?$|(?:作業|タスク|修正|実装|検証|確認|テスト)(?:が残っています|は未完了です|(?:を)?(?:確認|調査|作業|実装|修正|検証|実行)中です)[。．!！]?$|^(?:現在[、,\s]*)?(?:確認中|調査中|作業中|実装中|修正中|検証中|実行中)です[。．!！]?$|(?:(?:\b(?:i|we)\s+still\s+need\s+to|\bstill\s+needs\s+to)(?:\s+[^\n.!?]+)?|\b(?:i|we|this\b[^\n.!?]*|it)\s+needs?\s+(?:more|additional)\s+(?:tests?|work|changes?|investigation)(?:\s+[^\n.!?]+)?)[.!]?$/i;

const NEGATED_PENDING_PATTERN =
  /\b(?:don't|do not|doesn't|does not|won't|will not|no longer|no need|never)\b|不要(?:です|になります)?[。．!！]?$/i;

function stripMarkdownEdge(sentence: string): string {
  return sentence
    .trim()
    .replace(/^(?:(?:[-*•>]|\d+[.)])\s+)+/, "")
    .replace(/^[`*_（(「『]+/, "")
    .replace(/[`*_）)」』]+$/, "")
    .trim();
}

function hasPendingWorkStatement(sentence: string): boolean {
  const cleaned = stripMarkdownEdge(sentence);
  if (!cleaned) return false;
  if (REPORTING_OR_CLOSING_ENDING.test(cleaned)) return false;
  if (CONDITIONAL_AWAITING_USER_PATTERN.test(cleaned)) return false;
  if (NEGATED_PENDING_PATTERN.test(cleaned)) return false;
  return PENDING_WORK_STATEMENT.test(cleaned);
}

const ENGLISH_COMPLETE_STATEMENT =
  /^(?:the )?(?:dry run|run|review|inspection|check|verification|test|build|work|task|setup|analysis)(?: is)? complete\.?$/i;

/**
 * Returns the final sentence of the text (last non-empty line, last sentence
 * within it) so intent checks look at how the message *ends* rather than at
 * incidental words quoted earlier in a long report.
 */
function trailingSentence(text: string): string {
  const lines = text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  const lastLine = lines[lines.length - 1] ?? "";
  const sentences = lastLine
    .split(/[。．！？]+|(?<=[.!?])\s+/)
    .map((sentence) => sentence.trim())
    .filter((sentence) => stripMarkdownEdge(sentence).length > 0);
  return sentences[sentences.length - 1] ?? lastLine;
}

/**
 * Heuristic for "the model actually finished the task". Used only to decide
 * whether a tool-less turn is an empty stub that needs a nudge, so it stays
 * generous for real answers: report headings, completion words, past-tense
 * statements, or a reasonably long body all count as final.
 *
 * Forward-intent narration ("次は〜に進みます") is checked FIRST: a long
 * mid-task status update that quotes completion markers or a task table must
 * not be mistaken for a final answer just because it exceeded the length
 * threshold, or the run silently ends with work still open.
 */
export function isConclusiveAnswer(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  const lastSentence = trailingSentence(trimmed);
  if (looksLikeIntent(lastSentence)) return false;
  if (hasPendingWorkStatement(lastSentence)) return false;
  if (ENGLISH_COMPLETE_STATEMENT.test(lastSentence)) return true;
  if (trimmed.length >= 120) return true;
  if (/(^|\n)#{1,6}\s/.test(trimmed)) return true;
  const lower = trimmed.toLowerCase();
  return CONCLUSION_MARKERS.some((marker) => lower.includes(marker.toLowerCase()));
}

function looksLikeIntent(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (REPORTING_OR_CLOSING_ENDING.test(trimmed)) return false;
  if (CONDITIONAL_AWAITING_USER_PATTERN.test(trimmed)) return false;
  if (trimmed.length < 40 && /(…|\.\.\.)\s*$/.test(trimmed)) return true;
  return INTENT_PATTERN.test(trimmed);
}

/** Higher confidence than the nudge heuristic, which also catches short replies after tools. */
export function isUnfinishedTurn(text: string): boolean {
  const trimmed = text.trim();
  return (
    isBlankOrFillerReply(trimmed) ||
    looksLikeIntent(trailingSentence(trimmed))
  );
}

/**
 * Whether the session already did real work (any assistant tool call, any tool
 * result, or a text-protocol `TOOL RESULT` message). Mid-task, a short tool-less
 * reply is suspicious; at the very start it may simply be a conversational reply.
 */
export function hasPriorToolWork(messages: readonly Msg[]): boolean {
  return messages.some((m) => {
    if (m.role === "assistant") return m.calls.length > 0;
    if (m.role === "tool") return true;
    if (m.role === "user") return m.content.startsWith("TOOL RESULT");
    return false;
  });
}

/** Self-contained chat replies that are legitimately complete on their own. */
const CHAT_COMPLETE_PATTERN =
  /^(?:こんにちは|こんばんは|おはよう(?:ございます)?|はじめまして|お疲れ(?:さま|様)(?:です|でした)?|ありがとう|ありがとうございます|よろしく|了解(?:しました|です)?|承知(?:しました|いたしました)?|ok|okay|thanks|thank you|hi|hello|hey)(?:$|[\s、。!！.?,〜~])/i;

/**
 * A turn that neither called a tool nor produced a usable final answer.
 *
 * Strict invariant:
 * - Always retries empty replies, filler stubs ("うーん"), and explicit
 *   forward-looking intent narration ("次に確認します。", "Let me check...").
 * - After a successful tool execution (`hasPriorWork === true`), a concise
 *   factual final answer (e.g. "v2.4.1", "lib/billing.mjs", "削除済み") is
 *   accepted as complete unless it explicitly states unresolved pending work
 *   ("追加のテストが必要です。").
 * - When no tool has executed yet (`hasPriorWork === false`), thin unpunctuated
 *   fragments without chat/conclusion cues remain eligible for a recovery nudge.
 */
export function isEmptyTurn(
  text: string,
  toolCallCount: number,
  hasPriorWork = false,
): boolean {
  if (toolCallCount > 0) return false;
  const trimmed = text.trim();
  if (!trimmed) return true;
  if (isUnfinishedTurn(trimmed)) return true;
  if (isConclusiveAnswer(trimmed)) return false;
  if (CHAT_COMPLETE_PATTERN.test(trimmed)) return false;
  if (hasPriorWork) {
    return hasPendingWorkStatement(trailingSentence(trimmed));
  }
  // No tool ran yet: a punctuated short statement (or closing quote/paren/fence)
  // is a real answer; a bare fragment ("うーん", "ふむ", "確認") is not.
  return !/(?:[。！？.!?」』）)]|```)\s*$/.test(trimmed);
}

/**
 * Structural handoff appended to a compaction summary so the turn immediately
 * after compression can resume without re-reading the discarded history.
 */
export function buildResumeHandoff(args: {
  scratchpad: string;
  fileChanges: readonly FileChangeRecord[];
  recentAssistantText: string | null;
  /** Compact MemTrace anchors (`trace ID + 1-line summary`) retained across compaction. */
  traceAnchors?: readonly string[];
}): string {
  const done: string[] = [];
  const next: string[] = [];

  const completedFiles = args.fileChanges.filter(
    (f) => f.action !== "rolled_back",
  );
  for (const f of completedFiles.slice(-10)) {
    done.push(`- ${f.action === "written" ? "作成/上書き" : "編集"}: ${f.path}`);
  }

  const scratch = args.scratchpad.trim();
  if (scratch) {
    next.push(`- Scratchpad の内容に従って継続する: ${scratch.slice(0, 600)}`);
  }

  const last = args.recentAssistantText?.trim();
  if (last) {
    done.push(`- 直近の作業メモ: ${last.slice(0, 400)}`);
  }

  if (next.length === 0) {
    next.push(
      "- 未完了のタスクを特定し、必要なツール（read_files / grep_search / edit_file / bash など）から再開する",
    );
  }

  const anchorLines =
    args.traceAnchors && args.traceAnchors.length > 0
      ? ["### Task Memory Anchors (詳細は trace ID で取得)", ...args.traceAnchors.map((a) => `- ${a}`)]
      : [];

  return [
    COMPACTION_RESUME_HEADING,
    "### 圧縮直前までに完了した作業",
    ...(done.length > 0 ? done : ["- (記録なし)"]),
    ...anchorLines,
    "### 次に実行すべき具体的なアクション",
    ...next,
  ].join("\n");
}

/**
 * Guarantees the summary carries the resume handoff section. Providers sometimes
 * omit the last heading, which would strand the agent right after compaction.
 */
export function ensureResumeHandoff(summary: string, handoff: string): string {
  const trimmed = summary.trim();
  if (trimmed.includes(COMPACTION_RESUME_HEADING)) {
    return trimmed;
  }
  return `${trimmed}\n\n${handoff}`;
}
