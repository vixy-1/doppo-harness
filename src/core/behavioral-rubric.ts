import crypto from "node:crypto";
import { z } from "zod";
import type { MemoryScope } from "./memory-store.js";

/** Dedicated memory topic slug storing Behavioral Rubrics in `ProjectMemoryStore`. */
export const BEHAVIORAL_RUBRIC_TOPIC = "behavioral-rubrics";

const MAX_FIELD_CHARS = 800;
const MAX_TITLE_CHARS = 160;
const MAX_TARGET_CHARS = 200;
const MIN_CONTENT_CHARS = 4;

/** Conservative pattern guard so rubrics never persist credentials/tokens. */
const SECRET_PATTERN =
  /(?:\b(?:sk-[a-z0-9_-]{16,}|ghp_[a-z0-9]{20,}|github_pat_[a-z0-9_]{20,}|npm_[a-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16})\b|-----BEGIN [A-Z ]+ PRIVATE KEY-----|Bearer\s+[A-Za-z0-9._-]{20,})/i;

export type RubricRequiredField =
  | "goal"
  | "applies-when"
  | "boundary"
  | "evidence";

export type RubricProposalField =
  | "structural"
  | "guidance"
  | "selected"
  | "rationale";

export type RubricAdoptionChoice = "structural" | "guidance" | "both";

export interface RubricFixCandidate {
  readonly proposal: string;
  readonly target?: string;
}

export interface RubricFixProposal {
  readonly structural: RubricFixCandidate;
  readonly guidance: RubricFixCandidate;
  readonly selected: RubricAdoptionChoice;
  readonly rationale: string;
}

export interface BehavioralRubricRecord {
  readonly id: string;
  readonly title: string;
  readonly recordedAt: string;
  readonly goal: string;
  readonly appliesWhen: string;
  readonly boundary: string;
  readonly evidence: string;
  readonly fixProposal: RubricFixProposal;
  readonly status: "complete";
}

export type BehavioralRubricValidationResult =
  | {
      ok: true;
      complete: true;
      rubric: BehavioralRubricRecord;
    }
  | {
      ok: false;
      complete: false;
      code:
        | "invalid_rubric_shape"
        | "incomplete_rubric"
        | "incomplete_fix_proposal"
        | "duplicate_candidates"
        | "secret_detected";
      missingFields: RubricRequiredField[];
      missingProposalFields: RubricProposalField[];
      errors: string[];
    };

export interface ParsedBehavioralRubric {
  readonly heading: string;
  readonly id?: string;
  readonly title: string;
  readonly recordedAt?: string;
  readonly goal?: string;
  readonly appliesWhen?: string;
  readonly boundary?: string;
  readonly evidence?: string;
  readonly structural?: string;
  readonly guidance?: string;
  readonly selected?: RubricAdoptionChoice;
  readonly rationale?: string;
  readonly status: "complete" | "incomplete";
  readonly missingFields: RubricRequiredField[];
  readonly missingProposalFields: RubricProposalField[];
  readonly errors: string[];
}

export const RubricCandidateToolSchema = z
  .object({
    proposal: z.string().max(MAX_FIELD_CHARS).optional(),
    target: z.string().max(MAX_TARGET_CHARS).optional(),
  })
  .strict();

export const RubricFixProposalToolSchema = z
  .object({
    structural: z.union([z.string().max(MAX_FIELD_CHARS), RubricCandidateToolSchema]).optional(),
    guidance: z.union([z.string().max(MAX_FIELD_CHARS), RubricCandidateToolSchema]).optional(),
    selected: z.enum(["structural", "guidance", "both"]).optional(),
    rationale: z.string().max(MAX_FIELD_CHARS).optional(),
  })
  .strict();

/**
 * Tool-facing schema for `write_memory({ rubric })`. Fields are validated
 * explicitly by `validateBehavioralRubric` so missing rubric/proposal fields
 * produce deterministic structured rejection diagnostics rather than silent
 * omission.
 */
export const BehavioralRubricToolSchema = z
  .object({
    id: z.string().max(64).optional(),
    title: z.string().max(MAX_TITLE_CHARS).optional(),
    goal: z.string().max(MAX_FIELD_CHARS).optional(),
    applies_when: z.string().max(MAX_FIELD_CHARS).optional(),
    "applies-when": z.string().max(MAX_FIELD_CHARS).optional(),
    boundary: z.string().max(MAX_FIELD_CHARS).optional(),
    evidence: z.string().max(MAX_FIELD_CHARS).optional(),
    fix_proposal: RubricFixProposalToolSchema.optional(),
  })
  .strict();

export type BehavioralRubricToolInput = z.infer<typeof BehavioralRubricToolSchema>;

const INVISIBLE_CHARS_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const PLACEHOLDER_ONLY_RE =
  /^(?:n\/?a|none|null|nil|tbd|todo|fixme|pending|unknown|empty|test|same|なし|特になし|未定|不明|未記入|割愛|省略|[-_=.*~?・ー－]+)\.?$/i;

function cleanSingleLine(raw: unknown, maxChars: number): string {
  if (typeof raw !== "string") return "";
  const normalized = raw
    .replace(INVISIBLE_CHARS_RE, "")
    .replace(/\r\n?/g, " ")
    .replace(/\n/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const chars = [...normalized];
  return chars.length > maxChars ? chars.slice(0, maxChars).join("").trim() : normalized;
}

function normalizeCandidate(
  raw: unknown,
): { proposal: string; target?: string } | null {
  if (typeof raw === "string") {
    const proposal = cleanSingleLine(raw, MAX_FIELD_CHARS);
    return proposal ? { proposal } : null;
  }
  if (raw !== null && typeof raw === "object" && !Array.isArray(raw)) {
    const rec = raw as Record<string, unknown>;
    const proposal = cleanSingleLine(rec.proposal, MAX_FIELD_CHARS);
    const target = cleanSingleLine(rec.target, MAX_TARGET_CHARS);
    if (!proposal) return null;
    return target ? { proposal, target } : { proposal };
  }
  return null;
}

function stripTargetSuffix(text: string): string {
  return text.replace(/\s*\(target:\s*[^)]+\)\s*$/i, "").trim();
}

function normalizeComparisonText(text: string): string {
  return stripTargetSuffix(text)
    .replace(INVISIBLE_CHARS_RE, "")
    .toLowerCase()
    .replace(/[.,!?;:'"`()[\]{}。、！？「」『』（）]/g, "")
    .replace(/\s+/g, " ")
    .trim();
}

function sanitizeRubricId(raw: unknown, seed: string): string {
  if (typeof raw === "string") {
    const cleaned = raw
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 48);
    if (cleaned) return cleaned;
  }
  const hash = crypto.createHash("sha256").update(seed).digest("hex").slice(0, 8);
  return `rubric-${hash}`;
}

function isSubstantive(text: string): boolean {
  const cleaned = text.replace(INVISIBLE_CHARS_RE, "").trim();
  if ([...cleaned].length < MIN_CONTENT_CHARS) return false;
  if (PLACEHOLDER_ONLY_RE.test(cleaned)) return false;
  // Require at least 2 letter/number/CJK characters (reject pure punctuation runs like "----" or "....")
  const alnumCount = (cleaned.match(/[\p{L}\p{N}]/gu) ?? []).length;
  return alnumCount >= 2;
}

/**
 * Strictly validates a Behavioral Rubric + dual-candidate (structural/guidance)
 * fix proposal. Fail-closed: any missing mandatory rubric field (`goal`,
 * `applies-when`, `boundary`, `evidence`), any missing candidate (`structural`
 * or `guidance`), missing adoption choice/rationale, duplicate candidates, or
 * secret-like content is rejected as incomplete.
 */
export function validateBehavioralRubric(
  input: unknown,
): BehavioralRubricValidationResult {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    return {
      ok: false,
      complete: false,
      code: "invalid_rubric_shape",
      missingFields: ["goal", "applies-when", "boundary", "evidence"],
      missingProposalFields: ["structural", "guidance", "selected", "rationale"],
      errors: ["rubric payload must be a JSON object"],
    };
  }

  const obj = input as Record<string, unknown>;
  const goal = cleanSingleLine(obj.goal, MAX_FIELD_CHARS);
  const appliesWhen = cleanSingleLine(
    obj["applies-when"] ?? obj.applies_when ?? obj.appliesWhen,
    MAX_FIELD_CHARS,
  );
  const boundary = cleanSingleLine(obj.boundary, MAX_FIELD_CHARS);
  const evidence = cleanSingleLine(obj.evidence, MAX_FIELD_CHARS);

  const missingFields: RubricRequiredField[] = [];
  const errors: string[] = [];

  if (!isSubstantive(goal)) {
    missingFields.push("goal");
    errors.push("missing or too-short required rubric field: goal (望ましい行動)");
  }
  if (!isSubstantive(appliesWhen)) {
    missingFields.push("applies-when");
    errors.push("missing or too-short required rubric field: applies-when (適用条件)");
  }
  if (!isSubstantive(boundary)) {
    missingFields.push("boundary");
    errors.push("missing or too-short required rubric field: boundary (境界・やらないこと)");
  }
  if (!isSubstantive(evidence)) {
    missingFields.push("evidence");
    errors.push("missing or too-short required rubric field: evidence (根拠・失敗軌跡/実測)");
  }

  const rawProposal =
    obj.fix_proposal !== undefined
      ? obj.fix_proposal
      : obj.fixProposal !== undefined
        ? obj.fixProposal
        : undefined;
  const proposalObj =
    rawProposal !== null && typeof rawProposal === "object" && !Array.isArray(rawProposal)
      ? (rawProposal as Record<string, unknown>)
      : null;

  const structural = proposalObj ? normalizeCandidate(proposalObj.structural) : null;
  const guidance = proposalObj ? normalizeCandidate(proposalObj.guidance) : null;
  const rawSelected = proposalObj?.selected;
  const selected: RubricAdoptionChoice | null =
    rawSelected === "structural" ||
    rawSelected === "guidance" ||
    rawSelected === "both"
      ? rawSelected
      : null;
  const rationale = proposalObj
    ? cleanSingleLine(proposalObj.rationale, MAX_FIELD_CHARS)
    : "";

  const missingProposalFields: RubricProposalField[] = [];
  if (!structural || !isSubstantive(structural.proposal)) {
    missingProposalFields.push("structural");
    errors.push("missing structural fix candidate (保証側: ツール/middleware/検証)");
  }
  if (!guidance || !isSubstantive(guidance.proposal)) {
    missingProposalFields.push("guidance");
    errors.push("missing guidance fix candidate (提案側: プロンプト/メモリ/手順)");
  }
  if (!selected) {
    missingProposalFields.push("selected");
    errors.push("missing adoption choice: fix_proposal.selected (structural | guidance | both)");
  }
  if (!isSubstantive(rationale)) {
    missingProposalFields.push("rationale");
    errors.push("missing adoption rationale: fix_proposal.rationale (採用根拠)");
  }

  if (missingFields.length > 0) {
    return {
      ok: false,
      complete: false,
      code: "incomplete_rubric",
      missingFields,
      missingProposalFields,
      errors,
    };
  }

  if (missingProposalFields.length > 0 || !structural || !guidance || !selected) {
    return {
      ok: false,
      complete: false,
      code: "incomplete_fix_proposal",
      missingFields,
      missingProposalFields,
      errors,
    };
  }

  if (
    normalizeComparisonText(structural.proposal) ===
    normalizeComparisonText(guidance.proposal)
  ) {
    return {
      ok: false,
      complete: false,
      code: "duplicate_candidates",
      missingFields: [],
      missingProposalFields: [],
      errors: [
        "structural and guidance candidates must be distinct proposals (cannot duplicate the same text into both slots)",
      ],
    };
  }

  const title =
    cleanSingleLine(obj.title, MAX_TITLE_CHARS) ||
    [...goal].slice(0, 64).join("");

  const rawId = typeof obj.id === "string" ? obj.id : "";
  const id = sanitizeRubricId(obj.id, `${title}|${goal}|${appliesWhen}`);

  const secretCheckValues = [
    rawId,
    id,
    title,
    goal,
    appliesWhen,
    boundary,
    evidence,
    structural.proposal,
    structural.target ?? "",
    guidance.proposal,
    guidance.target ?? "",
    rationale,
  ];
  if (secretCheckValues.some((v) => SECRET_PATTERN.test(v))) {
    return {
      ok: false,
      complete: false,
      code: "secret_detected",
      missingFields: [],
      missingProposalFields: [],
      errors: ["rubric fields must not contain API keys, tokens, or private keys"],
    };
  }

  const recordedAt = new Date().toISOString().slice(0, 10);

  return {
    ok: true,
    complete: true,
    rubric: {
      id,
      title,
      recordedAt,
      goal,
      appliesWhen,
      boundary,
      evidence,
      fixProposal: {
        structural,
        guidance,
        selected,
        rationale,
      },
      status: "complete",
    },
  };
}

/**
 * Formats a validated Behavioral Rubric into a canonical, searchable Markdown
 * section body (heading is managed by `ProjectMemoryStore` section or returned
 * directly for section writes).
 */
export function formatBehavioralRubricHeading(rubric: BehavioralRubricRecord): string {
  return `[${rubric.id}] ${rubric.title} (${rubric.recordedAt})`;
}

export function formatBehavioralRubricBody(rubric: BehavioralRubricRecord): string {
  const structLine = rubric.fixProposal.structural.target
    ? `${rubric.fixProposal.structural.proposal} (target: ${rubric.fixProposal.structural.target})`
    : rubric.fixProposal.structural.proposal;
  const guidLine = rubric.fixProposal.guidance.target
    ? `${rubric.fixProposal.guidance.proposal} (target: ${rubric.fixProposal.guidance.target})`
    : rubric.fixProposal.guidance.proposal;

  return [
    `- **goal**: ${rubric.goal}`,
    `- **applies-when**: ${rubric.appliesWhen}`,
    `- **boundary**: ${rubric.boundary}`,
    `- **evidence**: ${rubric.evidence}`,
    `- **fix-structural**: ${structLine}`,
    `- **fix-guidance**: ${guidLine}`,
    `- **decision**: selected=${rubric.fixProposal.selected} | rationale=${rubric.fixProposal.rationale}`,
    `- **status**: complete`,
  ].join("\n");
}

export function formatBehavioralRubricMarkdown(rubric: BehavioralRubricRecord): string {
  return `## ${formatBehavioralRubricHeading(rubric)}\n${formatBehavioralRubricBody(rubric)}`;
}

function updateFence(
  line: string,
  fence: { char: string; length: number } | null,
): { char: string; length: number } | null {
  const m = /^\s{0,3}(`{3,}|~{3,})(.*)$/.exec(line);
  if (!m) return fence;
  const run = m[1]!;
  const ch = run[0]!;
  const rest = m[2] ?? "";
  if (!fence) {
    if (ch === "`" && rest.includes("`")) return null;
    return { char: ch, length: run.length };
  }
  if (ch === fence.char && run.length >= fence.length && rest.trim() === "") {
    return null;
  }
  return fence;
}

function parseSectionFields(
  heading: string,
  bodyLines: readonly string[],
): ParsedBehavioralRubric {
  const idMatch = /^\[([a-z0-9_-]+)\]\s*(.+?)(?:\s*\((\d{4}-\d{2}-\d{2})\))?$/i.exec(
    heading.trim(),
  );
  const id = idMatch?.[1];
  const title = (idMatch?.[2] ?? heading).trim();
  const recordedAt = idMatch?.[3];

  const fields = new Map<string, string>();
  const duplicateKeys: string[] = [];
  let fence: { char: string; length: number } | null = null;
  for (const rawLine of bodyLines) {
    const nextFence = updateFence(rawLine, fence);
    if (nextFence !== fence) {
      fence = nextFence;
      continue;
    }
    if (fence) continue;
    const m = /^\s*[-*]\s*(?:\*\*)?([a-zA-Z_-]+)(?:\*\*)?\s*:\s*(.*)$/.exec(rawLine);
    if (!m?.[1]) continue;
    const key = m[1].toLowerCase().replace(/_/g, "-");
    const val = (m[2] ?? "").trim();
    if (fields.has(key)) {
      duplicateKeys.push(key);
      continue;
    }
    if (val) fields.set(key, val);
  }

  const goal = fields.get("goal");
  const appliesWhen = fields.get("applies-when");
  const boundary = fields.get("boundary");
  const evidence = fields.get("evidence");
  const structural = fields.get("fix-structural") ?? fields.get("structural");
  const guidance = fields.get("fix-guidance") ?? fields.get("guidance");

  let selected: RubricAdoptionChoice | undefined;
  let rationale: string | undefined;
  const decisionRaw = fields.get("decision");
  if (decisionRaw) {
    for (const part of decisionRaw.split("|")) {
      const seg = part.trim();
      const selMatch = /^selected\s*=\s*(structural|guidance|both)\b/i.exec(seg);
      if (selMatch?.[1]) {
        selected = selMatch[1].toLowerCase() as RubricAdoptionChoice;
        continue;
      }
      const ratMatch = /^rationale\s*=\s*(.+)$/i.exec(seg);
      if (ratMatch?.[1]?.trim()) {
        rationale = ratMatch[1].trim();
      }
    }
  }
  if (!selected) {
    const s = fields.get("selected")?.toLowerCase();
    if (s === "structural" || s === "guidance" || s === "both") {
      selected = s;
    }
  }
  if (!rationale) {
    rationale = fields.get("rationale");
  }

  const missingFields: RubricRequiredField[] = [];
  const missingProposalFields: RubricProposalField[] = [];
  const errors: string[] = [];

  for (const dupKey of duplicateKeys) {
    errors.push(`duplicate field in section: ${dupKey}`);
  }

  if (!goal || !isSubstantive(goal)) {
    missingFields.push("goal");
    errors.push("missing goal");
  }
  if (!appliesWhen || !isSubstantive(appliesWhen)) {
    missingFields.push("applies-when");
    errors.push("missing applies-when");
  }
  if (!boundary || !isSubstantive(boundary)) {
    missingFields.push("boundary");
    errors.push("missing boundary");
  }
  if (!evidence || !isSubstantive(evidence)) {
    missingFields.push("evidence");
    errors.push("missing evidence");
  }
  if (!structural || !isSubstantive(stripTargetSuffix(structural))) {
    missingProposalFields.push("structural");
    errors.push("missing fix-structural");
  }
  if (!guidance || !isSubstantive(stripTargetSuffix(guidance))) {
    missingProposalFields.push("guidance");
    errors.push("missing fix-guidance");
  }
  if (!selected) {
    missingProposalFields.push("selected");
    errors.push("missing decision selected");
  }
  if (!rationale || !isSubstantive(rationale)) {
    missingProposalFields.push("rationale");
    errors.push("missing decision rationale");
  }

  if (
    structural &&
    guidance &&
    normalizeComparisonText(structural) === normalizeComparisonText(guidance)
  ) {
    errors.push("structural and guidance candidates are identical");
  }

  const secretHit = [
    heading,
    goal ?? "",
    appliesWhen ?? "",
    boundary ?? "",
    evidence ?? "",
    structural ?? "",
    guidance ?? "",
    rationale ?? "",
  ].some((v) => SECRET_PATTERN.test(v));
  if (secretHit) {
    errors.push("secret-like token detected");
  }

  const complete =
    missingFields.length === 0 &&
    missingProposalFields.length === 0 &&
    errors.length === 0;

  return {
    heading,
    ...(id ? { id } : {}),
    title,
    ...(recordedAt ? { recordedAt } : {}),
    ...(goal ? { goal } : {}),
    ...(appliesWhen ? { appliesWhen } : {}),
    ...(boundary ? { boundary } : {}),
    ...(evidence ? { evidence } : {}),
    ...(structural ? { structural } : {}),
    ...(guidance ? { guidance } : {}),
    ...(selected ? { selected } : {}),
    ...(rationale ? { rationale } : {}),
    status: complete ? "complete" : "incomplete",
    missingFields,
    missingProposalFields,
    errors,
  };
}

/**
 * Parses a Behavioral Rubrics markdown document (fence-aware) and classifies
 * each section strictly as `complete` or `incomplete`.
 */
export function parseBehavioralRubricsMarkdown(
  markdown: string,
  defaultHeading?: string,
): ParsedBehavioralRubric[] {
  const trimmed = markdown.trim();
  if (!trimmed) return [];
  const lines = trimmed.replace(/\r\n?/g, "\n").split("\n");

  const sections: Array<{ heading: string; lines: string[] }> = [];
  let current: { heading: string; lines: string[] } | null = null;
  let fence: { char: string; length: number } | null = null;

  for (const line of lines) {
    const nextFence = updateFence(line, fence);
    if (nextFence !== fence) {
      fence = nextFence;
      if (current) current.lines.push(line);
      continue;
    }
    if (!fence && /^#{1,6}\s+\S/.test(line.trim())) {
      const heading = line.trim().replace(/^#+\s*/, "").replace(/\s+#+\s*$/, "");
      current = { heading, lines: [] };
      sections.push(current);
      continue;
    }
    if (!current) {
      current = { heading: defaultHeading?.trim() || "(untitled)", lines: [] };
      sections.push(current);
    }
    current.lines.push(line);
  }

  return sections.map((sec) => parseSectionFields(sec.heading, sec.lines));
}

/**
 * Validates raw markdown being written directly into the `behavioral-rubrics`
 * memory topic so models cannot bypass structured rubric validation via raw
 * text writes.
 */
export function validateRawRubricMarkdown(
  markdown: string,
  sectionHeading?: string,
):
  | { ok: true; rubrics: ParsedBehavioralRubric[] }
  | { ok: false; rubrics: ParsedBehavioralRubric[]; error: string } {
  const parsed = parseBehavioralRubricsMarkdown(markdown, sectionHeading);
  if (parsed.length === 0) {
    return {
      ok: false,
      rubrics: [],
      error:
        "ERROR: behavioral-rubrics entry is empty; provide all 4 required fields (goal, applies-when, boundary, evidence) and both fix candidates (fix-structural, fix-guidance) with decision rationale.",
    };
  }
  const incomplete = parsed.filter((r) => r.status !== "complete");
  if (incomplete.length > 0) {
    const details = incomplete
      .map(
        (r) =>
          `"${r.heading}": ${r.errors.join(", ")}`,
      )
      .join("; ");
    return {
      ok: false,
      rubrics: parsed,
      error: `ERROR: incomplete behavioral rubric rejected (${details}). Required: goal, applies-when, boundary, evidence + both fix-structural and fix-guidance + decision(selected & rationale).`,
    };
  }
  return { ok: true, rubrics: parsed };
}

/**
 * Builds a structured `LogEntry` payload (`type: "behavioral_rubric"`) for
 * `JsonlLogger` persistence.
 */
export interface BehavioralRubricLogPayload {
  type: "behavioral_rubric";
  timestamp: string;
  turn?: number;
  id: string;
  title: string;
  scope: MemoryScope;
  topic: string;
  goal: string;
  appliesWhen: string;
  boundary: string;
  evidence: string;
  structural: string;
  guidance: string;
  selected: RubricAdoptionChoice;
  rationale: string;
  complete: true;
}

export function buildBehavioralRubricLogEntry(
  rubric: BehavioralRubricRecord,
  meta: { scope: MemoryScope; topic: string; turn?: number },
): BehavioralRubricLogPayload {
  return {
    type: "behavioral_rubric",
    timestamp: new Date().toISOString(),
    ...(meta.turn !== undefined ? { turn: meta.turn } : {}),
    id: rubric.id,
    title: rubric.title,
    scope: meta.scope,
    topic: meta.topic,
    goal: rubric.goal,
    appliesWhen: rubric.appliesWhen,
    boundary: rubric.boundary,
    evidence: rubric.evidence,
    structural: rubric.fixProposal.structural.proposal,
    guidance: rubric.fixProposal.guidance.proposal,
    selected: rubric.fixProposal.selected,
    rationale: rubric.fixProposal.rationale,
    complete: true,
  };
}
