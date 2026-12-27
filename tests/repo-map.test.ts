import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { Session } from "../src/core/session.js";
import {
  createAuditorRegistry,
  createDefaultRegistry,
  createFindSymbolTool,
  createOutlineFileTool,
  createReadOnlyRegistry,
  createReferencesOfTool,
  type ToolContext,
} from "../src/tools/index.js";
import { createRepoOverviewTool } from "../src/tools/repo-overview.js";
import { RepoSymbolIndex } from "../src/tools/repo-map.js";
import type { GateDecisionRecord } from "../src/tools/safety/pre-tool-gate.js";

const tempDirs: string[] = [];

function makeTempRepo(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "doppo-repo-map-test-"));
  tempDirs.push(dir);
  return dir;
}

function makeCtx(
  rootDir: string,
  events?: GateDecisionRecord[],
): ToolContext {
  return {
    rootDir,
    session: new Session(),
    abortSignal: new AbortController().signal,
    ...(events ? { onGateDecision: (ev) => events.push(ev) } : {}),
  };
}

function writeFile(rootDir: string, rel: string, content: string): void {
  const abs = path.join(rootDir, rel);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, "utf8");
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Theme 4: TS/JS Repo Map & 3 symbol tools", () => {
  it("ranks files by incoming references, boosts focus neighbors, respects 1024-2048 token budget, and invalidates cache on edit", () => {
    const root = makeTempRepo();

    writeFile(
      root,
      "src/core/shared.ts",
      [
        "export interface SharedConfig { readonly retries: number; }",
        "export function computeDigest(input: string): string {",
        "  const secretBodyLine = 'BODY_MUST_NOT_LEAK_IN_MAP';",
        "  return input + secretBodyLine;",
        "}",
        "export class DigestEngine {",
        "  run(v: string): string { return computeDigest(v); }",
        "}",
      ].join("\n"),
    );
    writeFile(
      root,
      "src/a.ts",
      `import { computeDigest } from "./core/shared.js";\nexport function runA(): string { return computeDigest("a"); }\n`,
    );
    writeFile(
      root,
      "src/b.ts",
      `import { computeDigest } from "./core/shared.js";\nexport function runB(): string { return computeDigest("b"); }\n`,
    );
    writeFile(
      root,
      "src/c.ts",
      `import { computeDigest } from "./core/shared.js";\nexport function runC(): string { return computeDigest("c"); }\n`,
    );
    writeFile(
      root,
      "src/leaf-helper.ts",
      `export function leafUtil(x: number): number { return x * 2; }\n`,
    );
    writeFile(
      root,
      "src/feature.ts",
      `import { leafUtil } from "./leaf-helper.js";\nexport function featureEntry(): number { return leafUtil(21); }\n`,
    );

    const index = new RepoSymbolIndex(root);
    const map1 = index.buildRankedRepoMap({ tokenBudget: 1_536 });
    expect(map1.entries.length).toBeGreaterThanOrEqual(6);
    // `src/core/shared.ts` has 3 incoming refs -> ranked #1 without focus
    expect(map1.entries[0]?.relPath).toBe("src/core/shared.ts");
    expect(map1.entries[0]?.incomingRefs).toBe(3);
    expect(map1.text).not.toContain("BODY_MUST_NOT_LEAK_IN_MAP");
    expect(map1.tokens).toBeLessThanOrEqual(1_536);

    const statsAfterFirst = index.getCacheStats();
    expect(statsAfterFirst.misses).toBe(6);
    expect(statsAfterFirst.hits).toBe(0);

    // Second pass with unchanged files -> 100% cache hits
    const map2 = index.buildRankedRepoMap({
      focusFiles: ["src/feature.ts"],
      tokenBudget: 1_536,
    });
    const statsAfterSecond = index.getCacheStats();
    expect(statsAfterSecond.hits).toBe(6);
    expect(statsAfterSecond.misses).toBe(6);
    // Focus file and its neighbor (`src/leaf-helper.ts`) are boosted above unrelated files
    expect(map2.entries[0]?.relPath).toBe("src/feature.ts");
    expect(map2.text).toContain("src/feature.ts (refs:0 [focus])");
    expect(map2.text).toContain("src/leaf-helper.ts (refs:1 [neighbor])");

    // Edit one file -> only that file re-parses (cache invalidated by mtime+sha256)
    writeFile(
      root,
      "src/leaf-helper.ts",
      `export function leafUtil(x: number): number { return x * 3; }\nexport function extraLeaf(): void {}\n`,
    );
    const map3 = index.buildRankedRepoMap({ tokenBudget: 1_536 });
    const statsAfterEdit = index.getCacheStats();
    expect(statsAfterEdit.misses).toBe(7);
    expect(statsAfterEdit.hits).toBe(11);
    expect(map3.text).toContain("extraLeaf");

    // Enforce strict token budget ceiling (1,024..2,048) even on large repos
    for (let i = 0; i < 80; i += 1) {
      writeFile(
        root,
        `src/bulk/mod_${String(i).padStart(3, "0")}.ts`,
        [
          `export function bulkAlpha_${i}(a: string, b: number): Promise<boolean> { return Promise.resolve(Boolean(a) && b > 0); }`,
          `export function bulkBeta_${i}(items: readonly string[]): Record<string, number> { return { n: items.length }; }`,
          `export interface BulkSpec_${i} { readonly id: string; readonly enabled: boolean; }`,
        ].join("\n"),
      );
    }
    const capped = index.buildRankedRepoMap({ tokenBudget: 1_024 });
    expect(capped.tokens).toBeLessThanOrEqual(1_024);
    expect(capped.entries.length).toBeGreaterThan(0);
    expect(capped.entries.length).toBeLessThan(86);
  });

  it("exposes find_symbol, references_of, and outline_file returning signatures/coords only (no bodies) and registers them before bash", async () => {
    const root = makeTempRepo();
    writeFile(
      root,
      "src/calc.ts",
      [
        "export type CalcResult = { total: number };",
        "export const CONST_SECRET_INIT: string = 'CONST_VALUE_MUST_NOT_LEAK';",
        "export function calculateSum(a: number, b: number): CalcResult {",
        "  const INTERNAL_MARKER_DO_NOT_SHOW = 9999;",
        "  return { total: a + b + INTERNAL_MARKER_DO_NOT_SHOW * 0 };",
        "}",
      ].join("\n"),
    );
    writeFile(
      root,
      "src/caller.js",
      [
        'import { calculateSum } from "./calc.js";',
        "export function invokeCalc() {",
        "  const res = calculateSum(1, 2);",
        "  return res.total;",
        "}",
      ].join("\n"),
    );

    const ctx = makeCtx(root);
    const findSymbol = createFindSymbolTool();
    const refsOf = createReferencesOfTool();
    const outlineFile = createOutlineFileTool();
    const overview = createRepoOverviewTool();

    const symRes = await findSymbol.execute({ name: "calculateSum" }, ctx);
    expect(symRes.ok).toBe(true);
    expect(symRes.output).toContain("src/calc.ts:3");
    expect(symRes.output).toContain("export function calculateSum(a: number, b: number): CalcResult");
    expect(symRes.output).not.toContain("INTERNAL_MARKER_DO_NOT_SHOW");

    const refRes = await refsOf.execute({ symbol: "calculateSum" }, ctx);
    expect(refRes.ok).toBe(true);
    expect(refRes.output).toContain("src/caller.js:1");
    expect(refRes.output).toContain("src/caller.js:3");
    // Must only return file:line coordinates, never body lines
    expect(refRes.output).not.toContain("const res =");
    expect(refRes.output).not.toContain("INTERNAL_MARKER_DO_NOT_SHOW");

    const outRes = await outlineFile.execute({ path: "src/calc.ts" }, ctx);
    expect(outRes.ok).toBe(true);
    expect(outRes.output).toContain("L1-L1 [export type]");
    expect(outRes.output).toContain("L2-L2 [export const] export const CONST_SECRET_INIT: string");
    expect(outRes.output).not.toContain("CONST_VALUE_MUST_NOT_LEAK");
    expect(outRes.output).toContain("L3-L6 [export function] export function calculateSum");
    expect(outRes.output).not.toContain("INTERNAL_MARKER_DO_NOT_SHOW");

    // Non-TS/JS rejected cleanly by outline_file
    writeFile(root, "README.md", "# Hello\n");
    const nonTs = await outlineFile.execute({ path: "README.md" }, ctx);
    expect(nonTs.ok).toBe(false);
    expect(nonTs.output).toContain("TS/JS");

    // repo_overview integrates ranked Repo Map
    const ovRes = await overview.execute({ focus_files: ["src/calc.ts"], token_budget: 1_200 }, ctx);
    expect(ovRes.ok).toBe(true);
    expect(ovRes.output).toContain("=== Repo Map (TS/JS 参照ランク順");
    expect(ovRes.output).toContain("src/calc.ts (refs:1 [focus])");

    // All 3 tools registered BEFORE bash in default & auditor registries, and present in read-only
    for (const reg of [createDefaultRegistry(), createAuditorRegistry()]) {
      const names = reg.list().map((t) => t.name);
      const bashIdx = names.indexOf("bash");
      expect(bashIdx).toBeGreaterThan(-1);
      for (const toolName of ["find_symbol", "references_of", "outline_file"]) {
        const idx = names.indexOf(toolName);
        expect(idx).toBeGreaterThan(-1);
        expect(idx).toBeLessThan(bashIdx);
      }
    }
    const roNames = createReadOnlyRegistry().list().map((t) => t.name);
    expect(roNames).toContain("find_symbol");
    expect(roNames).toContain("references_of");
    expect(roNames).toContain("outline_file");
  });

  it("enforces Phase 1 read-gate on .env and .doppo across repo_overview and all 3 symbol tools", async () => {
    const root = makeTempRepo();
    writeFile(root, "src/ok.ts", "export const safeValue = 1;\n");
    writeFile(root, ".env", "API_KEY=SUPER_SECRET_TOKEN_XYZ\n");
    writeFile(root, ".doppo/secret.ts", "export const hiddenDoppoSecret = 'DO_NOT_LEAK';\n");

    const events: GateDecisionRecord[] = [];
    const ctx = makeCtx(root, events);

    const findSymbol = createFindSymbolTool();
    const refsOf = createReferencesOfTool();
    const outlineFile = createOutlineFileTool();

    const blockedEnv = await outlineFile.execute({ path: ".env" }, ctx);
    expect(blockedEnv.ok).toBe(false);

    const blockedDoppo = await outlineFile.execute({ path: ".doppo/secret.ts" }, ctx);
    expect(blockedDoppo.ok).toBe(false);

    const blockedFindDir = await findSymbol.execute({ name: "hiddenDoppoSecret", path: ".doppo" }, ctx);
    expect(blockedFindDir.ok).toBe(false);

    const blockedRefDir = await refsOf.execute({ symbol: "hiddenDoppoSecret", path: ".doppo" }, ctx);
    expect(blockedRefDir.ok).toBe(false);

    // Root scan never indexes .doppo
    const rootFind = await findSymbol.execute({ name: "hiddenDoppoSecret" }, ctx);
    expect(rootFind.ok).toBe(true);
    expect(rootFind.output).toContain("no symbol definitions");
    expect(rootFind.output).not.toContain("DO_NOT_LEAK");
    expect(events.some((e) => e.state === "deny")).toBe(true);
  });
});
