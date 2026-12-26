import { describe, expect, it } from "vitest";
import { CircuitBreaker } from "../src/core/circuit-breaker.js";
import { isConclusiveAnswer, isEmptyTurn } from "../src/core/turn-recovery.js";

describe("CircuitBreaker read-interleaved & per-target loop protection", () => {
  it("trips when read_file interleaves identical failing edit_file calls", () => {
    const breaker = new CircuitBreaker(3);
    const editArgs = { path: "src/app.ts", search: "old", replace: "new" };

    expect(breaker.recordError("edit_file", editArgs).tripped).toBe(false);
    breaker.recordSuccess("read_file", { path: "src/app.ts" });
    expect(breaker.getState().count).toBe(1);

    expect(breaker.recordError("edit_file", editArgs).tripped).toBe(false);
    breaker.recordSuccess("grep_search", { pattern: "old" });
    expect(breaker.getState().count).toBe(2);

    const third = breaker.recordError("edit_file", editArgs);
    expect(third.tripped).toBe(true);
    expect(third.count).toBe(3);
  });

  it("trips when repeated edits fail on the same file with drifting search/line args", () => {
    const breaker = new CircuitBreaker(3);

    expect(
      breaker.recordError("edit_file", {
        path: "./src/app.ts",
        search: "v1",
        replace: "x",
      }).tripped,
    ).toBe(false);
    breaker.recordSuccess("read_file", { path: "src/app.ts" });

    expect(
      breaker.recordError("edit_range", {
        path: "src/app.ts",
        start_line: 10,
        end_line: 12,
        new_content: "x",
      }).tripped,
    ).toBe(false);
    breaker.recordSuccess("update_scratchpad", { content: "retrying" });

    const third = breaker.recordError("apply_patch", {
      patch: "*** Begin Patch\n*** Update File: src\\app.ts\n@@\n-a\n+b\n*** End Patch",
    });
    expect(third.tripped).toBe(true);
    expect(third.count).toBe(3);
    expect(third.key).toBe("edit_target::src/app.ts");
  });

  it("trips when read_file interleaves identical failing bash commands", () => {
    const breaker = new CircuitBreaker(3);
    const bashArgs = { command: "npm test" };

    expect(breaker.recordError("bash", bashArgs).tripped).toBe(false);
    breaker.recordSuccess("read_file", { path: "src/app.ts" });
    expect(breaker.recordError("bash", bashArgs).tripped).toBe(false);
    breaker.recordSuccess("read_file", { path: "tests/app.test.ts" });

    const third = breaker.recordError("bash", bashArgs);
    expect(third.tripped).toBe(true);
    expect(third.count).toBe(3);
  });

  it("resets both exact and target streaks on real workspace progress", () => {
    const breaker = new CircuitBreaker(3);

    breaker.recordError("edit_file", { path: "src/app.ts", search: "a", replace: "b" });
    breaker.recordError("edit_file", { path: "src/app.ts", search: "c", replace: "d" });
    expect(breaker.getState().count).toBe(2);

    breaker.recordSuccess("edit_file", { path: "src/app.ts", search: "real", replace: "fixed" });
    expect(breaker.getState()).toEqual({ tripped: false, count: 0, key: null });

    // Two fresh failures after a successful edit must not trip.
    expect(
      breaker.recordError("edit_file", { path: "src/app.ts", search: "e", replace: "f" }).tripped,
    ).toBe(false);
    expect(
      breaker.recordError("edit_file", { path: "src/app.ts", search: "g", replace: "h" }).tripped,
    ).toBe(false);
  });

  it("still clears a read-only failure streak when a read-only call succeeds", () => {
    const breaker = new CircuitBreaker(3);

    breaker.recordError("read_file", { path: "missing.ts" });
    breaker.recordError("read_file", { path: "missing.ts" });
    expect(breaker.getState().count).toBe(2);

    breaker.recordSuccess("read_file", { path: "exists.ts" });
    expect(breaker.getState()).toEqual({ tripped: false, count: 0, key: null });
  });
});

describe("turn-recovery long pending-work guard", () => {
  it("flags >=120-char Japanese mid-task updates ending in pending-work statements", () => {
    const midTaskUpdate =
      "対象ファイル src/auth.ts と src/session.ts のトークン検証処理およびセッション有効期限の更新ロジックを一通り確認しました。エラーの根本原因となる有効期限チェックと署名検証の不整合箇所を特定できました。まだ修正が残っています。";
    expect(midTaskUpdate.length).toBeGreaterThanOrEqual(120);
    expect(isConclusiveAnswer(midTaskUpdate)).toBe(false);
    expect(isEmptyTurn(midTaskUpdate, 0, true)).toBe(true);

    const headingUpdate =
      "## 中間状況\nファイルを確認しました。\n- この修正には追加のテストが必要です。";
    expect(isConclusiveAnswer(headingUpdate)).toBe(false);
    expect(isEmptyTurn(headingUpdate, 0, true)).toBe(true);
  });

  it("flags >=120-char English mid-task updates ending with 'still need to ...'", () => {
    const enUpdate =
      "I inspected src/auth.ts and located the session expiry bug that causes valid tokens to fail validation. I still need to apply the fix and run the test suite.";
    expect(enUpdate.length).toBeGreaterThanOrEqual(120);
    expect(isConclusiveAnswer(enUpdate)).toBe(false);
    expect(isEmptyTurn(enUpdate, 0, true)).toBe(true);
  });

  it("does not misclassify completed reports, negated statements, or no-tool advice", () => {
    const doneReport =
      "対象ファイル src/auth.ts のトークン検証処理を修正し、既存のテストスイートを実行して全件パスすることを確認しました。追加のテストは必要ありません。";
    expect(isConclusiveAnswer(doneReport)).toBe(true);
    expect(isEmptyTurn(doneReport, 0, true)).toBe(false);

    const negatedEn =
      "I verified all authentication paths and confirmed every check passed across the full test suite without regressions. We do not still need to run extra checks.";
    expect(isConclusiveAnswer(negatedEn)).toBe(true);
    expect(isEmptyTurn(negatedEn, 0, true)).toBe(false);

    // Without prior tool work, a punctuated Japanese recommendation is a valid answer.
    expect(isEmptyTurn("この修正には追加のテストが必要です。", 0, false)).toBe(false);
  });
});
