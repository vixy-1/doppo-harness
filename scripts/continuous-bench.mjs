#!/usr/bin/env node
/**
 * Two-tier continuous benchmark & self-regression task CLI for doppo-harness.
 *
 * Examples:
 *   node scripts/continuous-bench.mjs --generate-selfreg 58120c9
 *   node scripts/continuous-bench.mjs --compare before.json --after after.json
 *   node scripts/continuous-bench.mjs --preview --suite canary --instances 15 --max-turns 20 --max-tokens 120000
 */
import fs from "node:fs";
import path from "node:path";
import {
  buildBudgetPreview,
  compareContinuousBenchRuns,
  ContinuousBenchReportSchema,
  formatContinuousComparisonMarkdown,
} from "../dist/eval/continuous-bench.js";
import { generateSelfRegressionTask } from "../dist/eval/self-regression.js";

function parseArgs(argv) {
  const opts = {
    generateSelfreg: undefined,
    testFiles: [],
    preview: false,
    suite: "canary",
    instances: 15,
    maxTurns: 20,
    maxTokens: 120_000,
    compare: undefined,
    after: undefined,
    out: undefined,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    if (flag === "--preview") {
      opts.preview = true;
      continue;
    }
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      throw new Error(`missing value for ${flag}`);
    }
    if (flag === "--generate-selfreg") {
      opts.generateSelfreg = val;
      i += 1;
    } else if (flag === "--test-file") {
      opts.testFiles.push(val);
      i += 1;
    } else if (flag === "--suite") {
      opts.suite = val;
      i += 1;
    } else if (flag === "--instances") {
      opts.instances = Number(val);
      i += 1;
    } else if (flag === "--max-turns") {
      opts.maxTurns = Number(val);
      i += 1;
    } else if (flag === "--max-tokens") {
      opts.maxTokens = Number(val);
      i += 1;
    } else if (flag === "--compare") {
      opts.compare = val;
      i += 1;
    } else if (flag === "--after") {
      opts.after = val;
      i += 1;
    } else if (flag === "--out") {
      opts.out = val;
      i += 1;
    } else {
      throw new Error(`unknown option: ${flag}`);
    }
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.preview) {
    const preview = buildBudgetPreview({
      instanceCount: opts.instances,
      maxTurnsPerInstance: opts.maxTurns,
      maxTokensPerInstance: opts.maxTokens,
    });
    console.log(`[suite=${opts.suite}] Budget preview: ${preview.formatted}`);
    return;
  }

  if (opts.generateSelfreg) {
    const res = await generateSelfRegressionTask({
      repoDir: process.cwd(),
      commitSha: opts.generateSelfreg,
      ...(opts.testFiles.length > 0 ? { testFiles: opts.testFiles } : {}),
    });
    if (!res.ok) {
      console.error(`Rejected commit ${opts.generateSelfreg}: [${res.code}] ${res.reason}`);
      process.exit(1);
    }
    if (opts.out) {
      fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
      fs.writeFileSync(opts.out, `${JSON.stringify(res.task, null, 2)}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
    }
    console.log(
      `Generated self-regression task ${res.task.id} (preExit=${res.task.preRevertExitCode}, postExit=${res.task.postRevertExitCode}, specHash=${res.task.frozenVerification.specHash.slice(0, 12)})`,
    );
    return;
  }

  if (opts.compare && opts.after) {
    const before = ContinuousBenchReportSchema.parse(
      JSON.parse(fs.readFileSync(opts.compare, "utf8")),
    );
    const after = ContinuousBenchReportSchema.parse(
      JSON.parse(fs.readFileSync(opts.after, "utf8")),
    );
    const cmp = compareContinuousBenchRuns(before, after);
    console.log(formatContinuousComparisonMarkdown(cmp));
    if (cmp.regressions.length > 0 || cmp.passedToBudgetExceeded.length > 0) {
      process.exit(1);
    }
    return;
  }

  console.log(
    "Usage: --preview | --generate-selfreg <commitSha> | --compare <before.json> --after <after.json>",
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
