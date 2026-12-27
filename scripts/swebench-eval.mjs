#!/usr/bin/env node
/**
 * SWE-bench Verified fixed-subset adapter CLI for doppo-harness.
 *
 * Modes:
 *   --mode gold-smoke  Run 1-instance gold-patch -> git diff -> preds.jsonl -> import check
 *   --mode import      Import external grading report JSON + telemetry & compute flip list
 *   --mode print-cmd   Print external grading command (official harness / sb-cli / modal)
 *
 * Live model / Docker runs use the user's local doppo config and external
 * official grader (no API keys requested or read by this script).
 */
import fs from "node:fs";
import path from "node:path";
import {
  buildExternalGradingCommand,
  compareSweBenchReports,
  importExternalGradingReport,
  loadInstanceTelemetry,
  loadVerifiedSubsetManifest,
  runGoldPatchGradingPathSmoke,
  SweBenchEvaluationReportSchema,
} from "../dist/eval/swebench-adapter.js";

function parseArgs(argv) {
  const opts = {
    mode: "print-cmd",
    subset: path.resolve("benchmarks/swebench-verified-subset.json"),
    backend: "official-harness",
    preds: "preds.jsonl",
    telemetry: "telemetry.jsonl",
    runId: `doppo-${Date.now()}`,
    modelName: "doppo-harness",
    gradeJson: undefined,
    compare: undefined,
    out: undefined,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const flag = argv[i];
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      throw new Error(`missing value for ${flag}`);
    }
    if (flag === "--mode") {
      opts.mode = val;
      i += 1;
    } else if (flag === "--subset") {
      opts.subset = path.resolve(val);
      i += 1;
    } else if (flag === "--backend") {
      opts.backend = val;
      i += 1;
    } else if (flag === "--preds") {
      opts.preds = val;
      i += 1;
    } else if (flag === "--telemetry") {
      opts.telemetry = val;
      i += 1;
    } else if (flag === "--run-id") {
      opts.runId = val;
      i += 1;
    } else if (flag === "--model-name") {
      opts.modelName = val;
      i += 1;
    } else if (flag === "--grade-json") {
      opts.gradeJson = val;
      i += 1;
    } else if (flag === "--compare") {
      opts.compare = val;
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
  const subset = loadVerifiedSubsetManifest(opts.subset);

  if (opts.mode === "print-cmd") {
    const cmd = buildExternalGradingCommand({
      backend: opts.backend,
      dataset: subset.manifest.dataset,
      predsPath: opts.preds,
      runId: opts.runId,
      instanceIds: subset.manifest.instanceIds,
    });
    console.log(
      `# SWE-bench Verified fixed subset (${subset.manifest.instanceIds.length} instances, version=${subset.manifest.version}, subsetHash=${subset.subsetHash})`,
    );
    console.log(`${cmd.command} ${cmd.args.join(" ")}`);
    return;
  }

  if (opts.mode === "gold-smoke") {
    const samplePatch = [
      "diff --git a/calc.py b/calc.py",
      "--- a/calc.py",
      "+++ b/calc.py",
      "@@ -1,2 +1,2 @@",
      " def add(a, b):",
      "-    return a - b",
      "+    return a + b",
      "",
    ].join("\n");
    const res = await runGoldPatchGradingPathSmoke({
      instanceId: subset.manifest.instanceIds[0],
      repo: "example/calc",
      baseFiles: { "calc.py": "def add(a, b):\n    return a - b\n" },
      goldPatch: samplePatch,
      modelNameOrPath: opts.modelName,
    });
    console.log(
      `Gold-patch smoke PASS: instance=${res.predsEntry.instance_id} resolved=${res.report.resolvedCount}/${res.report.totalInstances} subsetHash=${res.report.subsetHash}`,
    );
    return;
  }

  if (opts.mode === "import") {
    if (!opts.gradeJson) {
      throw new Error("--grade-json is required for --mode import");
    }
    const rawGrade = JSON.parse(fs.readFileSync(opts.gradeJson, "utf8"));
    const telemetry = loadInstanceTelemetry(opts.telemetry).byInstanceId;
    const report = importExternalGradingReport({
      subset,
      externalReport: rawGrade,
      graderBackend: opts.backend,
      modelNameOrPath: opts.modelName,
      telemetryByInstanceId: telemetry,
    });
    if (opts.out) {
      fs.mkdirSync(path.dirname(path.resolve(opts.out)), { recursive: true });
      fs.writeFileSync(opts.out, `${JSON.stringify(report, null, 2)}\n`, {
        encoding: "utf8",
        mode: 0o600,
      });
    }
    console.log(
      `Imported ${report.resolvedCount}/${report.totalInstances} resolved (subsetHash=${report.subsetHash})`,
    );
    if (opts.compare) {
      const prev = SweBenchEvaluationReportSchema.parse(
        JSON.parse(fs.readFileSync(opts.compare, "utf8")),
      );
      const cmp = compareSweBenchReports(prev, report);
      console.log(
        `Flips: regressions=[${cmp.regressions.join(", ")}] fixes=[${cmp.fixes.join(", ")}] | medianTurns ${cmp.medianTurnsBefore}->${cmp.medianTurnsAfter} | medianTokens ${cmp.medianTokensBefore}->${cmp.medianTokensAfter}`,
      );
    }
    return;
  }

  throw new Error(`unsupported --mode: ${opts.mode}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
