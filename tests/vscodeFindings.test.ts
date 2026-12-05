import assert from "node:assert/strict";
import test from "node:test";

import { scanArguments, supportsCacheDir } from "../editors/vscode/src/cli.ts";
import { reportableFindings } from "../editors/vscode/src/findings.ts";
import { describeCoverage, parseReport } from "../editors/vscode/src/report.ts";

/**
 * The VS Code extension shows findings as editor diagnostics. A finding the
 * project's review policy dismissed (false positive, accepted risk,
 * suppressed) does not fail `--fail-on`, so it must not reappear as a
 * squiggle either; undecided and confirmed findings stay.
 */
test("dismissed findings are not shown as diagnostics", () => {
  const findings = [
    { id: "undecided" },
    { id: "candidate", review: { state: "candidate" } },
    { id: "confirmed", review: { state: "confirmed" } },
    { id: "false-positive", review: { state: "falsePositive" } },
    { id: "accepted-risk", review: { state: "acceptedRisk" } },
    { id: "suppressed", review: { state: "suppressed" } },
    { id: "null-review", review: null },
  ];
  assert.deepEqual(
    reportableFindings(findings).map((finding) => finding.id),
    ["undecided", "candidate", "confirmed", "null-review"],
  );
});

/**
 * The extension passes `--cache-dir` only to a CLI that accepts it. An older
 * CLI treats an unknown flag as a usage error, so guessing wrong would stop
 * the editor scanning at all.
 */
test("the cache directory is offered only to a CLI whose help lists it", () => {
  const current = "Options:\n      --db <DB>\n          Keep the run\n\n      --cache-dir <DIR>\n          Keep the catalog\n";
  const older = "Options:\n      --db <DB>\n          Keep the run in this database\n";
  assert.equal(supportsCacheDir(current), true);
  assert.equal(supportsCacheDir(older), false);
  assert.equal(supportsCacheDir("see --cache-directory for details"), false);
  assert.equal(supportsCacheDir(""), false);

  assert.deepEqual(scanArguments("/work/app"), ["scan", "/work/app", "--format", "json", "--quiet"]);
  assert.deepEqual(scanArguments("/work/app", "/store/cache"), [
    "scan", "/work/app", "--format", "json", "--quiet", "--cache-dir", "/store/cache",
  ]);
  assert.deepEqual(scanArguments("/work/app", ""), ["scan", "/work/app", "--format", "json", "--quiet"]);
});

/**
 * The status bar's "N findings" must say what it leaves out: files the scan
 * skipped and coverage warnings are the difference between "nothing found"
 * and "not everything was evaluated".
 */
test("the tooltip reports skipped files and coverage warnings from the summary", () => {
  const report = parseReport(JSON.stringify({
    summary: { filesScanned: 3, filesSkipped: 2, coverageWarnings: ["advisory database unavailable"] },
    findings: [{ filePath: "a.js", line: 1, column: 1, ruleId: "js-eval", severity: "high", title: "Eval" }],
  }));
  assert.equal(report.findings.length, 1);
  assert.deepEqual(describeCoverage(report.coverage), [
    "Scanned 3 files; 2 were not evaluated (skipped).",
    "Coverage notes:",
    "- advisory database unavailable",
  ]);
});

test("a summary that is missing or malformed claims no coverage", () => {
  const findings = [];
  for (const summary of [undefined, "3 files", { filesScanned: "3", coverageWarnings: "none" }]) {
    const report = parseReport(JSON.stringify({ summary, findings }));
    assert.deepEqual(report.coverage, { filesScanned: undefined, filesSkipped: undefined, coverageWarnings: [] });
    assert.deepEqual(describeCoverage(report.coverage), []);
  }
  const partial = parseReport(JSON.stringify({
    summary: { filesScanned: 4, coverageWarnings: [7, "rule pack X not covered"] },
    findings,
  }));
  assert.deepEqual(describeCoverage(partial.coverage), [
    "Scanned 4 files; unknown were not evaluated (skipped).",
    "Coverage notes:",
    "- rule pack X not covered",
  ]);
});

test("output that is not the JSON contract is an error, never an empty result", () => {
  for (const stdout of ["", "not json", "null", "{}", '{"findings":{}}', '{"findings":["x"]}']) {
    assert.throws(() => parseReport(stdout), /oxaudit-cli/, stdout);
  }
});
