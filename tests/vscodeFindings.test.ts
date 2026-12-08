import assert from "node:assert/strict";
import test from "node:test";

import { runResult, scanArguments, supportsCacheDir } from "../editors/vscode/src/cli.ts";
import { reportableFindings } from "../editors/vscode/src/findings.ts";
import { coverageIncomplete, describeCoverage, describeUnsavedRun, parseReport } from "../editors/vscode/src/report.ts";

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

/**
 * `oxaudit-cli scan` exits 3 both when the scan broke and when it ended with
 * selected input not evaluated, a file over the size cap say. The second
 * still reports everything it did evaluate, and a "scan failed" error
 * instead would hide a real finding behind that one file. So exit 3 with
 * the report on stdout is a result like exit 0 or 1: the findings are
 * published and the report's coverage warning marks the scan as partial.
 */
test("exit 3 with a report on stdout is a scan result: findings shown, coverage warning surfaced", () => {
  const stdout = JSON.stringify({
    summary: {
      filesScanned: 3,
      filesSkipped: 1,
      coverageWarnings: ["1 file(s) exceeded the 1024 KB size cap and were not evaluated"],
    },
    findings: [{ filePath: "a.js", line: 1, column: 1, ruleId: "js-eval", severity: "high", title: "Eval" }],
  });
  // Under --quiet the CLI repeats each coverage warning on stderr.
  const stderr = "oxaudit: 1 file(s) exceeded the 1024 KB size cap and were not evaluated";
  for (const error of [null, { code: 1 }, { code: 3 }]) {
    const exit = `exit ${error?.code ?? 0}`;
    const report = parseReport(runResult("oxaudit-cli", error, stdout, stderr));
    assert.deepEqual(
      reportableFindings(report.findings).map((finding) => finding.ruleId),
      ["js-eval"],
      exit,
    );
    assert.equal(coverageIncomplete(report.coverage), true, exit);
    assert.deepEqual(
      describeCoverage(report.coverage),
      [
        "Scanned 3 files; 1 were not evaluated (skipped).",
        "Coverage notes:",
        "- 1 file(s) exceeded the 1024 KB size cap and were not evaluated",
      ],
      exit,
    );
  }
});

test("exit 3 without a report, and any other exit code, is still a failure", () => {
  const report = JSON.stringify({ summary: { filesScanned: 1, filesSkipped: 0 }, findings: [] });
  for (const stdout of ["", "not json", "{}", '{"findings":{}}']) {
    assert.throws(
      () => runResult("oxaudit-cli", { code: 3 }, stdout, "scan failed: database is locked"),
      { message: "oxaudit-cli scan failed (exit 3): scan failed: database is locked" },
      stdout,
    );
  }
  // A report on stdout rescues no other code: 2 is a usage error.
  for (const code of [2, 4, "EACCES"]) {
    assert.throws(
      () => runResult("oxaudit-cli", { code }, report, "oxaudit: unusable"),
      { message: `oxaudit-cli scan failed (exit ${code}): oxaudit: unusable` },
    );
  }
  assert.throws(
    () => runResult("oxaudit-cli", { code: 2 }, report, ""),
    { message: "oxaudit-cli scan failed (exit 2)" },
  );
  assert.throws(
    () => runResult("/missing/oxaudit-cli", { code: "ENOENT" }, "", ""),
    /not found at "\/missing\/oxaudit-cli"/,
  );
});

/**
 * A run the CLI could not save is reported exactly like a saved one, with
 * `persistence: { status: "notSaved" }` added, and exits 3. Taking that for
 * an ordinary result would put a clean shield over findings that exist in
 * the editor alone, so the findings stay and the failed save is said.
 */
test("a run that was not saved keeps its findings and is never a clean result", () => {
  const findings = [
    { filePath: "a.js", line: 1, column: 1, ruleId: "js-eval", severity: "high", title: "Eval" },
  ];
  const summary = { filesScanned: 1, filesSkipped: 0, coverageWarnings: [] };
  const stderr = "Run r-1 completed but its results were not saved (retry token: t-1)";
  const unsaved = parseReport(
    runResult(
      "oxaudit-cli",
      { code: 3 },
      JSON.stringify({ summary, findings, persistence: { status: "notSaved", retryToken: "t-1" } }),
      stderr,
    ),
  );
  assert.deepEqual(
    reportableFindings(unsaved.findings).map((finding) => finding.ruleId),
    ["js-eval"],
  );
  assert.equal(coverageIncomplete(unsaved.coverage), false);
  assert.match(describeUnsavedRun(unsaved) ?? "", /not saved/);

  // Saved, or nothing said about it: there is no failure to surface.
  for (const persistence of [{ status: "saved" }, undefined, "unsaved"]) {
    const report = parseReport(JSON.stringify({ summary, findings, persistence }));
    assert.equal(describeUnsavedRun(report), undefined);
  }
});
