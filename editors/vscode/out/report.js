"use strict";
/**
 * The JSON contract of `oxaudit-cli scan <dir> --format json --quiet`:
 * `{ "summary": ScanSummary, "findings": Finding[], "persistence": … }` on
 * stdout. Parsing lives here, away from the `vscode` API, so it can be
 * tested under plain node.
 */
Object.defineProperty(exports, "__esModule", { value: true });
exports.parseReport = parseReport;
exports.coverageIncomplete = coverageIncomplete;
exports.describeCoverage = describeCoverage;
exports.describeUnsavedRun = describeUnsavedRun;
function isFinding(value) {
    if (typeof value !== 'object' || value === null) {
        return false;
    }
    const finding = value;
    return (typeof finding.filePath === 'string' &&
        typeof finding.line === 'number' &&
        typeof finding.column === 'number' &&
        typeof finding.ruleId === 'string' &&
        typeof finding.severity === 'string' &&
        typeof finding.title === 'string');
}
function isCount(value) {
    return typeof value === 'number' && Number.isFinite(value);
}
/**
 * The summary's coverage fields. The summary is the CLI's output, so each
 * field is checked; one of an unexpected shape yields no coverage rather than
 * a failed scan, because the findings are still worth showing.
 */
function readCoverage(value) {
    const summary = (typeof value === 'object' && value !== null ? value : {});
    return {
        filesScanned: isCount(summary.filesScanned) ? summary.filesScanned : undefined,
        filesSkipped: isCount(summary.filesSkipped) ? summary.filesSkipped : undefined,
        coverageWarnings: Array.isArray(summary.coverageWarnings)
            ? summary.coverageWarnings.filter((warning) => typeof warning === 'string')
            : [],
    };
}
function readPersistence(value) {
    const persistence = (typeof value === 'object' && value !== null ? value : {});
    return typeof persistence.status === 'string' ? { status: persistence.status } : undefined;
}
function parseReport(stdout) {
    let parsed;
    try {
        parsed = JSON.parse(stdout);
    }
    catch {
        throw new Error('oxaudit-cli produced malformed output (expected JSON on stdout).');
    }
    if (typeof parsed !== 'object' || parsed === null || !('findings' in parsed)) {
        throw new Error('oxaudit-cli output is missing the "findings" array.');
    }
    const report = parsed;
    const findings = report.findings;
    if (!Array.isArray(findings) || !findings.every(isFinding)) {
        throw new Error('oxaudit-cli output has an unexpected "findings" shape.');
    }
    return { coverage: readCoverage(report.summary), findings, persistence: readPersistence(report.persistence) };
}
/** Whether the coverage picture is authoritative: every count reported and
 * nothing warns that coverage is partial. */
function coverageIncomplete(coverage) {
    return (coverage.filesScanned === undefined ||
        coverage.filesSkipped === undefined ||
        coverage.coverageWarnings.length > 0);
}
/** Tooltip lines about what the scan did and did not evaluate. */
function describeCoverage(coverage) {
    const lines = [];
    const scanned = coverage.filesScanned !== undefined ? String(coverage.filesScanned) : "unknown";
    const skipped = coverage.filesSkipped !== undefined ? String(coverage.filesSkipped) : "unknown";
    if (coverage.filesScanned !== undefined || coverage.filesSkipped !== undefined) {
        lines.push(`Scanned ${scanned} files; ${skipped} were not evaluated (skipped).`);
    }
    if (coverage.coverageWarnings.length > 0) {
        lines.push('Coverage notes:', ...coverage.coverageWarnings.map((warning) => `- ${warning}`));
    }
    return lines;
}
/**
 * The sentence for a run whose results did not reach the database, or
 * `undefined` when they did or the report said nothing about it. A clean
 * shield over an unsaved run would say the scan's record outlived the editor.
 */
function describeUnsavedRun(report) {
    if (report.persistence === undefined || report.persistence.status === 'saved') {
        return undefined;
    }
    return 'The scan finished, but its results were not saved: they will not appear in the workbench history. Scan again.';
}
//# sourceMappingURL=report.js.map