/**
 * The JSON contract of `oxaudit-cli scan <dir> --format json --quiet`:
 * `{ "summary": ScanSummary, "findings": Finding[] }` on stdout. Parsing lives
 * here, away from the `vscode` API, so it can be tested under plain node.
 */

/** One finding as the CLI prints it: the fields the editor shows. */
export interface CliFinding {
  filePath: string;
  line: number;
  column: number;
  ruleId: string;
  ruleName: string;
  severity: string;
  title: string;
  description: string;
  matchText: string;
  review?: { state?: string } | null;
}

/**
 * What the scan covered, as far as the CLI reported it. A count of findings
 * alone reads as "this is all there is"; the files left out and the coverage
 * warnings say what the number does not include.
 */
export interface CliCoverage {
  filesScanned?: number;
  filesSkipped?: number;
  coverageWarnings: string[];
}

export interface CliReport {
  coverage: CliCoverage;
  findings: CliFinding[];
}

function isFinding(value: unknown): value is CliFinding {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const finding = value as Record<string, unknown>;
  return (
    typeof finding.filePath === 'string' &&
    typeof finding.line === 'number' &&
    typeof finding.column === 'number' &&
    typeof finding.ruleId === 'string' &&
    typeof finding.severity === 'string' &&
    typeof finding.title === 'string'
  );
}

function isCount(value: unknown): value is number {
  return typeof value === 'number' && Number.isFinite(value);
}

/**
 * The summary's coverage fields. The summary is the CLI's output, so each
 * field is checked; one of an unexpected shape yields no coverage rather than
 * a failed scan, because the findings are still worth showing.
 */
function readCoverage(value: unknown): CliCoverage {
  const summary = (typeof value === 'object' && value !== null ? value : {}) as Record<string, unknown>;
  return {
    filesScanned: isCount(summary.filesScanned) ? summary.filesScanned : undefined,
    filesSkipped: isCount(summary.filesSkipped) ? summary.filesSkipped : undefined,
    coverageWarnings: Array.isArray(summary.coverageWarnings)
      ? summary.coverageWarnings.filter((warning): warning is string => typeof warning === 'string')
      : [],
  };
}

export function parseReport(stdout: string): CliReport {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    throw new Error('oxaudit-cli produced malformed output (expected JSON on stdout).');
  }
  if (typeof parsed !== 'object' || parsed === null || !('findings' in parsed)) {
    throw new Error('oxaudit-cli output is missing the "findings" array.');
  }
  const report = parsed as { summary?: unknown; findings: unknown };
  const findings: unknown = report.findings;
  if (!Array.isArray(findings) || !findings.every(isFinding)) {
    throw new Error('oxaudit-cli output has an unexpected "findings" shape.');
  }
  return { coverage: readCoverage(report.summary), findings };
}

/** Whether the coverage picture is authoritative: every count reported and
 * nothing warns that coverage is partial. */
export function coverageIncomplete(coverage: CliCoverage): boolean {
  return (
    coverage.filesScanned === undefined ||
    coverage.filesSkipped === undefined ||
    coverage.coverageWarnings.length > 0
  );
}

/** Tooltip lines about what the scan did and did not evaluate. */
export function describeCoverage(coverage: CliCoverage): string[] {
  const lines: string[] = [];
  const scanned = coverage.filesScanned !== undefined ? String(coverage.filesScanned) : "unknown";
  const skipped = coverage.filesSkipped !== undefined ? String(coverage.filesSkipped) : "unknown";
  if (coverage.filesScanned !== undefined || coverage.filesSkipped !== undefined) {
    lines.push(
      `Scanned ${scanned} files; ${skipped} were not evaluated (skipped).`,
    );
  }
  if (coverage.coverageWarnings.length > 0) {
    lines.push('Coverage notes:', ...coverage.coverageWarnings.map((warning) => `- ${warning}`));
  }
  return lines;
}
