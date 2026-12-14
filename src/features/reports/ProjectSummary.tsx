import type { JSX } from "react";
import { SeverityBadge } from "../../components/SeverityBadge";
import { fmtDateTime } from "../../lib/format";
import type { CanonicalRunKind, OpenCounts, ProjectSummary } from "../../lib/types";

const SEVERITIES: Array<{ key: keyof OpenCounts; label: string; tone: string }> = [
  { key: "critical", label: "Critical", tone: "text-sev-critical" },
  { key: "high", label: "High", tone: "text-sev-high" },
  { key: "medium", label: "Medium", tone: "text-sev-medium" },
  { key: "low", label: "Low", tone: "text-sev-low" },
];

const KIND_LABEL: Partial<Record<CanonicalRunKind, string>> = {
  source: "source code",
  dependencies: "dependencies",
  binary: "binaries",
  image: "container images",
  history: "Git history",
};

export function openTotal(counts: OpenCounts): number {
  return counts.critical + counts.high + counts.medium + counts.low + counts.info + counts.unknown;
}

/** Open counts across every scan family. Nothing scanned shows no numbers. */
export function OpenFindingCounts({ summary }: { summary: ProjectSummary }): JSX.Element {
  const unrated = summary.open.unknown + summary.open.info;
  return (
    <div>
      <dl className="grid grid-cols-2 gap-2 min-[560px]:grid-cols-4">
        {SEVERITIES.map(({ key, label, tone }) => (
          <div key={key} className="rounded-md border border-border bg-surface-primary px-3 py-2">
            <dt className="text-[11px] text-text-muted">{label}</dt>
            <dd className={`text-xl font-semibold tabular-nums ${summary.open[key] > 0 ? tone : "text-text-muted"}`}>{summary.open[key]}</dd>
          </div>
        ))}
      </dl>
      <p className="mt-2 text-[12px] text-text-muted">
        {openTotal(summary.open)} open in total
        {unrated > 0 && `, ${unrated} of them informational or unrated`}
        {summary.dismissed > 0 && ` · ${summary.dismissed} dismissed`}
        {summary.knownExploited > 0 && <strong className="text-error"> · {summary.knownExploited} known to be exploited</strong>}
      </p>
    </div>
  );
}

export function FixFirst({ summary, limit = 10 }: { summary: ProjectSummary; limit?: number }): JSX.Element | null {
  if (summary.fixFirst.length === 0) return null;
  const shown = summary.fixFirst.slice(0, limit);
  const more = summary.fixFirst.length - shown.length + summary.moreActions;
  return (
    <div>
      <h3 className="text-[13px] font-semibold text-text-primary">What to fix first</h3>
      <ol className="mt-2 divide-y divide-border rounded-md border border-border">
        {shown.map((action) => (
          <li key={`${action.class}:${action.title}:${action.detail}`} className="flex items-start gap-3 px-3 py-2">
            <SeverityBadge severity={action.severity} />
            <div className="min-w-0">
              <p className="break-words text-[12px] font-medium text-text-primary">
                {action.title}
                {action.knownExploited && <span className="ml-2 font-semibold text-error">Known to be exploited</span>}
              </p>
              <p className="mt-0.5 break-words text-[12px] text-text-muted">{action.detail}</p>
            </div>
          </li>
        ))}
      </ol>
      {more > 0 && <p className="mt-2 text-[12px] text-text-muted">{more} more after {shown.length === 1 ? "this" : "these"}.</p>}
    </div>
  );
}

/**
 * What the counts rest on. Families that never ran are named, not implied.
 * `showRuns` is off where the page already says when each family was checked.
 */
export function ScanCoverage({ summary, showRuns = true }: { summary: ProjectSummary; showRuns?: boolean }): JSX.Element {
  const name = (kind: CanonicalRunKind) => KIND_LABEL[kind] ?? kind;
  return (
    <div className="space-y-1 text-[12px] text-text-muted">
      {showRuns && summary.runs.map((run) => (
        <p key={run.runId} className="first-letter:uppercase">
          {name(run.kind)} checked {run.completedAtMs > 0 ? fmtDateTime(new Date(run.completedAtMs).toISOString()) : "at an unknown time"}: {run.open} open
        </p>
      ))}
      {summary.notEvaluated.length > 0 && <p>Not evaluated: {summary.notEvaluated.map(name).join(", ")}.</p>}
      {summary.limits.map((limit) => <p key={limit} className="break-words text-warning">{limit}</p>)}
    </div>
  );
}
