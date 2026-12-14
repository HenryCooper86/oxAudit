import type { JSX } from "react";
import { Button, Checkbox, Input, Select } from "../../components/ui";
import type { ScanRunDetail, ScanRunSummary } from "../../lib/types";
import type { GitPathMode, ReviewChangesState } from "./useReviewChanges";

export function ReviewChangesPanel({ review, run, runs, newOnly, onNewOnly, paged = false }: {
  paged?: boolean;
  review: ReviewChangesState; run: ScanRunDetail | null; runs: ScanRunSummary[];
  newOnly: boolean; onNewOnly: (value: boolean) => void;
}): JSX.Element {
  const evidence = run?.summary.gitContext;
  const revision = evidence?.before;
  const eligible = runs.filter(candidate => candidate.status === "completed" && candidate.runId !== run?.runId && candidate.completedAt && run && Date.parse(candidate.completedAt) < Date.parse(run.startedAt));
  return <section aria-label="Review changes" className="space-y-3 surface-card p-4 text-[12px] leading-relaxed text-text-secondary">
    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
      <h2 className="text-[13px] font-semibold text-text-primary">Review changes</h2>
      <span className="text-text-muted">Full working-tree scans · filters change the view only</span>
    </div>
    <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
      {run && <>
        <label className="flex min-w-0 max-w-full flex-wrap items-center gap-2 text-[11px] font-medium text-text-muted">Saved baseline
          <Select aria-label="Saved baseline" className="min-w-0 max-w-full" value={review.baseline} disabled={run.persistence.status !== "saved" || run.status !== "completed"} onChange={e => review.setBaseline(e.target.value)} variant="compact">
            <option value="automatic">Automatic baseline</option>
            {review.baseline !== "automatic" && !eligible.some(candidate => candidate.runId === review.baseline) && <option value={review.baseline}>Selected baseline · {review.baseline.slice(0, 8)}</option>}
            {eligible.map(candidate => <option key={candidate.runId} value={candidate.runId}>{new Date(candidate.completedAt!).toLocaleString()} · {candidate.runId.slice(0, 8)}</option>)}
          </Select>
        </label>
        <Checkbox labelClassName="font-medium text-text-primary" checked={newOnly && review.hasBaseline} disabled={!review.hasBaseline} onChange={e => onNewOnly(e.target.checked)}>New since baseline</Checkbox>
      </>}
      <label className="flex min-w-0 max-w-full flex-wrap items-center gap-2 text-[11px] font-medium text-text-muted">Paths in findings view<Select aria-label="Git path mode" className="min-w-0 max-w-full" value={review.pathMode} onChange={e => review.setPathMode(e.target.value as GitPathMode)} variant="compact">
        <option value="all">All files</option>
        <option value="changed" disabled={!review.gitUsable}>Changes against base + working tree</option>
        <option value="staged" disabled={!review.gitUsable}>Staged paths · current working-tree content</option>
        <option value="unstaged" disabled={!review.gitUsable}>Unstaged / untracked paths</option>
      </Select></label>
      <Button variant="outline" size="sm" onClick={review.refreshGit} disabled={review.gitLoading}>Refresh Git</Button>
    </div>
    {run && (
      review.comparisonLoading ? <p role="status">{paged ? "Loading saved result counts…" : "Comparing saved runs… Showing automatic results until comparison completes."}</p>
        : review.comparisonError ? <p role="alert" className="text-error">{review.comparisonError} {paged ? "Choose a compatible baseline or retry the saved page." : "Showing automatic results."}</p>
        : review.hasBaseline ? <p>Baseline {review.baselineId?.slice(0, 8)}: {review.counts.new} new · {review.counts.unchanged} unchanged · {review.counts.resolved} resolved · {review.counts.notEvaluated} not evaluated. Review states and scope views remain independent.</p>
        : <p>No compatible saved baseline for this run. Findings are observed results; no claim that a commit introduced them.</p>
    )}
    {review.gitLoading ? <p role="status">Inspecting local Git context…</p> : review.gitError ? <p>{review.gitError}</p> : review.git && <>
      {revision && (revision.head !== review.git.snapshot.head || revision.indexDigest !== review.git.snapshot.indexDigest) && <p>Current checkout/index differs from this run’s captured context. Findings still describe the saved run.</p>}
      {!review.gitUsable && <p role="status">Git context is stale. Refresh Git to enable path filtering. Normal results are visible.</p>}
      {review.git.partiallyStaged && <p className="font-medium text-text-primary">Partially staged files detected. Staged paths show scanned working-tree content, including unstaged edits.</p>}
      {review.pathMode === "staged" && <p>The index content was not scanned. Every source scan reads the full current working tree.</p>}
      {review.gitUsable && review.git.changedPaths.length === 0 && <p>No Git changes in this target. This is a path view, not evidence that the project is clean.</p>}
    </>}
    <details className="border-t border-border pt-3">
      <summary className="w-fit cursor-pointer font-medium text-text-secondary hover:text-text-primary">Git base and run details</summary>
      <div className="mt-3 space-y-3">
        <label className="grid min-w-0 max-w-full gap-1 text-[11px] font-medium text-text-muted">Git base reference<Input aria-label="Git base reference" value={review.baseInput} onChange={e => review.setBaseInput(e.target.value)} className="h-7 w-44 text-[12px]" /></label>
        {run && <>
          <p>Run revision: <span className="selectable font-mono">{revision?.head ?? "unavailable"}</span>{revision?.branch ? ` (${revision.branch})` : ""}. {evidence?.contextChanged === true ? "Checkout/index context changed during this scan." : evidence?.contextChanged === false ? "Checkout/index metadata matched before and after scanning; this is not an atomic Git snapshot." : "Revision consistency unavailable."}</p>
          <p>Coverage: {run.summary.filesScanned} files scanned · {run.summary.filesSkipped} skipped. Deleted or unscanned files remain not evaluated. Per-artifact content hashes are the scan evidence.</p>
        </>}
        {!review.gitLoading && !review.gitError && review.git && <>
          <p>Current checkout: {review.git.snapshot.branch ?? "detached HEAD"} · <span className="selectable font-mono">{review.git.snapshot.head}</span></p>
          <p>Base {review.git.baseReference}: merge base <span className="selectable font-mono">{review.git.baseCommit}</span> · {review.git.changedPaths.length} changed paths · {review.git.stagedPaths.length} staged · {review.git.unstagedPaths.length} unstaged/untracked.</p>
          <p>Paths inspected {new Date(review.git.inspectedAt).toLocaleTimeString()}. Refresh after editing or staging. Raw working-tree bytes are compared without Git clean filters; attributes may produce additional changed paths.</p>
        </>}
      </div>
    </details>
  </section>;
}
