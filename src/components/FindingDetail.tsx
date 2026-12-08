import { remediationFor } from "../features/source-scan/remediation";
import { Bot, Clipboard, ExternalLink, History, RotateCcw, ShieldCheck } from "lucide-react";
import { useLayoutEffect, useRef, useState, type JSX } from "react";
import { diffLabel, reviewLabel, scopeLabel } from "../features/source-scan/FindingList";
import { FindingReviewForm } from "../features/source-scan/FindingReviewForm";
import { hasUnsavedReviewDraft, reviewDraftKey, useReviewDraftStore } from "../features/source-scan/reviewDrafts";
import { fmtDateTime } from "../lib/format";
import { useAppStore } from "../lib/stores";
import { serverMode } from "../lib/transport";
import type { CommandError, Finding, ReviewRequest } from "../lib/types";
import { SeverityBadge } from "./SeverityBadge";
import { Button } from "./ui";
import { newId } from "../lib/ids";

export function FindingDetail({
  projectId,
  finding,
  savingReview,
  reviewError,
  onSaveReview,
  onResetReview,
  onCopy,
  onOpenFile,
  onRecheck,
  recheckDisabled,
  recheckDisabledReason,
}: {
  onRecheck?: (finding: Finding) => void;
  recheckDisabled?: boolean;
  recheckDisabledReason?: string;
  projectId: string;
  finding: Finding;
  savingReview: boolean;
  reviewError: CommandError | null;
  onSaveReview: (request: ReviewRequest) => Promise<void>;
  onResetReview?: (request: ReviewRequest) => Promise<void>;
  onCopy: (finding: Finding) => void;
  onOpenFile: (finding: Finding) => void;
}): JSX.Element {
  const activeProject = useAppStore((state) => state.activeProject);
  const openAssistant = useAppStore((state) => state.openAssistant);
  const [reviewing, setReviewing] = useState(false);
  const reviewButtonRef = useRef<HTMLButtonElement>(null);
  const draftKey = reviewDraftKey(projectId, finding);
  const draft = useReviewDraftStore((state) => state.drafts[draftKey]);
  const hasDraft = hasUnsavedReviewDraft(draft, finding);
  const closeReview = () => {
    setReviewing(false);
    reviewButtonRef.current?.focus();
  };
  const secret = finding.category === "secret";
  const remediation = remediationFor(finding.ruleId, finding.category);
  const safeMatch = secret && !finding.matchText.includes("[REDACTED]")
    ? "[REDACTED]"
    : finding.matchText;

  // Reset before the new finding becomes interactive, not after an editor opens.
  useLayoutEffect(() => setReviewing(false), [projectId, finding.fingerprintVersion, finding.fingerprint, finding.review?.id]);

  const discussFinding = () => {
    const content = [
      `Finding: ${finding.ruleName}`,
      `Severity: ${finding.severity}`,
      `Category: ${finding.category}`,
      `Location: ${finding.filePath}:${finding.line}:${finding.column}`,
      `Scope: ${scopeLabel(finding)}`,
      `Description:\n${finding.description}`,
      secret ? null : `Evidence:\n${finding.matchText}${finding.context ? `\n\n${finding.context}` : ""}`,
      `Recommendation:\n${finding.recommendation}`,
    ]
      .filter((value): value is string => Boolean(value))
      .join("\n\n");

    openAssistant({
      id: newId(),
      label: `Finding: ${finding.ruleName}`,
      content,
      projectPath: activeProject,
    });
  };

  // A candidate review carries no fields by definition — the backend rejects
  // anything else — so resetting means recording an empty candidate decision.
  const resetReview = () => {
    if (!onResetReview) return;
    void onResetReview({
      projectId,
      fingerprintVersion: finding.fingerprintVersion,
      fingerprint: finding.fingerprint,
      category: finding.category,
      state: "candidate",
      reason: "",
      evidence: null,
      entryPoint: null,
      dataFlow: null,
      gates: [],
      decidingGate: null,
      expiresAt: null,
      origin: "local",
    });
  };

  return (
    <article>
      <div className="p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={finding.severity} />
              <MetadataChip>{secret ? "Secret" : "Vulnerability"}</MetadataChip>
              <MetadataChip>{reviewLabel(finding)}</MetadataChip>
              <MetadataChip>{scopeLabel(finding)}</MetadataChip>
              <MetadataChip>{diffLabel(finding)}</MetadataChip>
              {finding.cwe && (
                <span
                  title={finding.cweExploited ? `${finding.cweExploitedCount} actively exploited CVEs share this weakness class` : finding.cwe}
                  className={`rounded-sm border px-1.5 py-0.5 font-mono text-[11px] ${finding.cweExploited ? "border-sev-critical-border bg-sev-critical-subtle text-sev-critical" : "border-border bg-surface-tertiary text-text-secondary"}`}
                >
                  {finding.cwe}
                </span>
              )}
            </div>
            <h2 className="mt-2 text-[16px] font-semibold leading-snug text-text-primary">{finding.ruleName}</h2>
            <p className="selectable mt-1 break-all font-mono text-[11px] text-text-muted">{finding.filePath}:{finding.line}:{finding.column}</p>
            <p className="mt-1 text-[11px] text-text-muted">Recorded byte column. Editor navigation converts the current saved line; edits since scanning may move the finding.</p>
          </div>
          <div className="flex min-w-0 max-w-full flex-wrap items-center gap-2">
            {hasDraft && <span className="text-[11px] text-warning">Unsaved review draft</span>}
            <Button ref={reviewButtonRef} type="button" onClick={() => setReviewing(true)} variant="accent" size="md" disabled={finding.diffStatus === "resolved"}>
              <ShieldCheck size={13} aria-hidden="true" />
              {finding.diffStatus === "resolved" ? "Resolved projection" : "Review finding"}
            </Button>
            {onRecheck && (
              <>
                <Button type="button" onClick={() => onRecheck(finding)} disabled={recheckDisabled} variant="outline" size="md">Recheck finding</Button>
                {recheckDisabled && recheckDisabledReason && (
                  <span className="text-[12px] text-text-muted">{recheckDisabledReason}</span>
                )}
              </>
            )}
            <Button type="button" onClick={discussFinding} variant="accent" size="md">
              <Bot size={13} aria-hidden="true" />
              Discuss in Assistant
            </Button>
            <Button type="button" onClick={() => onCopy(finding)} variant="outline" size="md">
              <Clipboard size={13} aria-hidden="true" />
              Copy finding
            </Button>
            {!serverMode && (
              <Button type="button" onClick={() => onOpenFile(finding)} variant="primary" size="md">
                <ExternalLink size={13} aria-hidden="true" />
                Open file
              </Button>
            )}
          </div>
        </div>

        <section aria-label="Finding run context" className="mt-5 grid gap-2 border-t border-border pt-4 sm:grid-cols-2 xl:grid-cols-4">
          <DetailMetric label="Observed in run" value={finding.observationRunId || "Current run"} mono />
          <DetailMetric label="Resolution boundary" value={finding.resolvedByRunId ?? "—"} mono />
          <DetailMetric label="Scope reason" value={finding.scopeReason ?? "No classifier reason supplied"} />
          <DetailMetric label="Fingerprint" value={finding.fingerprint || "Unavailable"} mono />
        </section>

        <section aria-labelledby="finding-description" className="mt-5">
          <h3 id="finding-description" className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">Description</h3>
          <p className="selectable mt-1.5 text-[13px] leading-relaxed text-text-secondary">{finding.description}</p>
        </section>

        <section aria-labelledby="finding-evidence" className="mt-5">
          <h3 id="finding-evidence" className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">Evidence</h3>
          <div className="selectable mt-2 overflow-x-auto rounded-md border border-border bg-surface-primary p-3">
            <p className="mb-1.5 text-[10.5px] font-medium uppercase tracking-[0.08em] text-text-muted">{secret ? "Redacted preview" : "Match"}</p>
            <pre className="whitespace-pre-wrap break-all font-mono text-[13px] leading-relaxed text-warning">{safeMatch}</pre>
          </div>
          {!secret && finding.context && (
            <div className="selectable mt-2 overflow-x-auto rounded-md border border-border bg-surface-primary p-3">
              <p className="mb-1.5 text-[10.5px] font-medium uppercase tracking-[0.08em] text-text-muted">Context</p>
              <pre className="whitespace-pre-wrap font-mono text-[13px] leading-relaxed text-text-secondary">{finding.context}</pre>
            </div>
          )}
          {secret && (
            <p className="mt-2 text-[11px] leading-relaxed text-text-muted">Raw detected secret material is intentionally unavailable in the UI, copy actions, exports, and Assistant handoffs.</p>
          )}
        </section>

        <section aria-labelledby="finding-analysis-evidence" className="mt-4 rounded-md border border-border bg-surface-primary p-3">
          <h3 id="finding-analysis-evidence" className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">Analysis evidence</h3>
          <p className="mt-1.5 text-[13px] leading-relaxed text-text-secondary">
            {finding.analysis === "unknown"
              ? "The match could not be qualified as code or text because syntax analysis was unavailable or the value's origin could not be determined. Treat it as evidence that needs review rather than a clean or a confirmed result."
              : finding.analysis === "syntax"
                ? finding.category === "secret"
                  ? "The parsed source was checked for comment-only matches. Secret detection can still match a literal value; review where the credential is used and whether it is active."
                  : "The match is in parsed code, not a comment or string literal. This does not prove exploitability; review the data flow and application context."
                : "Syntax was not verified for this match. Treat it as text-only evidence and review the surrounding code."}
          </p>
          {finding.analysisGates.length > 0 && (
            <ul className="mt-3 space-y-1 border-t border-border pt-3 text-[12px] text-text-secondary">
              {finding.analysisGates.map((gate) => (
                <li key={gate.gate}>
                  <span className="font-medium text-text-primary">{gate.gate}</span>: {gate.verdict}
                  {gate.evidence ? ` — ${gate.evidence}` : ""}
                </li>
              ))}
            </ul>
          )}
        </section>

        <section aria-labelledby="finding-recommendation" className="mt-5 rounded-md border border-success-border bg-success-subtle p-3">
          <h3 id="finding-recommendation" className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-success">Recommendation</h3>
          <p className="selectable mt-1.5 text-[13px] leading-relaxed text-text-secondary">{finding.recommendation}</p>
        </section>

        {remediation && (
          <section aria-labelledby="remediation-example-title" className="mt-5 rounded-md border border-border p-3">
            <h3 id="remediation-example-title" className="text-[12px] font-semibold">Remediation example</h3>
            <p className="mt-2 text-[12px] leading-relaxed text-text-secondary">{remediation.constraint}</p>
            <div className="mt-3 grid gap-3 xl:grid-cols-2">
              <div><h4 className="text-[11px] font-medium">Before (illustrative)</h4><pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-md bg-surface-primary p-3 font-mono text-[12px]">{remediation.before}</pre></div>
              <div><h4 className="text-[11px] font-medium">After (adapt to your application)</h4><pre className="mt-1 overflow-x-auto whitespace-pre-wrap break-words rounded-md bg-surface-primary p-3 font-mono text-[12px]">{remediation.after}</pre></div>
            </div>
            <h4 className="mt-3 text-[12px] font-semibold">Verification steps</h4>
            <ol className="mt-2 list-decimal space-y-1 pl-5 text-[12px] leading-relaxed text-text-secondary">{remediation.verify.map(step => <li key={step}>{step}</li>)}</ol>
          </section>
        )}

        {finding.review && (
          <section aria-labelledby="finding-review-summary" className="mt-5 rounded-md border border-border bg-surface-primary p-3">
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <History size={14} aria-hidden="true" className="text-text-muted" />
                <h3 id="finding-review-summary" className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">Current review</h3>
              </div>
              {onResetReview && finding.review.state !== "candidate" && (
                <Button
                  type="button"
                  onClick={resetReview}
                  disabled={savingReview}
                  variant="outline"
                  size="sm"
                  title="Return this finding to the review queue. The decision stays in the review history."
                >
                  <RotateCcw size={13} aria-hidden="true" />
                  Reset to candidate
                </Button>
              )}
            </div>
            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              <DetailMetric label="Decision" value={reviewLabel(finding)} />
              <DetailMetric label="Origin" value={finding.review.origin === "projectPolicy" ? "Project policy" : "Local"} />
              <DetailMetric label="Updated" value={fmtDateTime(finding.review.updatedAt)} />
              <DetailMetric label="Expires" value={fmtDateTime(finding.review.expiresAt)} />
            </div>
            <p className="mt-3 text-[12px] leading-relaxed text-text-secondary">{finding.review.reason}</p>
            {(finding.review.entryPoint || finding.review.dataFlow) && (
              <div className="mt-3 grid gap-3 border-t border-border pt-3 sm:grid-cols-2">
                <DetailMetric label="Entry point" value={finding.review.entryPoint ?? "—"} />
                <DetailMetric label="Data flow" value={finding.review.dataFlow ?? "—"} />
              </div>
            )}
          </section>
        )}

        {finding.reviewHistory.length > 0 && (
          <details className="mt-3 rounded-md border border-border bg-surface-primary p-3">
            <summary className="cursor-pointer text-[12px] font-medium text-text-secondary hover:text-text-primary">Review history ({finding.reviewHistory.length})</summary>
            <ol className="mt-3 space-y-3 border-l border-border pl-4">
              {finding.reviewHistory.map((review) => (
                <li key={review.id} className="text-[11px] text-text-secondary">
                  <p className="font-medium text-text-primary">{review.state} · {review.origin === "projectPolicy" ? "Project policy" : "Local"}</p>
                  <p className="mt-0.5 text-text-muted">{fmtDateTime(review.updatedAt)}{review.supersededAt ? ` · superseded ${fmtDateTime(review.supersededAt)}` : ""}</p>
                  <p className="mt-1 leading-relaxed">{review.reason}</p>
                </li>
              ))}
            </ol>
          </details>
        )}
      </div>

      {reviewing && (
        <FindingReviewForm
          projectId={projectId}
          finding={finding}
          saving={savingReview}
          error={reviewError}
          onSubmit={onSaveReview}
          onCancel={closeReview}
        />
      )}
    </article>
  );
}

function MetadataChip({ children }: { children: string }): JSX.Element {
  return <span className="rounded-sm border border-border bg-surface-tertiary px-1.5 py-0.5 text-[10px] font-medium text-text-secondary">{children}</span>;
}

function DetailMetric({ label, value, mono = false }: { label: string; value: string; mono?: boolean }): JSX.Element {
  return (
    <div className="min-w-0">
      <p className="text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">{label}</p>
      <p className={`mt-1 break-words text-[11px] text-text-secondary ${mono ? "font-mono" : ""}`} title={value}>{value}</p>
    </div>
  );
}
