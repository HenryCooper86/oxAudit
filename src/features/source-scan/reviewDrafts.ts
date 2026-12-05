import { create } from "zustand";
import type { Finding, ReviewRequest } from "../../lib/types";
import { createReviewDraft, type ReviewDraft } from "./reviewModel";

interface SessionReviewDraft {
  reviewId: string | null;
  draft: ReviewDraft;
  submissions?: Array<{ request: ReviewRequest; draft: ReviewDraft }>;
  /** The decision the backend last acknowledged; the content anchor that keeps
   * newer edits alive when an identical review is re-saved under a new id. */
  acknowledged?: ReviewRequest;
}

/** The current saved review as a request, for comparing against later saves. */
function reviewAnchor(finding: Finding): ReviewRequest | undefined {
  const review = finding.review;
  if (!review) return undefined;
  return {
    projectId: review.projectId,
    fingerprintVersion: review.fingerprintVersion,
    fingerprint: review.fingerprint,
    category: finding.category,
    state: review.state,
    reason: review.reason,
    evidence: review.evidence,
    entryPoint: review.entryPoint,
    dataFlow: review.dataFlow,
    gates: review.gates,
    decidingGate: review.decidingGate,
    expiresAt: review.expiresAt,
    origin: review.origin,
  };
}

/** Only an acknowledgement of this exact submitted decision can rebase newer edits. */
export function resolveSessionReviewDraft(entry: SessionReviewDraft | undefined, finding: Finding): SessionReviewDraft | undefined {
  if (!entry || entry.reviewId === (finding.review?.id ?? null)) return entry;
  const saved = finding.review;
  if (!saved) return undefined;
  const keys = ["projectId", "fingerprintVersion", "fingerprint", "state", "reason", "origin", "expiresAt", "entryPoint", "dataFlow", "evidence", "decidingGate"] as const;
  const gates = (value: typeof saved.gates) => [...value].sort((a, b) => a.gate.localeCompare(b.gate));
  const matches = (request: ReviewRequest) =>
    keys.every(key => saved[key] === request[key]) &&
    JSON.stringify(gates(saved.gates)) === JSON.stringify(gates(request.gates));
  const acknowledgedSubmissions = (entry.submissions ?? []).filter((submission) => matches(submission.request));
  const anchorMatches = entry.acknowledged ? matches(entry.acknowledged) : false;
  // A saved review matching neither a submitted decision nor the acknowledged
  // base supersedes this draft.
  if (acknowledgedSubmissions.length === 0 && !anchorMatches) return undefined;

  const baseline = createReviewDraft(finding);
  // A submission is remembered only until it is acknowledged; the entries that
  // stay are decisions still in flight or edits made after the last save.
  const remaining = (entry.submissions ?? []).filter((submission) => !matches(submission.request));
  // A draft identical to a just-acknowledged submission rebases to the saved
  // baseline; edits newer than the submission stay.
  const draft = acknowledgedSubmissions.some((submission) => entry.draft === submission.draft)
    ? baseline
    : entry.draft;
  const acknowledged = acknowledgedSubmissions.length
    ? acknowledgedSubmissions[acknowledgedSubmissions.length - 1].request
    : entry.acknowledged;
  // Nothing left to remember once the acknowledged decisions are gone and the
  // draft matches the saved state.
  if (remaining.length === 0 && JSON.stringify(draft) === JSON.stringify(baseline)) return undefined;
  return { ...entry, reviewId: saved.id, draft, submissions: remaining, acknowledged };
}

export function hasUnsavedReviewDraft(entry: SessionReviewDraft | undefined, finding: Finding): boolean {
  const current = resolveSessionReviewDraft(entry, finding);
  return Boolean(current && JSON.stringify(current.draft) !== JSON.stringify(createReviewDraft(finding)));
}

export function reviewDraftKey(projectId: string, finding: Finding): string {
  return JSON.stringify([projectId, finding.fingerprintVersion, finding.fingerprint]);
}

/** Unsaved work stays in memory; it is never a persisted review decision. */
export const useReviewDraftStore = create<{
  drafts: Record<string, SessionReviewDraft>;
  put(key: string, finding: Finding, draft: ReviewDraft): void;
  submit(key: string, finding: Finding, request: ReviewRequest, draft: ReviewDraft): void;
  reconcile(key: string, expected: SessionReviewDraft, next: SessionReviewDraft | undefined): void;
  discard(key: string, expected?: SessionReviewDraft): void;
}>((set) => ({
  drafts: {},
  put: (key, finding, draft) => set((state) => {
    const drafts = { ...state.drafts };
    const resolved = resolveSessionReviewDraft(state.drafts[key], finding);
    const submissions = resolved?.submissions;
    const acknowledged = resolved?.acknowledged ?? reviewAnchor(finding);
    if (!submissions?.length && JSON.stringify(draft) === JSON.stringify(createReviewDraft(finding))) delete drafts[key];
    else drafts[key] = { reviewId: finding.review?.id ?? null, draft,
      submissions, acknowledged };
    return { drafts };
  }),
  submit: (key, finding, request, draft) => set((state) => {
    const entry = resolveSessionReviewDraft(state.drafts[key], finding);
    return { drafts: { ...state.drafts, [key]: {
      reviewId: finding.review?.id ?? null, draft,
      submissions: [...(entry?.submissions ?? []), { request, draft }],
      acknowledged: entry?.acknowledged ?? reviewAnchor(finding),
    } } };
  }),
  reconcile: (key, expected, next) => set((state) => {
    if (state.drafts[key] !== expected) return state;
    const drafts = { ...state.drafts };
    if (next) drafts[key] = next;
    else delete drafts[key];
    return { drafts };
  }),
  discard: (key, expected) => set((state) => {
    if (!state.drafts[key] || (expected && state.drafts[key] !== expected)) return state;
    const drafts = { ...state.drafts };
    delete drafts[key];
    return { drafts };
  }),
}));
