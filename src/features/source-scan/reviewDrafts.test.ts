import { describe, expect, test } from "vitest";

import type { Finding, ReviewRecord, ReviewRequest } from "../../lib/types";
import { buildReviewRequest, createReviewDraft, type ReviewDraft } from "./reviewModel";
import { resolveSessionReviewDraft } from "./reviewDrafts";

function review(overrides: Partial<ReviewRecord> = {}): ReviewRecord {
  return {
    id: "review-1",
    projectId: "project-1",
    fingerprintVersion: 1,
    fingerprint: "fp-1",
    state: "acceptedRisk",
    reason: "Temporary business exception.",
    evidence: null,
    entryPoint: null,
    dataFlow: null,
    gates: [],
    decidingGate: null,
    expiresAt: null,
    origin: "local",
    policyHash: null,
    updatedAt: "2026-01-01T00:00:00Z",
    supersededAt: null,
    ...overrides,
  };
}

function candidate(): Finding {
  return {
    category: "vulnerability",
    fingerprintVersion: 1,
    fingerprint: "fp-1",
    analysisGates: [],
    review: null,
  } as unknown as Finding;
}

function acknowledged(reviewRecord: ReviewRecord): Finding {
  return {
    category: "vulnerability",
    fingerprintVersion: 1,
    fingerprint: "fp-1",
    analysisGates: [],
    review: reviewRecord,
  } as unknown as Finding;
}

interface Submission {
  request: ReviewRequest;
  draft: ReviewDraft;
}

/** The submitted decision a reviewer made on a still-candidate finding. */
function submittedPair(): { request: ReviewRequest; draft: ReviewDraft } {
  const draft: ReviewDraft = { ...createReviewDraft(candidate()), state: "acceptedRisk", reason: "Temporary business exception." };
  return { request: buildReviewRequest("project-1", candidate(), draft), draft };
}

describe("resolveSessionReviewDraft", () => {
  test("an acknowledged submission with no newer edits leaves nothing to remember", () => {
    const { request, draft } = submittedPair();
    const entry = { reviewId: null, draft, submissions: [{ request, draft }] };
    expect(resolveSessionReviewDraft(entry, acknowledged(review()))).toBeUndefined();
  });

  test("a newer edit on top of an acknowledged submission keeps the edit and prunes the submission", () => {
    const { request, draft } = submittedPair();
    const newer: ReviewDraft = { ...draft, reason: "Temporary business exception, revised." };
    const entry = { reviewId: null, draft: newer, submissions: [{ request, draft }] };

    const resolved = resolveSessionReviewDraft(entry, acknowledged(review()));

    expect(resolved).not.toBeUndefined();
    expect(resolved!.reviewId).toBe("review-1");
    expect(resolved!.draft).toBe(newer);
    expect(resolved!.submissions).toEqual([]);
  });

  test("an unacknowledged submission survives an acknowledgement of a sibling submission", () => {
    const first = submittedPair();
    const secondDraft: ReviewDraft = { ...createReviewDraft(candidate()), state: "suppressed", reason: "Tracked in SEC-442." };
    const second: Submission = {
      request: buildReviewRequest("project-1", candidate(), secondDraft),
      draft: secondDraft,
    };
    const entry = {
      reviewId: null,
      draft: first.draft,
      submissions: [first, second],
    };

    const resolved = resolveSessionReviewDraft(entry, acknowledged(review()));

    // Only the matching (first) submission is acknowledged; the other stays.
    expect(resolved?.submissions).toEqual([second]);
  });
});
