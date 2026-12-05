import { describe, expect, test } from "vitest";

import type { Finding, ReviewRecord } from "../../lib/types";
import {
  buildReviewRequest,
  createReviewDraft,
  expiryToIso,
  formatDateTimeLocal,
} from "./reviewModel";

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

function finding(reviewRecord: ReviewRecord): Finding {
  return {
    category: "vulnerability",
    fingerprintVersion: 1,
    fingerprint: "fp-1",
    analysisGates: [],
    review: reviewRecord,
  } as unknown as Finding;
}

describe("expiry timezone handling", () => {
  test("an RFC 3339 expiry displayed locally round-trips to the same instant", () => {
    const saved = "2027-01-01T00:00:00Z";
    const displayed = formatDateTimeLocal(saved);
    // The datetime-local input edits the local rendering; re-parsing it must
    // recover the original instant, not a value shifted by the UTC offset.
    expect(new Date(expiryToIso(displayed)!).getTime()).toBe(new Date(saved).getTime());
  });

  test("an already-local datetime-local value is left untouched", () => {
    expect(formatDateTimeLocal("2027-01-01T09:30")).toBe("2027-01-01T09:30");
    expect(formatDateTimeLocal("")).toBe("");
  });

  test("re-saving an existing expiry preserves the instant", () => {
    const saved = "2027-01-01T00:00:00Z";
    const reviewed = finding(review({ expiresAt: saved }));
    const draft = createReviewDraft(reviewed);
    // The form displays formatDateTimeLocal(draft.expiresAt) and stores the edit back.
    const edited = { ...draft, expiresAt: formatDateTimeLocal(draft.expiresAt) };
    const request = buildReviewRequest("project-1", reviewed, edited);
    expect(new Date(request.expiresAt!).getTime()).toBe(new Date(saved).getTime());
  });
});
