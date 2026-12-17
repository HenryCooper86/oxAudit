import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";
import { sourceMetadata, sourcePage } from "../../../tests/fixtures/pagedResults";
import { projectContext, projectSettings, sourceResult } from "../../../tests/fixtures/projectHome";
import { api } from "../../lib/api";
import { useAppStore, useToastStore } from "../../lib/stores";
import type { Finding, ReviewRecord, ScanRunDetail, SourceRunMetadata } from "../../lib/types";
import { SourceScanPage } from "../../pages/SourceScan";
import { reconcileBackendWork, useScanWorkStore } from "../project-home/coordinator";
import { describeBulkAction } from "./selectionModel";

vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));
vi.mock("@tauri-apps/api/webview", () => ({ getCurrentWebview: () => ({ onDragDropEvent: async () => () => {} }) }));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: vi.fn() }));

const finding: Finding = {
  id: "finding-1", category: "vulnerability", ruleId: "js-eval", ruleName: "Unsafe eval",
  severity: "high", title: "Unsafe eval", description: "Untrusted input reaches eval.",
  filePath: "src/app.js", line: 3, column: 8, matchText: "eval(input)", context: "eval(input)",
  language: "javascript", cwe: "CWE-95", cweExploited: false, cweExploitedCount: 0,
  recommendation: "Use a safe API.", entropy: null, verified: null,
  analysis: "syntax", analysisGates: [], observationRunId: "s", resolvedByRunId: null,
  fingerprintVersion: 1, fingerprint: "fp-1", scope: "production", scopeReason: null,
  review: null, reviewHistory: [], diffStatus: "new",
};
const original: ScanRunDetail = {
  ...sourceResult(), findings: [finding],
  summary: { ...sourceResult().summary, totalFindings: 1, vulnerabilitiesFound: 1, high: 1 },
};
const review: ReviewRecord = {
  id: "review-1", projectId: original.projectId, fingerprintVersion: 1, fingerprint: "fp-1",
  state: "acceptedRisk", reason: "Temporary business exception.", evidence: null,
  entryPoint: null, dataFlow: null, gates: [], decidingGate: null, expiresAt: null,
  origin: "local", policyHash: null, updatedAt: "2026-09-08T00:00:00Z", supersededAt: null,
};
let durableRun: ScanRunDetail;

beforeEach(() => {
  durableRun = original;
  useAppStore.setState({
    activeProject: original.summary.path, selectedProject: null, projectHandoff: null,
    settings: projectSettings, settingsLoadError: false,
  });
  useScanWorkStore.setState({ active: null, check: null });
  vi.spyOn(api, "listSourceProjects").mockResolvedValue([]);
  vi.spyOn(api, "listSourceRuns").mockResolvedValue([]);
  vi.spyOn(api, "inspectSourceGit").mockRejectedValue("No Git");
  vi.spyOn(api, "inspectSourceProject").mockImplementation(async path => ({
    ...projectContext(path), lastCompletedRunId: "s",
  }));
  vi.spyOn(api, "setActiveProject").mockResolvedValue();
  vi.spyOn(api, "loadSourceRunMetadata").mockImplementation(async () => sourceMetadata(durableRun));
  vi.spyOn(api, "loadSourceRunPage").mockImplementation(async (_id, query) => sourcePage(durableRun, query));
  vi.spyOn(api, "saveFindingReview").mockImplementation(async () => {
    durableRun = { ...original, findings: [{ ...finding, review, reviewHistory: [review] }] };
    return review;
  });
});

async function openAcceptedRiskReview() {
  fireEvent.click(await screen.findByRole("button", { name: "Review finding" }));
  fireEvent.change(screen.getByLabelText("Decision"), { target: { value: "acceptedRisk" } });
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Temporary business exception." } });
}

test("Retry refreshes the current run after a saved review's metadata refresh fails", async () => {
  render(<SourceScanPage />);
  await openAcceptedRiskReview();
  expect(screen.getByRole("tab", { name: "Open 1" })).toBeInTheDocument();
  vi.mocked(api.loadSourceRunMetadata).mockRejectedValueOnce(new Error("Database temporarily unavailable"));

  fireEvent.click(screen.getByRole("button", { name: "Save review" }));
  const retry = await screen.findByRole("button", { name: "Retry" });
  expect(screen.getByRole("tab", { name: "Open 1" })).toBeInTheDocument();
  fireEvent.click(retry);

  fireEvent.click(await screen.findByRole("tab", { name: "Closed 1" }));
  const detail = await screen.findByRole("region", { name: "Finding detail" });
  const currentReview = await within(detail).findByRole("region", { name: "Current review" });
  expect(within(currentReview).getByText("Temporary business exception.")).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
  expect(screen.queryByText("The review was saved, but refreshed results could not be loaded.")).not.toBeInTheDocument();
});

test("a failed review refresh cannot publish its recovery error into a different project", async () => {
  const second: ScanRunDetail = {
    ...original, projectId: "/second", runId: "second-run", summary: { ...original.summary, path: "/second" },
    findings: [{ ...finding, ruleName: "Second project finding", observationRunId: "second-run" }],
  };
  vi.mocked(api.inspectSourceProject).mockImplementation(async path => ({
    ...projectContext(path), lastCompletedRunId: path === "/second" ? "second-run" : "s",
  }));
  vi.mocked(api.loadSourceRunMetadata).mockImplementation(async id => sourceMetadata(id === "second-run" ? second : durableRun));
  vi.mocked(api.loadSourceRunPage).mockImplementation(async (id, query) => sourcePage(id === "second-run" ? second : durableRun, query));
  render(<SourceScanPage />);
  await openAcceptedRiskReview();
  let rejectRefresh!: (error: Error) => void;
  vi.mocked(api.loadSourceRunMetadata).mockReturnValueOnce(new Promise((_resolve, reject) => { rejectRefresh = reject; }));

  await act(async () => fireEvent.click(screen.getByRole("button", { name: "Save review" })));
  await act(async () => useAppStore.getState().setActiveProject("/second"));
  await screen.findByRole("heading", { name: "Second project finding" });
  await act(async () => rejectRefresh(new Error("Previous project refresh failed")));

  expect(screen.queryByText("The review was saved, but refreshed results could not be loaded.")).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
  expect(screen.getByRole("heading", { name: "Second project finding" })).toBeInTheDocument();
});

test("a late automatic metadata refresh keeps the open review editor and typed draft for the displayed run", async () => {
  const base = vi.mocked(api.loadSourceRunMetadata).getMockImplementation()!;
  let late = false;
  let resolveLate!: (value: SourceRunMetadata) => void;
  vi.mocked(api.loadSourceRunMetadata).mockImplementation(async (id) => {
    if (late) return new Promise<SourceRunMetadata>((resolve) => { resolveLate = resolve; });
    return base(id);
  });

  render(<SourceScanPage />);
  await openAcceptedRiskReview();
  // A distinct draft makes a remount (which resets the form) observable.
  fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Survives late hydration" } });
  expect(screen.getByLabelText("Decision")).toHaveValue("acceptedRisk");

  // Simulate the fresh-scan completion reconcile: backend work re-runs the
  // automatic target hydration for the already-displayed run.
  await act(async () => {
    late = true;
    reconcileBackendWork({
      active: null,
      recent: [{
        operationId: "late", kind: "source", target: original.summary.path,
        status: "completed", runId: "s", startedAtMs: 1, updatedAtMs: 2,
      }],
    });
  });

  // The re-hydration loads the same run's metadata; let it resolve.
  await waitFor(() => expect(resolveLate).toBeDefined());
  await act(async () => resolveLate(sourceMetadata(durableRun)));

  // The open editor, its typed draft, and the selection all survive.
  expect(screen.getByLabelText("Decision")).toHaveValue("acceptedRisk");
  expect(screen.getByLabelText("Reason")).toHaveValue("Survives late hydration");
  expect(screen.getByRole("tab", { name: "Open 1" })).toBeInTheDocument();
});

function toastMessages() {
  return useToastStore.getState().toasts.map((toast) => `${toast.kind}: ${toast.message}`);
}

/** The polite live region that repeats review outcomes to screen readers. */
function reviewAnnouncement(): string | null {
  return document.querySelector("p[aria-live='polite']")?.textContent ?? null;
}

test("a failed refresh after a reset is reported as a refresh failure, not a failed reset", async () => {
  durableRun = { ...original, findings: [{ ...finding, review, reviewHistory: [review] }] };
  vi.spyOn(api, "deleteFindingReview").mockImplementation(async () => {
    durableRun = original;
    return review;
  });
  render(<SourceScanPage />);
  fireEvent.click(await screen.findByRole("tab", { name: "Closed 1" }));
  vi.mocked(api.loadSourceRunMetadata).mockRejectedValueOnce(new Error("Database temporarily unavailable"));

  fireEvent.click(await screen.findByRole("button", { name: "Reset to candidate" }));

  // The banner names the refresh, not the reset, and carries its own Retry.
  const retry = await screen.findByRole("button", { name: "Retry" });
  expect(retry.closest("[role]")).toHaveTextContent("The decision was reset, but refreshed results could not be loaded.");
  expect(reviewAnnouncement()).toBe("The decision was reset, but refreshed results could not be loaded.");
  expect(toastMessages()).not.toContain("error: The decision could not be reset: Database temporarily unavailable");

  fireEvent.click(retry);
  expect(await screen.findByRole("tab", { name: "Open 1" })).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
  expect(screen.queryByRole("button", { name: "Reset to candidate" })).not.toBeInTheDocument();
  expect(reviewAnnouncement()).toBe("Review reset and finding views refreshed.");
});

test("a failed refresh after a bulk review is reported as a refresh failure, not a failed review", async () => {
  vi.spyOn(api, "saveFindingReviews").mockResolvedValue({ recorded: [review], failures: [] });
  render(<SourceScanPage />);
  fireEvent.click(await screen.findByRole("checkbox", { name: "Select Unsafe eval in src/app.js" }));
  const bar = screen.getByRole("region", { name: "Bulk review" });
  fireEvent.change(within(bar).getByLabelText("Decision"), { target: { value: "candidate" } });
  vi.mocked(api.loadSourceRunMetadata).mockRejectedValueOnce(new Error("Database temporarily unavailable"));
  const apply = () =>
    within(bar).getByRole("button", {
      name: describeBulkAction(new Set(["fp-1"]), { state: "candidate", reason: "", expiresAt: "" }),
    });

  fireEvent.click(apply());

  const retry = await screen.findByRole("button", { name: "Retry" });
  expect(retry.closest("[role]")).toHaveTextContent("The reviews were recorded, but refreshed results could not be loaded.");
  expect(reviewAnnouncement()).toBe("1 reviews recorded, but refreshed results could not be loaded.");
  // The decisions were recorded; only reloading their result failed.
  expect(toastMessages()).toContain("success: 1 reviews recorded.");

  fireEvent.click(retry);
  // The Retry ends on the outcome a first-time refresh would have announced.
  await waitFor(() => {
    expect(screen.queryByRole("button", { name: "Retry" })).not.toBeInTheDocument();
    expect(reviewAnnouncement()).toBe("1 reviews recorded.");
  });
});
