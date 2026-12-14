import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import { api } from "../../lib/api";
import { save } from "../../lib/dialog";
import { saveDownload } from "../../lib/download";
import { useAppStore, useToastStore } from "../../lib/stores";
import type { OpenCounts, ProjectFindingsSummary } from "../../lib/types";
import { FindingsReport } from "./FindingsReport";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
vi.mock("../../lib/dialog", () => ({ save: vi.fn(), open: vi.fn() }));
vi.mock("../../lib/download", () => ({ saveDownload: vi.fn() }));
const transport = vi.hoisted(() => ({ serverMode: false }));
vi.mock("../../lib/transport", () => ({ get serverMode() { return transport.serverMode; }, httpInvoke: vi.fn() }));

const none: OpenCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
const known = (runs = true): ProjectFindingsSummary => ({
  project: "app",
  target: "/work/app",
  summary: {
    open: runs ? { ...none, critical: 1, high: 4 } : none, openCode: none, openSecrets: none, openComponents: none,
    knownExploited: 1, dismissed: 2, outOfScope: 0,
    fixFirst: runs ? [{ title: "Upgrade minimist 1.2.0 to 1.2.6 or later", detail: "Fixes 2 advisories.", class: "component", severity: "critical", findings: 2, knownExploited: true, publicExploit: false }] : [],
    moreActions: 3,
    runs: runs ? [{ runId: "r1", kind: "source", target: "/work/app", completedAtMs: 1_700_000_000_000, open: 5, dismissed: 2, outOfScope: 0 }] : [],
    notEvaluated: runs ? ["dependencies", "history"] : ["source", "dependencies"],
    limits: [],
  },
});

beforeEach(() => {
  transport.serverMode = false;
  localStorage.clear();
  vi.mocked(save).mockReset();
  vi.mocked(saveDownload).mockReset();
  useToastStore.setState({ toasts: [] });
  useAppStore.setState({ activeProject: "/work/app" });
  vi.spyOn(api, "projectFindingsSummary").mockResolvedValue(known());
  vi.spyOn(api, "writeFindingsReport").mockImplementation(async (request, outputPath) => ({
    format: request.format, outputPath, contentSha256: "ab", openFindings: 5, warnings: ["1 character is replaced"],
  }));
  vi.spyOn(api, "downloadFindingsReport").mockResolvedValue({
    fileName: "app-security-findings.pdf", mediaType: "application/pdf", contentBase64: "", warnings: [],
  });
});

test("the active project's findings, first fixes and missing scans are shown before saving", async () => {
  render(<FindingsReport />);
  expect(await screen.findByText("Upgrade minimist 1.2.0 to 1.2.6 or later")).toBeInTheDocument();
  expect(screen.getByText("Known to be exploited")).toBeInTheDocument();
  expect(screen.getByText("3 more after this.")).toBeInTheDocument();
  expect(screen.getByText("Not evaluated: dependencies, Git history.")).toBeInTheDocument();
});

test("saving writes the chosen format and remembers who prepared it", async () => {
  vi.mocked(save).mockResolvedValue("/reports/app.md");
  const view = render(<FindingsReport />);
  await userEvent.type(screen.getByLabelText("Prepared by"), "Dana");
  await userEvent.click(screen.getByRole("button", { name: /Markdown/ }));
  await screen.findByText("What to fix first");
  await userEvent.click(screen.getByRole("button", { name: "Save report…" }));
  await waitFor(() => expect(api.writeFindingsReport).toHaveBeenCalledWith(
    expect.objectContaining({
      projectPath: "/work/app", format: "markdown",
      metadata: expect.objectContaining({ title: "Security findings: app", preparedBy: "Dana", includeEvidence: true }),
    }),
    "/reports/app.md",
  ));
  expect(save).toHaveBeenCalledWith(expect.objectContaining({ defaultPath: "app-security-findings.md" }));
  await waitFor(() => expect(useToastStore.getState().toasts.map((toast) => toast.message)).toContain("1 character is replaced"));
  view.unmount();
  render(<FindingsReport />);
  expect(screen.getByLabelText("Prepared by")).toHaveValue("Dana");
});

test("a browser downloads the report instead of opening a file dialog", async () => {
  transport.serverMode = true;
  render(<FindingsReport />);
  await screen.findByText("What to fix first");
  await userEvent.click(screen.getByRole("button", { name: "Download report" }));
  await waitFor(() => expect(saveDownload).toHaveBeenCalledWith(expect.objectContaining({ fileName: "app-security-findings.pdf" })));
  expect(save).not.toHaveBeenCalled();
});

test("a project without a completed scan cannot produce a report that looks clean", async () => {
  vi.mocked(api.projectFindingsSummary).mockResolvedValue(known(false));
  render(<FindingsReport />);
  expect(await screen.findByText("No completed scan is saved")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Save report…" })).toBeDisabled();
});

test("a failed save is shown and can be retried", async () => {
  vi.mocked(save).mockResolvedValue("/reports/app.pdf");
  vi.mocked(api.writeFindingsReport).mockRejectedValueOnce("The disk is full");
  render(<FindingsReport />);
  await screen.findByText("What to fix first");
  await userEvent.click(screen.getByRole("button", { name: "Save report…" }));
  expect(await screen.findByText("The disk is full")).toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Save report…" }));
  await waitFor(() => expect(screen.queryByText("The disk is full")).not.toBeInTheDocument());
});
