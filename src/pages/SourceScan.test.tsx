import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";

import { projectContext, projectSettings, sourceResult } from "../../tests/fixtures/projectHome";
import { StatusBar } from "../components/workbench/StatusBar";
import { useScanWorkStore } from "../features/project-home/coordinator";
import { api } from "../lib/api";
import { useAppStore } from "../lib/stores";
import type { Finding, ScanRunDetail } from "../lib/types";
import { SourceScanPage } from "./SourceScan";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn(async () => () => {}) }));
vi.mock("@tauri-apps/api/webview", () => ({ getCurrentWebview: () => ({ onDragDropEvent: async () => () => {} }) }));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: vi.fn() }));

const target = "/incomplete/project";
const finding: Finding = {
  id: "finding-1",
  category: "vulnerability",
  ruleId: "js-eval",
  ruleName: "Unsafe eval",
  severity: "high",
  title: "Unsafe eval",
  description: "Untrusted input reaches eval.",
  filePath: "src/app.js",
  line: 3,
  column: 8,
  matchText: "eval(input)",
  context: "eval(input)",
  language: "javascript",
  cwe: "CWE-95",
  cweExploited: false,
  cweExploitedCount: 0,
  recommendation: "Use a safe API.",
  entropy: null,
  verified: null,
  analysis: "syntax",
  analysisGates: [],
  observationRunId: "incomplete-run",
  resolvedByRunId: null,
  fingerprintVersion: 1,
  fingerprint: "fp-1",
  scope: "production",
  scopeReason: null,
  review: null,
  reviewHistory: [],
  diffStatus: "new",
};

function incompleteRun(): ScanRunDetail {
  const base = sourceResult(target);
  return {
    ...base,
    runId: "incomplete-run",
    status: "incomplete",
    summary: {
      ...base.summary,
      filesSkipped: 1,
      totalFindings: 1,
      vulnerabilitiesFound: 1,
      high: 1,
      coverageWarnings: ["big.js: file was not evaluated"],
    },
    findings: [finding],
  };
}

beforeEach(() => {
  useAppStore.setState({
    page: "source-scan",
    activeProject: target,
    selectedProject: null,
    projectHandoff: null,
    exportHandoff: null,
    pageStatus: {},
    settings: projectSettings,
    settingsLoadError: false,
  });
  useScanWorkStore.setState({
    active: null,
    check: null,
    backend: { active: null, recent: [] },
    lastTargets: {},
    recoveryError: null,
  });
  vi.spyOn(api, "listSourceProjects").mockResolvedValue([]);
  vi.spyOn(api, "inspectSourceGit").mockRejectedValue("No Git");
  vi.spyOn(api, "setActiveProject").mockResolvedValue();
  vi.spyOn(api, "scanWorkStatus").mockResolvedValue({ active: null, recent: [] });
  vi.spyOn(api, "inspectSourceProject").mockImplementation(async (path) => projectContext(path));
  vi.spyOn(api, "listSourceRuns").mockResolvedValue([]);
  vi.spyOn(api, "scanProject").mockResolvedValue(incompleteRun());
});

test("a saved incomplete scan is announced with a warning while its findings remain visible", async () => {
  render(<><SourceScanPage /><StatusBar /></>);
  const runButton = await screen.findByRole("button", { name: "Run scan" });
  await waitFor(() => expect(runButton).toBeEnabled());
  fireEvent.click(runButton);

  const footer = screen.getByRole("contentinfo");
  await waitFor(() => expect(footer).toHaveTextContent("Scan incomplete"));
  expect(footer).toHaveTextContent("warning status:");
  expect(footer).toHaveTextContent("1 findings");
  expect(footer).not.toHaveTextContent("Scan complete");
  expect(await screen.findByRole("heading", { name: "Unsafe eval" })).toBeInTheDocument();
});
