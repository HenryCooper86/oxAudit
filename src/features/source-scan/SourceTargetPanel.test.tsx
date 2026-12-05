import { fireEvent, render, screen } from "@testing-library/react";
import { expect, test, vi } from "vitest";
import { SourceTargetPanel } from "./SourceTargetPanel";
import {
  createSourceScanOptions,
  editSourceScanOption,
  MAX_FILE_SIZE_KB_DEFAULT,
  resolveSourceScanOptionsUnavailable,
} from "../../lib/sourceScanOptions";
import { projectContext } from "../../../tests/fixtures/projectHome";
const dropped = vi.hoisted(() => ({ select: null as ((path: string) => void) | null }));
vi.mock("./useProjectDrop", () => ({ useProjectDrop: (select: (path: string) => void) => { dropped.select = select; return { dropping: false }; } }));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: vi.fn() }));

test("unavailable recent targets retain their path without stale review totals", () => {
  render(<SourceTargetPanel path="" project={null} options={createSourceScanOptions(null)} running={false} cancelling={false} dropping={false} progress={null} rulePackFiles="" onRulePackFilesChange={vi.fn()} onPathChange={vi.fn()} onOptionChange={vi.fn()} onRun={vi.fn()} onCancel={vi.fn()} recentProjects={[{
    projectId: "missing", canonicalPath: "/missing", displayName: "missing",
    lastOpenedAt: "2026-09-07T00:00:00Z", lastCompletedRunId: "old",
    lastCompletedAt: "2026-09-06T00:00:00Z", openFindings: 0, critical: 0, high: 0,
    ...{ countsAvailable: false },
  }]} />);
  expect(screen.getByText("/missing")).toBeInTheDocument();
  expect(screen.getByText("Counts unavailable")).toBeInTheDocument();
  expect(screen.queryByText("0 open")).not.toBeInTheDocument();
  expect(screen.queryByText(/critical\/high/)).not.toBeInTheDocument();
});

test("a drop cannot change a running scan target and current counts do not claim overall percentage", () => {
  const onPathChange = vi.fn();
  render(<SourceTargetPanel path="/repo" project={null} options={createSourceScanOptions(null)} running cancelling={false} dropping={false} progress={{ phase: "scanning", done: 25, total: 100 }} rulePackFiles="" onRulePackFilesChange={vi.fn()} onPathChange={onPathChange} onOptionChange={vi.fn()} onRun={vi.fn()} onCancel={vi.fn()} recentProjects={[]} />);
  dropped.select?.("/replacement");
  expect(onPathChange).not.toHaveBeenCalled();
  expect(screen.queryByRole("progressbar")).not.toBeInTheDocument();
  expect(screen.getByRole("textbox", { name: "Project folder path" })).toBeDisabled();
});

test("selecting a recent source target only changes the path", () => {
  const onPathChange = vi.fn();
  const onRun = vi.fn();
  render(<SourceTargetPanel path="" project={null} options={createSourceScanOptions(null)} running={false} cancelling={false} dropping={false} progress={null} rulePackFiles="" onRulePackFilesChange={vi.fn()} onPathChange={onPathChange} onOptionChange={vi.fn()} onRun={onRun} onCancel={vi.fn()} recentProjects={[{
    projectId: "recent", canonicalPath: "/recent", displayName: "recent", lastOpenedAt: "2026-09-07T00:00:00Z", lastCompletedRunId: null, lastCompletedAt: null, openFindings: 0, critical: 0, high: 0,
  }]} />);
  fireEvent.click(screen.getByRole("button", { name: /recent.*Counts unknown/i }));
  expect(onPathChange).toHaveBeenCalledWith("/recent");
  expect(onRun).not.toHaveBeenCalled();
});

test("a fractional max file size disables Run and clearing resets it to the default", () => {
  const onOptionChange = vi.fn();
  const options = editSourceScanOption(
    resolveSourceScanOptionsUnavailable(createSourceScanOptions(null)),
    "maxFileSizeKb",
    1.5,
  );
  render(<SourceTargetPanel path="/repo" project={projectContext("/repo")} options={options} running={false} cancelling={false} dropping={false} progress={null} rulePackFiles="" onRulePackFilesChange={vi.fn()} onPathChange={vi.fn()} onOptionChange={onOptionChange} onRun={vi.fn()} onCancel={vi.fn()} recentProjects={[]} />);

  // A non-integer cannot be deserialized into the backend's u64 field, so the
  // scan is refused with a stated reason rather than failing during IPC.
  expect(screen.getByRole("button", { name: /run scan/i })).toBeDisabled();
  expect(screen.getByText(/whole number between 1 and 10240/)).toBeInTheDocument();

  fireEvent.change(screen.getByLabelText(/max file size/i), { target: { value: "" } });
  expect(onOptionChange).toHaveBeenCalledWith("maxFileSizeKb", MAX_FILE_SIZE_KB_DEFAULT);
});
