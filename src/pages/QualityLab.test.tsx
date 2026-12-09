import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";
import { api } from "../lib/api";
import type { QualityStatus } from "../lib/types";
import { QualityLabPage } from "./QualityLab";

const status: QualityStatus = {
  schemaVersion: 1, suiteId: "local", suiteVersion: "1", description: "Pinned corpus",
  corpusTargets: 1, passedTargets: 1, truePositives: 1, falsePositives: 0,
  falseNegatives: 0, precision: 1, recall: 1, runtimeMs: 1, misses: [], unexpected: [],
  limitation: "Limited corpus", previousPrecision: null, previousRecall: null, regression: false,
};

beforeEach(() => {
  vi.spyOn(api, "qualityStatus").mockResolvedValue(status);
  vi.spyOn(api, "listCompiledGrammars").mockResolvedValue(["javascript"]);
});

test("a failed grammar query is unavailable rather than claiming text-only scanning", async () => {
  vi.mocked(api.listCompiledGrammars).mockRejectedValueOnce("Grammar registry unavailable");
  render(<QualityLabPage />);
  await screen.findByText("Grammar registry unavailable");
  expect(screen.queryByText(/None — every file/)).not.toBeInTheDocument();
  await userEvent.click(screen.getByRole("button", { name: "Retry grammars" }));
  expect(await screen.findByText("javascript")).toBeInTheDocument();
  expect(screen.queryByText("Grammar registry unavailable")).not.toBeInTheDocument();
});

test("an external benchmark report names its suite and the language whose rules answered it", async () => {
  const zero = { truePositives: 0, falsePositives: 0, trueNegatives: 0, falseNegatives: 0 };
  vi.spyOn(api, "externalBenchmark").mockResolvedValue({
    suite: "OWASP Benchmark for Python 0.1", language: "Python", cases: 2, runtimeMs: 5,
    coveredTotals: { ...zero, truePositives: 1 }, uncoveredTotals: { ...zero, falseNegatives: 1 },
    categories: [
      { category: "codeinj", cwe: 94, covered: true, ...zero, truePositives: 1 },
      { category: "ldapi", cwe: 90, covered: false, ...zero, falseNegatives: 1 },
    ],
  });
  render(<QualityLabPage />);
  await userEvent.type(screen.getByRole("textbox", { name: "OWASP Benchmark repository path" }), "/bench/python");
  await userEvent.click(screen.getByRole("button", { name: "Score benchmark" }));
  expect(api.externalBenchmark).toHaveBeenCalledWith("/bench/python");
  expect(await screen.findByText(/OWASP Benchmark for Python 0\.1 · Python rules/)).toBeInTheDocument();
  expect(screen.getByText("no rule")).toBeInTheDocument();
});

test("the first benchmark reports a baseline without claiming a comparison", async () => {
  render(<QualityLabPage />);
  await screen.findByText(/first local baseline/);
  expect(screen.queryByText("No measured regression from the previous saved run")).not.toBeInTheDocument();
});
