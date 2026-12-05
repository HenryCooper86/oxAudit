import { api } from "../../lib/api";
import { normalizedTarget } from "../../lib/durableRuns";
import type { CanonicalRun, CanonicalProjectionSection } from "../../lib/types";
import { errorMessage } from "../../lib/commandError";

/**
 * `list_canonical_runs` is capped (see `repository.rs`), so it cannot page
 * past its window. Absence from that window is absence of evidence only when
 * the window was smaller than the cap; otherwise report the window was full.
 */
const CANONICAL_RUNS_WINDOW = 100;

/** Read stored evidence by canonical run identity, restoring the latest attempt's projection first. */
export async function readSavedScanReceipt<T extends { runId?: string }>(kind: "image" | "history" | "yara" | "template", target: string, preferredRunId?: string | null): Promise<{
  target: string; attempt: CanonicalRun | null; receipt: CanonicalRun | null; data: T | null; sections: Partial<Record<CanonicalProjectionSection, number>>; loadError: string | null;
}> {
  const runs = (await api.listCanonicalRuns(kind, CANONICAL_RUNS_WINDOW)).filter(run => run.kind === kind)
    .sort((left, right) => right.updatedAtMs - left.updatedAtMs || right.id.localeCompare(left.id));
  const resolvedTarget = target || runs[0]?.targetLabel || "";
  const matching = runs.filter(run => normalizedTarget(run.targetLabel) === normalizedTarget(resolvedTarget) || run.id === preferredRunId);
  const attempt = matching[0] ?? null;
  if (!attempt) {
    // The target is not in the loaded window. When the window was full we do
    // not know whether it ever ran; absence is not absence of evidence.
    const loadError = runs.length >= CANONICAL_RUNS_WINDOW
      ? "The target was not found in the loaded run history, which may be incomplete."
      : null;
    return { target: resolvedTarget, attempt: null, receipt: null, data: null, sections: {}, loadError };
  }
  // Restore the latest attempt first regardless of its terminal state — a
  // failed/cancelled run can still carry saved evidence — and only fall back
  // to an older completed/incomplete receipt when that projection is absent
  // or unreadable.
  const candidates = [
    attempt,
    ...matching.filter(run => run !== attempt && (run.state === "completed" || run.state === "incomplete")),
  ];
  let loadError: string | null = null;
  for (const candidate of candidates) {
    try {
      const metadata = await api.loadCanonicalProjectionMetadata<T>(candidate.id);
      const projection = metadata.projection;
      if (!projection || typeof projection !== "object") throw new Error("Stored scan evidence is unavailable.");
      if (projection.runId && projection.runId !== candidate.id) throw new Error("Stored scan evidence belongs to a different run.");
      return { target: resolvedTarget, attempt, receipt: candidate, data: { ...projection, runId: candidate.id, state: candidate.state }, sections: metadata.sections, loadError: null };
    } catch (error) {
      loadError = errorMessage(error);
    }
  }
  return { target: resolvedTarget, attempt, receipt: attempt, data: null, sections: {}, loadError };
}
