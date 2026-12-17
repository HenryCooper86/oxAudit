import type { CanonicalRun, CanonicalRunKind } from "./types";

/**
 * The widest window `list_canonical_runs` returns, newest first: the backend
 * clamps every request to it and cannot page past it. Absence from a full
 * window is not absence of evidence.
 */
export const CANONICAL_RUNS_WINDOW = 100;

export function normalizedTarget(path: string): string {
  const normalized = path.replace(/\\/g, "/");
  return normalized.length > 1 ? normalized.replace(/\/+$/, "") : normalized;
}

export function latestCompletedRun(
  runs: CanonicalRun[],
  kind: CanonicalRunKind,
  target: string,
): CanonicalRun | null {
  const expected = normalizedTarget(target);
  return (
    runs
      .filter(
        (run) =>
          run.kind === kind &&
          run.state === "completed" &&
          normalizedTarget(run.targetLabel) === expected,
      )
      .sort(
        (left, right) =>
          right.updatedAtMs - left.updatedAtMs || right.id.localeCompare(left.id),
      )[0] ?? null
  );
}
