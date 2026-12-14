import { useEffect, useState, type JSX } from "react";
import { Button } from "../../components/ui";
import { api } from "../../lib/api";
import { errorMessage } from "../../lib/commandError";
import type { ProjectSummary } from "../../lib/types";
import { FixFirst, OpenFindingCounts, ScanCoverage } from "../reports/ProjectSummary";

type Response = { request: string; summary?: ProjectSummary; error?: string };

/**
 * What is open in the project and what to fix first, from saved runs.
 * `revision` changes when a project check may have saved new runs.
 */
export function ProjectFindings({ projectPath, revision }: { projectPath: string; revision: string }): JSX.Element {
  const [retry, setRetry] = useState(0);
  const [response, setResponse] = useState<Response | null>(null);
  const request = JSON.stringify([projectPath, revision, retry]);
  useEffect(() => {
    let disposed = false;
    void api.projectFindingsSummary(projectPath).then(
      (result) => { if (!disposed) setResponse({ request, summary: result.summary }); },
      (cause) => { if (!disposed) setResponse({ request, error: errorMessage(cause, "The project's findings could not be loaded.") }); },
    );
    return () => { disposed = true; };
  }, [projectPath, request]);
  const settled = response?.request === request ? response : null;

  return (
    <section aria-label="Open findings" className="space-y-4">
      {!settled ? (
        <p role="status" className="text-text-muted">Loading open findings…</p>
      ) : settled.error ? (
        <>
          <p role="alert" className="text-error">Open findings unavailable: {settled.error}</p>
          <Button variant="outline" onClick={() => setRetry((value) => value + 1)}>Retry open findings</Button>
        </>
      ) : settled.summary && settled.summary.runs.length === 0 ? (
        <p className="text-text-muted">Nothing has been checked yet, so open findings are unknown. Choose Check project to start.</p>
      ) : settled.summary ? (
        <>
          <OpenFindingCounts summary={settled.summary} />
          <FixFirst summary={settled.summary} limit={5} />
          <ScanCoverage summary={settled.summary} showRuns={false} />
        </>
      ) : null}
    </section>
  );
}
