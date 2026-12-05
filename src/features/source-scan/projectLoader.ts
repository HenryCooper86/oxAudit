import { LatestRequestQueue } from "../../lib/latestRequest";
import { errorMessage } from "../../lib/commandError";
import type {
  ProjectContext,
  SourceRunMetadata,
  ScanRunSummary,
} from "../../lib/types";

export interface SourceProjectLoad {
  context: ProjectContext;
  run: SourceRunMetadata | null;
  runs: ScanRunSummary[];
  /** Set when the saved run could not be read; never a null run reading as absent history. */
  runLoadError: string | null;
}

export interface SourceProjectApi {
  inspectSourceProject(path: string): Promise<ProjectContext>;
  listSourceRuns(projectId: string, limit?: number): Promise<ScanRunSummary[]>;
  loadSourceRunMetadata(runId: string): Promise<SourceRunMetadata>;
}

interface RunLoadOutcome {
  run: SourceRunMetadata | null;
  error: string | null;
}

export class SourceProjectLoader {
  private readonly requests = new LatestRequestQueue();

  constructor(private readonly api: SourceProjectApi) {}

  async load(path: string, runId?: string): Promise<SourceProjectLoad | null> {
    const token = this.requests.begin();
    const context = await this.api.inspectSourceProject(path);
    if (!this.requests.isCurrent(token)) return null;

    const runsPromise = this.api.listSourceRuns(context.projectId, 50);
    let runPromise: Promise<RunLoadOutcome>;
    if (runId) {
      // An explicit handoff propagates its failure to the caller, which owns
      // the retry for that named run.
      runPromise = this.api.loadSourceRunMetadata(runId).then((run) => ({ run, error: null }));
    } else if (context.lastCompletedRunId) {
      // Automatic hydration of the latest completed run: a load failure is
      // surfaced as `runLoadError`, not collapsed into "no saved run".
      runPromise = this.api.loadSourceRunMetadata(context.lastCompletedRunId).then(
        (run) => ({ run, error: null }),
        (cause) => ({ run: null, error: errorMessage(cause, "Saved source results could not be loaded.") }),
      );
    } else {
      runPromise = Promise.resolve({ run: null, error: null });
    }
    const [runs, outcome] = await Promise.all([runsPromise, runPromise]);
    if (!this.requests.isCurrent(token)) return null;
    if (outcome.run && outcome.run.projectId !== context.projectId)
      throw new Error("Saved source run belongs to a different project.");
    return { context, run: outcome.run, runs, runLoadError: outcome.error };
  }

  invalidate(): void {
    this.requests.invalidate();
  }
}
