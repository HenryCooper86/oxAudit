import { useEffect, useRef, useState } from "react";
import { FolderPicker } from "../../components/FolderPicker";
import { Button } from "../../components/ui";
import { listRowClassName } from "../../components/workbench/listRow";
import { normalizeCommandError } from "../../lib/commandError";
import { api } from "../../lib/api";
import { resolveRuntimeProject } from "../../lib/assistantSessions";
import { fmtDateTime } from "../../lib/format";
import { useAppStore } from "../../lib/stores";
import type { ProjectContext, DependencyScanResult } from "../../lib/types";
import { loadProjectHome, type HomeProject } from "./history";
import { DependencyHomeSummary } from "./DependencyHomeSummary";
import { ProjectFindings } from "./ProjectFindings";
import {
  cancelActiveScan,
  startProjectCheck,
  useScanWorkStore,
} from "./coordinator";

export function ProjectHome() {
  const selected = useAppStore((state) => state.selectedProject);
  const settings = useAppStore((state) => state.settings);
  const setSelected = useAppStore((state) => state.setSelectedProject);
  const openProject = useAppStore((state) => state.openProject);
  const setPage = useAppStore((state) => state.setPage);
  const active = useScanWorkStore((state) => state.active);
  const check = useScanWorkStore((state) => state.check);
  const [input, setInput] = useState(selected ?? "");
  const [projects, setProjects] = useState<HomeProject[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [context, setContext] = useState<ProjectContext | null>(null);
  const [selectionError, setSelectionError] = useState<string | null>(null);
  const [selecting, setSelecting] = useState(false);
  const [revision, setRevision] = useState(0);
  const generation = useRef(0);
  const sectionRef = useRef<HTMLElement>(null);
  const projectFieldRequest = useAppStore((state) => state.projectFieldRequest);
  const consumeProjectFieldRequest = useAppStore((state) => state.consumeProjectFieldRequest);
  // The shell's "Open project" in server mode (no native picker) asks for the
  // typed folder field; focus it once and clear the request.
  useEffect(() => {
    if (projectFieldRequest === null) return;
    sectionRef.current?.querySelector<HTMLInputElement>("input")?.focus();
    consumeProjectFieldRequest();
  }, [projectFieldRequest, consumeProjectFieldRequest]);
  useEffect(() => {
    let current = true;
    setLoading(true);
    setLoadError(null);
    void loadProjectHome()
      .then((value) => {
        if (current) setProjects(value);
      })
      .catch((error) => {
        if (current) setLoadError(normalizeCommandError(error).message);
      })
      .finally(() => {
        if (current) setLoading(false);
      });
    return () => {
      current = false;
    };
  }, [revision, check?.status]);
  useEffect(() => {
    const token = ++generation.current;
    setInput(selected ?? "");
    setContext(null);
    setSelectionError(null);
    setSelecting(Boolean(selected));
    if (!selected) return;
    void (async () => {
      try {
        const inspected = await api.inspectSourceProject(selected);
        if (generation.current !== token) return;
        const outcome = await resolveRuntimeProject(
          inspected.canonicalPath,
          api.setActiveProject,
        );
        if (generation.current !== token) return;
        useAppStore.getState().setActiveProject(outcome.runtimePath);
        if (outcome.runtimePath !== inspected.canonicalPath)
          throw new Error(outcome.warning ?? "Project unavailable");
        setContext(inspected);
      } catch (error) {
        if (generation.current === token)
          setSelectionError(normalizeCommandError(error).message);
      } finally {
        if (generation.current === token) setSelecting(false);
      }
    })();
    return () => {
      generation.current += 1;
    };
  }, [selected, revision]);
  const choose = (path: string) => {
    if (path.trim() === selected) setRevision((value) => value + 1);
    else setSelected(path.trim() || null);
  };
  const current = projects.find(
    (project) => project.path === (context?.canonicalPath ?? selected),
  );
  const displayedCheck =
    check?.path === (context?.canonicalPath ?? selected) ? check : null;
  const resume = (
    family: "source-scan" | "deps-scan",
    runId?: string,
    dependencyResult?: DependencyScanResult,
  ) => {
    if (!context) return;
    setSelected(context.canonicalPath);
    openProject(context.canonicalPath, family, runId, dependencyResult);
  };
  const refresh = (
    <Button variant="outline" onClick={() => setRevision((value) => value + 1)}>
      Refresh projects
    </Button>
  );
  // First while there is nothing to show, below the results once there is.
  const folderField = (
    <div className="surface-card space-y-3 p-4">
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-[13px] font-semibold text-text-primary">
          {selected ? "Open another project" : "Your project"}
        </h2>
        {!selected && refresh}
      </div>
      <FolderPicker value={input} onChange={setInput} />
      <Button
        variant="outline"
        disabled={!input.trim()}
        onClick={() => choose(input)}
      >
        Open project
      </Button>
      {!selected && (
        <p className="text-[13px] text-text-muted">
          Choose a project folder to inspect its history and run a project
          check.
        </p>
      )}
    </div>
  );
  return (
    <section
      ref={sectionRef}
      aria-label="Project home"
      className="space-y-4 text-[13px] text-text-secondary"
    >
      {!selected && folderField}
      {selected && <div className="surface-card space-y-3 p-4">
        <div className="flex items-center justify-between gap-3">
          <h2 className="text-[13px] font-semibold text-text-primary">Your project</h2>
          {refresh}
        </div>
        {selecting && <p role="status">Inspecting selected project…</p>}
        {selectionError && (
          <p role="alert" className="text-error">
            Project unavailable: {selectionError}. Choose a folder or refresh to
            retry.
          </p>
        )}
        {context && (
          <>
            {context.canonicalPath !== selected && (
              <p className="break-all text-[12px] text-text-muted">
                Resolves to <span className="font-mono">{context.canonicalPath}</span>
              </p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="primary"
                disabled={Boolean(active)}
                onClick={() =>
                  void startProjectCheck(
                    context.canonicalPath,
                    settings?.scan ?? null,
                  )
                }
              >
                Check project
              </Button>
              {active && (
                <span className="text-[12px] text-text-muted">
                  A scan is already running
                </span>
              )}
              <Button
                variant="outline"
                onClick={() =>
                  resume(
                    current?.source?.lastCompletedRunId || current?.latestSource
                      ? "source-scan"
                      : current?.dependencies
                        ? "deps-scan"
                        : "source-scan",
                  )
                }
              >
                Resume project
              </Button>
              <Button variant="outline" onClick={() => resume("source-scan")}>
                Source results
              </Button>
              <Button variant="outline" onClick={() => resume("deps-scan")}>
                Dependency results
              </Button>
              <Button variant="outline" onClick={() => setPage("report-studio")}>
                Create report
              </Button>
            </div>
            <p className="text-[12px] text-text-muted">
              Check project uses saved source options, then discovers lockfiles
              and checks dependencies. No scan runs automatically.
            </p>
          </>
        )}
        {displayedCheck && (
          <div
            role="status"
            className="border-t border-border pt-3 text-[13px] space-y-2"
          >
            <h3>Project check {displayedCheck.status}</h3>
            <p>
              Source: {displayedCheck.source} · Dependencies:{" "}
              {displayedCheck.dependencies}
            </p>
            {displayedCheck.error && (
              <p className="text-error">{displayedCheck.error}</p>
            )}
            {displayedCheck.status !== "completed" && (
              <p>
                Result links retain the last available results; they do not
                establish a successful current check.
              </p>
            )}
            <div className="flex gap-2">
              {displayedCheck.sourceResult && (
                <Button
                  variant="outline"
                  onClick={() =>
                    resume("source-scan", displayedCheck.sourceResult?.runId)
                  }
                >
                  View source findings
                </Button>
              )}
              {displayedCheck.dependencyResult && (
                <Button
                  variant="outline"
                  onClick={() =>
                    resume(
                      "deps-scan",
                      undefined,
                      displayedCheck.dependencyResult,
                    )
                  }
                >
                  View dependency findings
                </Button>
              )}
              {displayedCheck.status === "running" && (
                <Button
                  variant="danger"
                  disabled={active?.cancelling}
                  onClick={() => void cancelActiveScan()}
                >
                  Cancel project check
                </Button>
              )}
            </div>
            {displayedCheck.source === "completed, not saved" && (
              <p>
                Source results were not saved. View source findings to inspect
                them and retry saving.
              </p>
            )}
            {displayedCheck.status === "failed" && (
              <Button
                variant="outline"
                onClick={() => useAppStore.getState().openSettings("scan-defaults")}
              >
                Review Settings
              </Button>
            )}
          </div>
        )}
        {context && (
          <>
            <ProjectFindings
              projectPath={context.canonicalPath}
              revision={check?.status ?? ""}
            />
            <div className="grid gap-3 border-t border-border pt-3 text-[13px] sm:grid-cols-2">
              <div>
                <p>Source: {current?.sourceState ?? "not checked"}</p>
                {current?.historyError && <p className="text-error">Source history unavailable: {current.historyError}. Refresh projects to retry.</p>}
                {current?.source?.lastCompletedRunId ? (
                  <>
                    <p>
                      Last checked:{" "}
                      {current.source.lastCompletedAt
                        ? fmtDateTime(current.source.lastCompletedAt)
                        : "time unavailable"}
                    </p>
                    {current.source.countsAvailable === false ? (
                      <p>Source counts: unavailable — refresh when the project is accessible.</p>
                    ) : (
                      <p>
                        {current.source.openFindings} source open ·{" "}
                        {current.source.critical} critical · {current.source.high}{" "}
                        high
                      </p>
                    )}
                    <p>
                      New source findings: {current.newFindings ?? "unknown"}
                    </p>
                    <p className="text-text-muted">
                      Counts reflect the last completed source run.
                    </p>
                  </>
                ) : (
                  <p>Source counts: unknown</p>
                )}
              </div>
              <div>
                <p>
                  Dependencies: {current?.dependencies?.state ?? "not checked"}
                </p>
                <p>
                  Last checked:{" "}
                  {current?.completedDependencies
                    ? fmtDateTime(
                        new Date(
                          current.completedDependencies.updatedAtMs,
                        ).toISOString(),
                      )
                    : "never completed"}
                </p>
                <DependencyHomeSummary run={current?.completedDependencies ?? null} revision={revision} refreshing={loading} />
              </div>
            </div>
          </>
        )}
      </div>}
      {selected && folderField}
      <div className="space-y-2">
        <h2 className="px-1 text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">Recent projects</h2>
        {loading && <p role="status">Loading project history…</p>}
        {loadError && (
          <p role="alert" className="text-error">
            Project history unavailable: {loadError}. Refresh projects to retry.
          </p>
        )}
        {!loading && !loadError && projects.length === 0 && (
          <p className="text-[13px] text-text-muted">
            No saved projects. Choose a folder to begin.
          </p>
        )}
        {projects.map((project) => (
          <button
            key={project.path}
            type="button"
            aria-current={project.path === selected ? "true" : undefined}
            onClick={() => choose(project.path)}
            className={`block w-full px-3.5 py-3 text-left ${listRowClassName(project.path === selected)}`}
          >
            <span className="font-medium text-[13px]">{project.name}</span>
            <span className="block break-all font-mono text-[12px] text-text-muted">
              {project.path}
            </span>
            <span className="block text-[12px] text-text-muted">
              Source {project.sourceState ?? "not checked"} · Dependencies{" "}
              {project.dependencies?.state ?? "not checked"}
            </span>
            {project.historyError && <span className="block text-[12px] text-error">Source history unavailable: {project.historyError}. Refresh projects to retry.</span>}
          </button>
        ))}
      </div>
    </section>
  );
}
