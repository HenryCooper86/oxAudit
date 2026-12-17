import { phaseProgress } from "../features/runs/nativeProgress";
import { assessRecheck } from "../features/source-scan/recheck";
import { ReviewChangesPanel } from "../features/source-scan/ReviewChangesPanel";
import { useReviewChanges } from "../features/source-scan/useReviewChanges";
import { acquireScan, cancelActiveScan, detachScan, reconcileSourceRunSave, refreshScanWork, releaseScan, scanOperationId, useScanWorkStore } from "../features/project-home/coordinator";
import { EvidenceSummary, sourceEvidence } from "../features/runs/EvidenceSummary";
import { listen, type UnlistenFn } from "../lib/events";
import { Bug, Clipboard, Files, KeyRound, RotateCcw, ShieldAlert, Timer } from "lucide-react";
import {
  useCallback,
  useEffect,
  useEffectEvent,
  useMemo,
  useRef,
  useState,
  type JSX,
} from "react";
import { FindingDetail } from "../components/FindingDetail";
import { Button, MetricGrid, MetricTile, SearchField, Select } from "../components/ui";
import { InlineState } from "../components/workbench/InlineState";
import { useServerPage } from "../lib/serverPagination";
import { ServerPageState } from "../components/workbench/ServerPageState";
import { ResultsToolbar } from "../components/workbench/ResultsToolbar";
import { SplitWorkspace } from "../components/workbench/SplitWorkspace";
import { ToolPage } from "../components/workbench/ToolPage";
import { BulkReviewBar } from "../features/source-scan/BulkReviewBar";
import { FindingList } from "../features/source-scan/FindingList";
import { SourceProjectLoader } from "../features/source-scan/projectLoader";
import { ResultViewTabs } from "../features/source-scan/ResultViewTabs";
import {
  countViews,
  filterFindings,
  sortFindings,
  nextSelection,
  sanitizeExport,
} from "../features/source-scan/resultsModel";
import {
  EMPTY_SELECTION,
  chunkBulkRequests,
  pruneToVisible,
  selectAll,
  selectRange,
  toggle,
  type Selection,
} from "../features/source-scan/selectionModel";
import { RunHistory } from "../features/source-scan/RunHistory";
import { SeverityTrend } from "../features/source-scan/SeverityTrend";
import { RunTimeline } from "../features/runs/RunTimeline";
import { SourceTargetPanel } from "../features/source-scan/SourceTargetPanel";
import type { ResultsQuery } from "../features/source-scan/types";
import { api } from "../lib/api";
import { resolveRuntimeProject } from "../lib/assistantSessions";
import { normalizeCommandError } from "../lib/commandError";
import { fmtBytes, fmtDuration } from "../lib/format";
import {
  buildSourceScanRequest,
  createSourceScanOptions,
  editSourceScanOption,
  hydrateSourceScanOptions,
  hydrateSourceScanOptionsFromProject,
  isValidMaxFileSizeKb,
  MAX_FILE_SIZE_KB_MAX,
  MAX_FILE_SIZE_KB_MIN,
  resolveSourceScanOptionsUnavailable,
  type SourceScanOptionKey,
  type SourceScanOptionValues,
} from "../lib/sourceScanOptions";
import { useAppStore, useToastStore } from "../lib/stores";
import type {
  CommandError,
  Finding,
  FindingScope,
  ProjectContext,
  RecentProject,
  ReviewRecord,
  ReviewRequest,
  BulkReviewFailure,
  ScanProgress,
  ScanRunDetail,
  ScanRunSummary,
  ScanOptions,
  RecheckSourceResult,
  Severity,
  SourceFindingsQuery,
  SourceFindingsPage,
  SourceRunMetadata,
  ResultPageQuery,
} from "../lib/types";

// One empty list for every render: the selection-pruning effect keys on it.
const NO_FINDINGS: Finding[] = [];

const SEVERITIES: Array<Severity | "all"> = [
  "all",
  "critical",
  "high",
  "medium",
  "low",
  "info",
];

const SCOPES: Array<FindingScope | "all"> = [
  "all",
  "production",
  "infrastructure",
  "test",
  "fixture",
  "generated",
  "vendored",
  "documentation",
  "unknown",
];

const DEFAULT_QUERY: ResultsQuery = {
  view: "open",
  category: "all",
  severity: "all",
  scope: "all",
  language: "all",
  search: "",
  sort: "severity",
};

export function SourceScanPage(): JSX.Element {
  const settings = useAppStore((state) => state.settings);
  const settingsLoadError = useAppStore((state) => state.settingsLoadError);
  const publishActiveProject = useAppStore((state) => state.setActiveProject);
  const ownRuntimeUpdate = useRef(false);
  const pathEdited = useRef(false);
  const activeWork = useScanWorkStore(state => state.active);
  const recoveryRevision = useScanWorkStore(state => state.recoveryRevision);
  const setActiveProjectStore = useCallback((value: string | null) => {
    ownRuntimeUpdate.current = true;
    publishActiveProject(value);
    ownRuntimeUpdate.current = false;
  }, [publishActiveProject]);
  const setPageStatus = useAppStore((state) => state.setPageStatus);
  const clearPageStatus = useAppStore((state) => state.clearPageStatus);
  const push = useToastStore((state) => state.push);

  const [path, setPath] = useState(() => useAppStore.getState().activeProject ?? useAppStore.getState().selectedProject ?? "");
  const [scanOptions, setScanOptions] = useState(() =>
    createSourceScanOptions(settings?.scan ?? null),
  );
  // One-off rule pack files, kept as raw text because they are a per-run
  // input, not a persisted scan setting.
  const [rulePackFilesInput, setRulePackFilesInput] = useState("");
  const [project, setProject] = useState<ProjectContext | null>(null);
  const [recentProjects, setRecentProjects] = useState<RecentProject[]>([]);
  const [runs, setRuns] = useState<ScanRunSummary[]>([]);
  const [run, setRun] = useState<ScanRunDetail | null>(null);
  const [pagedRun, setPagedRun] = useState(false);
  const [pageRevision, setPageRevision] = useState(0);
  const [copyingJson, setCopyingJson] = useState(false);
  const restoreMetadata = (metadata: SourceRunMetadata) => { setRun({ ...metadata, findings: [] }); setPagedRun(true); setPageRevision(value => value + 1); };
  const [targetLoading, setTargetLoading] = useState(false);
  const [loadingRunId, setLoadingRunId] = useState<string | null>(null);
  const [localRunning, setRunning] = useState(false);
  const running = localRunning || (activeWork?.owner === "source" && activeWork.recovered);
  const [cancelling, setCancelling] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [targetError, setTargetError] = useState<CommandError | null>(null);
  const [runLoadError, setRunLoadError] = useState<string | null>(null);
  const [operationError, setOperationError] = useState<CommandError | null>(null);
  const [operationRetry, setOperationRetry] = useState<
    | { kind: "scan" }
    | { kind: "save" }
    // `done` is announced to screen readers once that reload succeeds.
    | { kind: "loadRun"; runId: string; done?: string }
    | null
  >(null);
  const [cancelled, setCancelled] = useState(false);
  const [retryingSave, setRetryingSave] = useState(false);
  const [savingReview, setSavingReview] = useState(false);
  const [reviewError, setReviewError] = useState<CommandError | null>(null);
  const [reviewAnnouncement, setReviewAnnouncement] = useState("");
  const [selectedFingerprint, setSelectedFingerprint] = useState<string | null>(null);
  const [query, setQuery] = useState<ResultsQuery>(DEFAULT_QUERY);
  const [recentUnavailable, setRecentUnavailable] = useState(false);
  const [loadVersion, setLoadVersion] = useState(0);
  const [handoffRunId, setHandoffRunId] = useState<string | undefined>();

  const [recheck, setRecheck] = useState<{ originalRunId: string; fingerprint: string; message: string; newRunId?: string; options?: ScanOptions } | null>(null);
  const [unsavedRecheck, setUnsavedRecheck] = useState<{
    original: ScanRunDetail;
    finding: Finding;
    receipt: RecheckSourceResult;
  } | null>(null);
  useEffect(() => { setRecheck(null); setUnsavedRecheck(null); }, [path, run?.runId]);
  const cancellingRef = useRef(false);
  const runLoadGenerationRef = useRef(0);
  const loaderRef = useRef(new SourceProjectLoader(api));
  const scanInvocationRef = useRef<number | null>(null);
  const settledRevisionRef = useRef<{ path: string; revision: number } | null>(null);

  useEffect(() => {
    if (settings) {
      setScanOptions((current) => hydrateSourceScanOptions(current, settings.scan));
    } else if (settingsLoadError) {
      setScanOptions(resolveSourceScanOptionsUnavailable);
    }
  }, [settings, settingsLoadError]);

  useEffect(() => {
    let disposed = false;
    void api
      .listSourceProjects(12)
      .then((projects) => {
        if (!disposed) {
          setRecentProjects(projects);
          setRecentUnavailable(false);
        }
      })
      .catch(() => {
        if (!disposed) setRecentUnavailable(true);
      });
    return () => {
      disposed = true;
    };
  }, []);

  useEffect(() => {
    let disposed = false;
    const unlisteners: UnlistenFn[] = [];
    const release = () => {
      for (const unlisten of unlisteners.splice(0)) unlisten();
    };
    const register = async () => {
      try {
        const progressUnlisten = await listen<ScanProgress>("scan://progress", (event) => {
          const active = useScanWorkStore.getState().active;
          const parsed = phaseProgress(event.payload, ["walking", "scanning", "exploitation-signal"]);
          if (!disposed && parsed && active?.owner === "source" && !active.terminalStatus && parsed.operationId === active.operationId) setProgress(parsed as ScanProgress);
        });
        if (disposed) {
          progressUnlisten();
          return;
        }
        unlisteners.push(progressUnlisten);
      } catch {
        release();
        // The event bridge is unavailable in browser-only checks.
      }
    };
    void register();
    return () => {
      disposed = true;
      release();
    };
  }, []);

  useEffect(() => {
    if (!running) {
      if (useAppStore.getState().pageStatus["source-scan"]?.tone === "running") {
        clearPageStatus("source-scan");
      }
      return;
    }
    setPageStatus("source-scan", {
      label: "Scanning",
      tone: "running",
      detail: progress?.file,
    });
  }, [clearPageStatus, progress?.file, running, setPageStatus]);

  // The run on screen when the debounced load fires and when it settles, not
  // the one on screen when it was scheduled. Changing it does not re-target
  // the load, so it is read through an effect event rather than a dependency.
  const viewedRun = useEffectEvent(() => ({ run, recheck }));

  useEffect(() => {
    if (running && !handoffRunId) return;
    const candidate = path.trim();
    if (settledRevisionRef.current?.path === candidate && settledRevisionRef.current.revision === recoveryRevision) return;
    if (!candidate) {
      setTargetLoading(false);
      if (!pathEdited.current) return;
      void resolveRuntimeProject(null, api.setActiveProject).then((outcome) => {
        setActiveProjectStore(outcome.runtimePath);
      });
      return;
    }

    let disposed = false;
    const timer = window.setTimeout(() => {
      setTargetLoading(true);
      setTargetError(null);
      const check = useScanWorkStore.getState().check;
      const { run, recheck } = viewedRun();
      const unsaved = run?.summary.path === candidate && run.persistence.status === "notSaved" && (!handoffRunId || handoffRunId === run.runId) ? run
        : check?.path === candidate && check.sourceResult?.runId === handoffRunId && check.sourceResult?.persistence.status === "notSaved" ? check.sourceResult : null;
      // A recheck becomes the latest completed run, but its assessment belongs
      // beside the original evidence until the reviewer explicitly opens it.
      const recheckOriginalId = recheck?.originalRunId === run?.runId && run?.summary.path === candidate
        ? run.runId : undefined;
      void loaderRef.current
        .load(candidate, unsaved ? undefined : handoffRunId ?? recheckOriginalId)
        .then(async (loaded) => {
          if (disposed || !loaded) return;
          setProject(loaded.context);
          setRuns(loaded.runs);
          setRunLoadError(loaded.runLoadError);
          if (unsaved) { setRun(unsaved); setPagedRun(false); }
          else if (loaded.run) {
            // Automatic target/context hydration must not clobber the run the
            // reviewer is already viewing. A same-run restore resets findings,
            // selection, page, and any open editor — e.g. the fresh-scan
            // completion reconcile arriving right after the local full result.
            // Explicit refreshes (review save/reset, recheck, bulk review,
            // history selection) still call restoreMetadata themselves.
            if (loaded.run.runId !== viewedRun().run?.runId) restoreMetadata(loaded.run);
          }
          else { setRun(null); setPagedRun(false); }
          setScanOptions((current) =>
            hydrateSourceScanOptionsFromProject(current, loaded.context.lastOptions),
          );

          const outcome = await resolveRuntimeProject(
            loaded.context.canonicalPath,
            api.setActiveProject,
          );
          if (disposed) return;
          setActiveProjectStore(outcome.runtimePath);
          useAppStore.getState().setSelectedProject(loaded.context.canonicalPath);
          if (outcome.warning) push("error", outcome.warning);
        })
        .catch((error) => {
          if (!disposed) setTargetError(normalizeCommandError(error));
        })
        .finally(() => {
          if (!disposed) setTargetLoading(false);
        });
    }, 350);

    return () => {
      disposed = true;
      window.clearTimeout(timer);
    };
  }, [handoffRunId, loadVersion, path, push, recoveryRevision, running, setActiveProjectStore]);

  useEffect(() => () => {
    loaderRef.current.invalidate(); runLoadGenerationRef.current++;
    if (scanInvocationRef.current !== null) detachScan(scanInvocationRef.current);
  }, []);

  useEffect(() => {
    setReviewError(null);
  }, [selectedFingerprint]);

  const updateScanOption = <K extends SourceScanOptionKey>(
    key: K,
    value: SourceScanOptionValues[K],
  ) => {
    setScanOptions((current) => editSourceScanOption(current, key, value));
  };

  const changePath = useCallback(
    (nextPath: string) => {
      if (nextPath === path) return;
      settledRevisionRef.current = null;
      pathEdited.current = true;
      loaderRef.current.invalidate();
      runLoadGenerationRef.current += 1;
      setHandoffRunId(undefined);
      setLoadingRunId(null);
      setPath(nextPath);
      setProject(null);
      setRuns([]);
      setRun(null);
      setTargetError(null);
      setRunLoadError(null);
      setOperationError(null);
      setOperationRetry(null);
      setCancelled(false);
      setSelectedFingerprint(null);
      setQuery(DEFAULT_QUERY);
      clearPageStatus("source-scan");
    },
    [clearPageStatus, path],
  );

  useEffect(() => {
    const applyHandoff = () => {
      const handoff = useAppStore.getState().projectHandoff;
      if (handoff?.page === "source-scan") {
        settledRevisionRef.current = null;
        runLoadGenerationRef.current += 1;
        setLoadingRunId(null);
        changePath(handoff.path);
        setHandoffRunId(handoff.runId);
        setLoadVersion(value => value + 1);
        useAppStore.setState({ projectHandoff: null });
      }
    };
    applyHandoff();
    return useAppStore.subscribe((state, previous) => {
      if (state.projectHandoff !== previous.projectHandoff) applyHandoff();
      else if (!ownRuntimeUpdate.current && state.activeProject !== previous.activeProject && state.activeProject) changePath(state.activeProject);
    });
  }, [changePath]);

  const refreshMetadata = useCallback(async (projectId: string, expectedGeneration = runLoadGenerationRef.current) => {
    const [context, nextRuns, nextRecent] = await Promise.all([
      api.inspectSourceProject(project?.canonicalPath ?? path),
      api.listSourceRuns(projectId, 50),
      api.listSourceProjects(12),
    ]);
    if (expectedGeneration !== runLoadGenerationRef.current) return;
    setProject(context);
    setRuns(nextRuns);
    setRecentProjects(nextRecent);
    setRecentUnavailable(false);
  }, [path, project?.canonicalPath]);

  const runScan = async (ignoreInvalidPolicy = false) => {
    const target = project?.canonicalPath ?? path.trim();
    const values = scanOptions.values;
    if (
      !project ||
      !target ||
      running ||
      !scanOptions.resolved ||
      (!values.scanSecrets && !values.scanVulnerabilities) ||
      (project.policy.status === "invalid" && !ignoreInvalidPolicy)
    ) {
      return;
    }
    // The Run button is disabled for an out-of-range max file size, but the
    // invalid-policy override and the scan retry path both reach here without
    // the button; enforce the bound centrally so a fractional or oversized
    // value can never reach the backend from any entry point.
    if (!isValidMaxFileSizeKb(values.maxFileSizeKb)) {
      setOperationError(
        normalizeCommandError(
          new Error(
            `Max file size must be a whole number between ${MAX_FILE_SIZE_KB_MIN} and ${MAX_FILE_SIZE_KB_MAX} KB.`,
          ),
          "Maximum file size is out of range.",
        ),
      );
      return;
    }

    const ownership = acquireScan("source", target, "Scanning source");
    if (ownership === null) return;
    scanInvocationRef.current = ownership;
    setHandoffRunId(undefined);
    // A scan supersedes any in-flight history load: bump the generation and
    // clear the spinner so a stale restore cannot overwrite this fresh result.
    runLoadGenerationRef.current += 1;
    setLoadingRunId(null);
    const runGeneration = runLoadGenerationRef.current;
    setRunning(true);
    cancellingRef.current = false;
    setCancelling(false);
    setOperationError(null);
    setOperationRetry(null);
    setCancelled(false);
    setRunLoadError(null);
    setProgress(null);
    try {
      const runtime = await resolveRuntimeProject(target, api.setActiveProject);
      setActiveProjectStore(runtime.runtimePath);
      if (runtime.runtimePath !== target) {
        throw new Error(runtime.warning ?? "The selected project is unavailable.");
      }

      if (runGeneration !== runLoadGenerationRef.current) return;
      if (useScanWorkStore.getState().active?.cancelling) {
        setCancelled(true);
        setPageStatus("source-scan", { label: "Scan cancelled", tone: "neutral" });
        return;
      }
      const result = await api.scanProject(
        buildSourceScanRequest(
          target,
          scanOptions,
          ignoreInvalidPolicy,
          rulePackFilesInput.split(",").map((entry) => entry.trim()).filter(Boolean),
        ),
        scanOperationId(ownership),
      );
      if (runGeneration !== runLoadGenerationRef.current || useScanWorkStore.getState().active?.id !== ownership) return;
      if (useScanWorkStore.getState().active?.cancelling || useScanWorkStore.getState().active?.terminalStatus === "cancelled") {
        setCancelled(true);
        setPageStatus("source-scan", { label: "Scan cancelled", tone: "neutral" });
        return;
      }
      setRun(result);
      setPagedRun(false);
      settledRevisionRef.current = { path: target, revision: useScanWorkStore.getState().recoveryRevision };
      scanInvocationRef.current = null;
      setSelectedFingerprint((current) =>
        current && result.findings.some((finding) => finding.fingerprint === current)
          ? current
          : null,
      );
      const saved = result.persistence.status === "saved";
      const incomplete = result.status === "incomplete";
      const completion = incomplete ? "Scan incomplete" : "Scan complete";
      setPageStatus("source-scan", {
        label: saved ? completion : `${completion}, not saved`,
        tone: !saved ? "error" : incomplete ? "warning" : "success",
        detail: `${result.summary.totalFindings} findings`,
      });

      push(
        saved && !incomplete ? "success" : "info",
        !saved
          ? `${completion} — ${result.summary.totalFindings} findings are available, but the run was not saved.`
          : incomplete
            ? `${completion} — ${result.summary.totalFindings} findings in ${fmtDuration(result.summary.durationMs)}; some selected files were not evaluated.`
            : `${completion} — ${result.summary.totalFindings} findings in ${fmtDuration(result.summary.durationMs)}`,
      );

      try {
        await refreshMetadata(result.projectId, runGeneration);
      } catch {
        push("info", "The scan completed, but project history could not be refreshed.");
      }
    } catch (error) {
      if (runGeneration !== runLoadGenerationRef.current) return;
      const normalized = normalizeCommandError(error);
      if (normalized.code === "scanCancelled") {
        setCancelled(true);
        setPageStatus("source-scan", { label: "Scan cancelled", tone: "neutral" });
        push("info", "Scan cancelled");
      } else {
        setOperationError(normalized);
        setOperationRetry(normalized.retryable ? { kind: "scan" } : null);
        setPageStatus("source-scan", { label: "Scan failed", tone: "error" });
        push("error", normalized.message);
      }
    } finally {
      if (scanInvocationRef.current === ownership) scanInvocationRef.current = null;
      releaseScan(ownership);
      void refreshScanWork();
      setRunning(false);
      cancellingRef.current = false;
      setCancelling(false);
      setProgress(null);
    }
  };

  const recheckFinding = async (finding: Finding) => {
    if (!run || !project || run.status !== "completed" || run.persistence.status !== "saved" || project.policy.status === "invalid" || finding.observationRunId !== run.runId || running || retryingSave || savingReview || unsavedRecheck) return;
    const original = pagedRun ? { ...run, findings: [finding] } : run;
    const generation = runLoadGenerationRef.current;
    const ownership = acquireScan("source", original.summary.path, "Rechecking finding");
    if (ownership === null) return;
    scanInvocationRef.current = ownership;
    const current = () => generation === runLoadGenerationRef.current && useScanWorkStore.getState().active?.id === ownership;
    setRunning(true);
    setProgress(null);
    setSelectedFingerprint(finding.fingerprint);
    setRecheck({ originalRunId: original.runId, fingerprint: finding.fingerprint, message: "Rechecking with the original saved scan options…" });
    let newRunId: string | undefined;
    let options: ScanOptions | undefined;
    try {
      const receipt = await api.recheckSourceRun(original.runId, original.projectId, scanOperationId(ownership));
      if (!current()) return;
      const result = receipt.run;
      if (result.projectId !== original.projectId || result.summary.path !== original.summary.path) throw new Error("The recheck response belongs to a different project.");
      if (result.status !== "completed" || result.runId === original.runId) throw new Error("The recheck did not produce a new completed run.");
      options = receipt.options;
      if (result.persistence.status === "notSaved") {
        setUnsavedRecheck({ original, finding, receipt });
        setRecheck({ originalRunId: original.runId, fingerprint: finding.fingerprint, options, message: "Recheck not evaluated: the completed recheck was not saved. Retry saving this receipt before comparison." });
        setPageStatus("source-scan", { label: "Recheck not saved", tone: "error" });
        return;
      }
      newRunId = result.runId;
      if (useScanWorkStore.getState().active?.cancelling) throw { code: "scanCancelled", message: "Recheck cancelled", retryable: false };
      const comparison = await api.compareSourceRuns(result.runId, original.runId, true);
      if (!current()) return;
      if (useScanWorkStore.getState().active?.cancelling) throw { code: "scanCancelled", message: "Recheck cancelled", retryable: false };
      const assessment = assessRecheck(original, finding, result, comparison);
      setRecheck({ originalRunId: original.runId, fingerprint: finding.fingerprint, newRunId, options, message: assessment.message });
      setPageStatus("source-scan", { label: "Recheck complete", tone: "neutral" });
      try { await refreshMetadata(result.projectId, generation); } catch { if (current()) push("info", "Recheck completed, but history could not be refreshed."); }
    } catch (error) {
      if (!current()) return;
      const normalized = normalizeCommandError(error);
      setRecheck({ originalRunId: original.runId, fingerprint: finding.fingerprint, newRunId, options, message: normalized.code === "scanCancelled" ? "Recheck cancelled. No absence conclusion was made." : `Recheck not evaluated. ${normalized.message}` });
      setPageStatus("source-scan", { label: "Recheck not evaluated", tone: "neutral" });
    } finally {
      if (scanInvocationRef.current === ownership) scanInvocationRef.current = null;
      releaseScan(ownership);
      void refreshScanWork();
      setRunning(false);
      setCancelling(false);
      cancellingRef.current = false;
      setProgress(null);
    }
  };

  const retryRecheckSave = async () => {
    if (!unsavedRecheck || retryingSave || loadingRunId || targetLoading) return;
    const { original, finding, receipt } = unsavedRecheck;
    if (run?.runId !== original.runId || run.projectId !== original.projectId || project?.projectId !== original.projectId || run.summary.path !== original.summary.path || receipt.run.persistence.status !== "notSaved") return;
    // Receipt lifetime follows the visible original; each attempt gets its own
    // transition generation so failed history loads do not strand recovery.
    const generation = runLoadGenerationRef.current;
    const ownership = acquireScan("source", original.summary.path, "Saving recheck");
    if (ownership === null) return;
    const current = () => generation === runLoadGenerationRef.current && useScanWorkStore.getState().active?.id === ownership;
    const context = { originalRunId: original.runId, fingerprint: finding.fingerprint, options: receipt.options };
    let savedRunId: string | undefined;
    setRetryingSave(true);
    try {
      const saved = await api.retrySourceRunSave(receipt.run.persistence.retryToken);
      if (!current()) return;
      if (saved.projectId !== receipt.run.projectId || saved.runId !== receipt.run.runId || saved.summary.path !== original.summary.path) {
        throw new Error("The save response belongs to a different recheck run.");
      }
      if (saved.status !== "completed" || saved.persistence.status !== "saved") {
        throw new Error("The recheck is still not saved. Retry saving the retained receipt.");
      }
      savedRunId = saved.runId;
      setUnsavedRecheck(null);
      reconcileSourceRunSave(original.summary.path, saved);
      if (useScanWorkStore.getState().active?.cancelling) throw { code: "scanCancelled", message: "Recheck cancelled", retryable: false };
      const comparison = await api.compareSourceRuns(saved.runId, original.runId, true);
      if (!current()) return;
      if (useScanWorkStore.getState().active?.cancelling) throw { code: "scanCancelled", message: "Recheck cancelled", retryable: false };
      const assessment = assessRecheck(original, finding, saved, comparison);
      setRecheck({ ...context, newRunId: saved.runId, message: assessment.message });
      setPageStatus("source-scan", { label: "Recheck complete", tone: "neutral" });
      try { await refreshMetadata(saved.projectId, generation); } catch { if (current()) push("info", "Recheck saved, but history could not be refreshed."); }
    } catch (error) {
      if (!current()) return;
      const normalized = normalizeCommandError(error);
      const message = normalized.code === "scanCancelled"
        ? "Recheck cancelled. No absence conclusion was made."
        : `${savedRunId ? "Recheck not evaluated" : "Recheck save failed"}. ${normalized.message}`;
      setRecheck({ ...context, newRunId: savedRunId, message });
      setPageStatus("source-scan", { label: savedRunId ? "Recheck not evaluated" : "Recheck not saved", tone: "error" });
    } finally {
      releaseScan(ownership);
      setRetryingSave(false);
    }
  };

  const cancel = async () => {
    if (cancellingRef.current) return;
    cancellingRef.current = true;
    setCancelling(true);
    const outcome = await cancelActiveScan();
    if (outcome === "requested") {
      push("info", "Cancelling scan…");
      return;
    }
    // The run publishes its own outcome: nothing was active, the backend had
    // already settled it, or the request failed and it keeps going.
    cancellingRef.current = false;
    setCancelling(false);
    if (outcome === "failed") push("error", "The scan could not be cancelled.");
  };

  const loadRun = async (runId: string, forceReload = false, done?: string) => {
    if (running || (runId === run?.runId && !forceReload)) return;
    const generation = ++runLoadGenerationRef.current;
    setLoadingRunId(runId);
    setSelectedFingerprint(null);
    setOperationError(null);
    setOperationRetry(null);
    try {
      const loaded = await api.loadSourceRunMetadata(runId);
      if (project && loaded.projectId !== project.projectId) throw new Error("Saved source run belongs to a different project.");
      if (generation !== runLoadGenerationRef.current) return;
      restoreMetadata(loaded);
      if (done) setReviewAnnouncement(done);
      setSelectedFingerprint(null);
    } catch (error) {
      if (generation === runLoadGenerationRef.current) {
        const normalized = normalizeCommandError(error);
        setOperationError(normalized);
        setOperationRetry(normalized.retryable ? { kind: "loadRun", runId } : null);
      }
    } finally {
      if (generation === runLoadGenerationRef.current) setLoadingRunId(null);
    }
  };

  const retrySave = async () => {
    if (!run || run.persistence.status !== "notSaved" || retryingSave) return;
    const requestedRun = run;
    const requestedPath = project?.canonicalPath ?? run.summary.path;
    const generation = runLoadGenerationRef.current;
    setRetryingSave(true);
    setOperationError(null);
    setOperationRetry(null);
    try {
      const saved = await api.retrySourceRunSave(run.persistence.retryToken);
      if (saved.projectId !== requestedRun.projectId || saved.runId !== requestedRun.runId) {
        throw new Error("The save response belongs to a different source run.");
      }
      if (saved.persistence.status !== "saved") throw new Error("The source run was not saved. Retry saving the current receipt.");
      reconcileSourceRunSave(requestedPath, saved);
      if (generation !== runLoadGenerationRef.current) return;
      setRun(saved);
      setPagedRun(false);
      push("success", "The scan run was saved to project history.");
      try {
        await refreshMetadata(saved.projectId, generation);
      } catch {
        push("info", "The run was saved, but project history could not be refreshed.");
      }
    } catch (error) {
      if (generation !== runLoadGenerationRef.current) return;
      const normalized = normalizeCommandError(error);
      setOperationError(normalized);
      setOperationRetry(normalized.retryable ? { kind: "save" } : null);
    } finally {
      setRetryingSave(false);
    }
  };

  /**
   * Reload the run after its reviews were recorded. They are already saved by
   * then, so a failure here is reported as a refresh failure with its own
   * Retry and never as a failed review. Returns what was loaded, or `null`.
   * `done` is what the caller announces when the refresh succeeds; the Retry
   * keeps it and announces it once its own reload succeeds, so the last thing
   * a screen reader hears is the outcome and not the failure before it.
   */
  const refreshAfterReview = async (
    runId: string,
    generation: number,
    couldNotLoad: string,
    done: string,
  ): Promise<SourceRunMetadata | null> => {
    try {
      return await api.loadSourceRunMetadata(runId);
    } catch (error) {
      if (generation === runLoadGenerationRef.current) {
        const normalized = normalizeCommandError(error);
        setOperationError({ ...normalized, message: couldNotLoad });
        setOperationRetry(normalized.retryable ? { kind: "loadRun", runId, done } : null);
      }
      return null;
    }
  };

  const saveReview = async (request: ReviewRequest) => {
    if (!run || savingReview) return;
    const requestedRunId = run.runId, generation = runLoadGenerationRef.current;
    setSavingReview(true);
    setReviewError(null);
    setOperationError(null);
    setOperationRetry(null);
    try {
      await api.saveFindingReview(request);
      if (generation !== runLoadGenerationRef.current) return;
      push("success", "Review saved.");
      const refreshed = await refreshAfterReview(
        run.runId,
        generation,
        "The review was saved, but refreshed results could not be loaded.",
        "Review saved and finding views refreshed.",
      );
      if (generation !== runLoadGenerationRef.current) return;
      if (!refreshed) {
        setReviewAnnouncement("Review saved, but refreshed results could not be loaded.");
        return;
      }
      if (refreshed.runId !== requestedRunId) return;
      restoreMetadata(refreshed);
      setSelectedFingerprint(request.fingerprint);
      setReviewAnnouncement("Review saved and finding views refreshed.");
      try {
        await refreshMetadata(refreshed.projectId);
      } catch {
        push("info", "The review was saved, but project totals could not be refreshed.");
      }
    } catch (error) {
      if (generation === runLoadGenerationRef.current) setReviewError(normalizeCommandError(error));
    } finally {
      setSavingReview(false);
    }
  };

  // Resetting a decision records a candidate review and reopens the queue.
  // Unlike the review form there is no panel to show an error inline, so it
  // surfaces as a toast.
  const resetReview = async (request: ReviewRequest) => {
    if (!run || savingReview) return;
    const requestedRunId = run.runId, generation = runLoadGenerationRef.current;
    setSavingReview(true);
    setReviewError(null);
    setOperationError(null);
    setOperationRetry(null);
    try {
      await api.deleteFindingReview(request);
      if (generation !== runLoadGenerationRef.current) return;
      const refreshed = await refreshAfterReview(
        run.runId,
        generation,
        "The decision was reset, but refreshed results could not be loaded.",
        "Review reset and finding views refreshed.",
      );
      if (generation !== runLoadGenerationRef.current) return;
      if (!refreshed) {
        setReviewAnnouncement("The decision was reset, but refreshed results could not be loaded.");
        return;
      }
      if (refreshed.runId !== requestedRunId) return;
      restoreMetadata(refreshed);
      setSelectedFingerprint(request.fingerprint);
      setReviewAnnouncement("Review reset and finding views refreshed.");
      push("success", "The decision was reset to candidate; it stays in the review history.");
      try {
        await refreshMetadata(refreshed.projectId);
      } catch {
        push("info", "The decision was reset, but project totals could not be refreshed.");
      }
    } catch (error) {
      const normalized = normalizeCommandError(error);
      if (generation === runLoadGenerationRef.current) setReviewError(normalized);
      push("error", `The decision could not be reset: ${normalized.message}`);
    } finally {
      setSavingReview(false);
    }
  };

  const reviewChanges = useReviewChanges(project?.canonicalPath ?? "", run, pagedRun);
  const pageQuery: SourceFindingsQuery = { ...query, newOnly: Boolean(query.newOnly && reviewChanges.hasBaseline), baselineRunId: reviewChanges.baseline === "automatic" ? null : reviewChanges.baseline, filePaths: reviewChanges.filePaths };
  const loadFindingsPage = useCallback((id: string, value: ResultPageQuery) => api.loadSourceRunPage(id, value as SourceFindingsQuery), []);
  const savedFindings = useServerPage<Finding, SourceFindingsPage>(pagedRun ? run?.runId ?? null : null, pageQuery, loadFindingsPage, run?.summary.totalFindings ?? 0, pageRevision);
  const findings = reviewChanges.findings;
  const localCounts = useMemo(() => countViews(findings), [findings]);
  const counts = pagedRun ? savedFindings.data?.viewCounts ?? { open: 0, otherScopes: 0, closed: 0, resolved: 0 } : localCounts;
  const localFiltered = useMemo(
    () =>
      sortFindings(
        filterFindings(findings, { ...query, newOnly: query.newOnly && reviewChanges.hasBaseline }),
        query.sort,
      ),
    [findings, query, reviewChanges.hasBaseline],
  );
  const filtered = loadingRunId ? NO_FINDINGS : pagedRun ? savedFindings.items : localFiltered;
  const findingsTotal = pagedRun ? savedFindings.data?.total ?? run?.summary.totalFindings ?? 0 : reviewChanges.allFindings.length;
  const filteredTotal = pagedRun ? savedFindings.total : filtered.length;
  const effectiveSelection = nextSelection(filtered, selectedFingerprint);
  const [selection, setSelection] = useState<Selection>(EMPTY_SELECTION);
  const [bulkSaving, setBulkSaving] = useState(false);
  const [bulkFailures, setBulkFailures] = useState(0);
  // The anchor for shift-extension is the last row toggled, not the last row
  // viewed — extending from something the reviewer merely looked at would
  // select a range they never indicated.
  const bulkAnchor = useRef<string | null>(null);

  // Filters are how a reviewer says "this class". When they change, anything no
  // longer on screen leaves the selection: applying a decision to findings the
  // reviewer can no longer see is the failure this prevents.
  useEffect(() => {
    setSelection((current) =>
      current.size === 0 ? current : pruneToVisible(current, filtered),
    );
  }, [filtered]);

  const toggleSelect = (fingerprint: string, extend: boolean) => {
    const anchor = bulkAnchor.current;
    setSelection((current) => {
      if (extend && anchor) return selectRange(current, filtered, anchor, fingerprint);
      return toggle(current, fingerprint);
    });
    bulkAnchor.current = fingerprint;
  };

  const applyBulkReview = async (requests: ReviewRequest[]) => {
    if (!run || bulkSaving) return;
    const requestedRunId = run.runId, generation = runLoadGenerationRef.current;
    setBulkSaving(true);
    setBulkFailures(0);
    setOperationError(null);
    setOperationRetry(null);
    try {
      // The backend caps a single bulk save at 1,000 requests; run each batch
      // in sequence and aggregate, so a large Select all records every finding
      // and a failure in any batch is surfaced alongside the others.
      const recorded: ReviewRecord[] = [];
      const failures: BulkReviewFailure[] = [];
      for (const batch of chunkBulkRequests(requests)) {
        const outcome = await api.saveFindingReviews(batch);
        if (generation !== runLoadGenerationRef.current) return;
        recorded.push(...outcome.recorded);
        failures.push(...outcome.failures);
      }
      setBulkFailures(failures.length);
      // The selection is cleared only on a clean run. After a partial one the
      // reviewer keeps their selection so they can see what they acted on.
      if (failures.length === 0) {
        setSelection(EMPTY_SELECTION);
        bulkAnchor.current = null;
        push("success", `${recorded.length} reviews recorded.`);
      } else {
        push(
          "info",
          `${recorded.length} recorded, ${failures.length} not applied.`,
        );
      }
      const refreshed = await refreshAfterReview(
        run.runId,
        generation,
        "The reviews were recorded, but refreshed results could not be loaded.",
        `${recorded.length} reviews recorded.`,
      );
      if (generation !== runLoadGenerationRef.current) return;
      if (!refreshed) {
        setReviewAnnouncement(
          `${recorded.length} reviews recorded, but refreshed results could not be loaded.`,
        );
        return;
      }
      if (refreshed.runId !== requestedRunId) return;
      restoreMetadata(refreshed);
      setReviewAnnouncement(`${recorded.length} reviews recorded.`);
    } catch (error) {
      if (generation === runLoadGenerationRef.current) setReviewError(normalizeCommandError(error));
    } finally {
      setBulkSaving(false);
    }
  };
  const selectedFinding =
    filtered.find((finding) => finding.fingerprint === effectiveSelection) ?? null;
  const hasExplicitSelection =
    selectedFingerprint !== null && selectedFingerprint === effectiveSelection;
  /** First condition that blocks a recheck, in the gate's own order, so the
   * disabled control can state its actual reason instead of staying silent. */
  const recheckBlockReason = run
    ? activeWork
      ? "A scan is already running"
      : unsavedRecheck
        ? "The previous recheck is still being saved"
        : targetLoading
          ? "The project target is still loading"
          : retryingSave
            ? "A run save is being retried"
            : savingReview
              ? "A review is being saved"
              : project?.policy.status === "invalid"
                ? "The project policy is invalid"
                : run.status !== "completed"
                  ? "Recheck needs a completed run"
                  : run.persistence.status !== "saved"
                    ? "Recheck needs a durably saved run"
                    : selectedFinding && selectedFinding.observationRunId !== run.runId
                      ? "The finding belongs to a different run than the displayed one"
                      : undefined
    : undefined;
  const localLanguages = useMemo(() => {
    const values = new Set<string>();
    for (const finding of findings) {
      if (finding.language) values.add(finding.language);
    }
    return Array.from(values).sort();
  }, [findings]);

  const languages = pagedRun ? savedFindings.data?.languages ?? [] : localLanguages;

  const copyJson = async () => {
    if (!run) return;
    const requestedRun = run;
    setCopyingJson(true);
    try {
      const complete = pagedRun ? await api.loadSourceRun(requestedRun.runId) : requestedRun;
      if (complete.runId !== requestedRun.runId || complete.projectId !== requestedRun.projectId) throw new Error("Complete report belongs to a different run.");
      const report = {
        tool: "oxAudit",
        exportedAt: new Date().toISOString(),
        projectId: run.projectId,
        runId: run.runId,
        baselineRunId: run.baselineRunId,
        status: run.status,
        summary: run.summary,
        findings: sanitizeExport(complete.findings),
      };
      if (!navigator.clipboard) throw new Error("Clipboard API unavailable");
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      push("success", "Redacted scan report copied to clipboard.");
    } catch {
      push("error", "The complete report could not be copied.");
    } finally { setCopyingJson(false); }
  };

  const copyFinding = async (finding: Finding) => {
    try {
      if (!navigator.clipboard) throw new Error("Clipboard API unavailable");
      await navigator.clipboard.writeText(
        JSON.stringify(sanitizeExport([finding])[0], null, 2),
      );
      push("success", "Redacted finding copied to clipboard.");
    } catch {
      push("error", "Clipboard unavailable.");
    }
  };

  const openFile = (finding: Finding) => {
    if (!run) return;
    void api.openScanFinding(run.summary.path, finding.filePath, finding.line, finding.column).catch((error) => {
      push("error", typeof error === "string" ? error : normalizeCommandError(error).message);
    });
  };

  const clearFilters = () => {
    reviewChanges.setPathMode("all");
    setQuery((current) => ({ ...DEFAULT_QUERY, view: current.view }));
    setSelectedFingerprint(null);
  };

  const recorded = run ? sourceEvidence(run) : null;
  // The findings come first. What limits them comes before that, so nobody
  // reads a partial or empty list as the whole answer.
  const evidenceFirst = Boolean(recorded && (recorded.caveats.length > 0 || running || cancelled || operationError || findingsTotal === 0));
  const evidence = run && recorded && (
    <EvidenceSummary label="Source" evidence={recorded} running={running} cancelling={cancelling}
        operation={cancelled ? "Latest operation cancelled" : operationError && operationRetry?.kind === "scan" ? "Latest operation failed" : null}>
        <p>Target: <span className="break-all font-mono">{run.summary.path}</span></p>
        {!pagedRun && <p>Analysis tiers on recorded findings: {run.findings.filter(finding => finding.analysis === "syntax").length} syntax · {run.findings.filter(finding => finding.analysis === "text").length} text · {run.findings.filter(finding => finding.analysis === "unknown").length} unknown. These counts describe findings, not coverage of every file.</p>}
        {run.baselineRunId && <p>Baseline run: <span className="break-all font-mono">{run.baselineRunId}</span></p>}
      </EvidenceSummary>
  );

  const scanUnavailable =
    !scanOptions.values.scanSecrets && !scanOptions.values.scanVulnerabilities;

  return (
    <ToolPage
      title="Source Scan"
      description="Scan a local project, compare durable runs, and record review decisions without exposing secret material."
      context={project ? <span className="font-mono text-[10px] text-text-muted">{project.displayName}</span> : undefined}
    >
      <SourceTargetPanel
        path={path}
        recentProjects={recentProjects}
        project={project}
        options={scanOptions}
        running={running}
        blocked={Boolean(activeWork)}
        cancelling={cancelling || Boolean(activeWork?.owner === "source" && activeWork.cancelling)}
        dropping={false}
        progress={progress}
        onPathChange={changePath}
        onOptionChange={updateScanOption}
        rulePackFiles={rulePackFilesInput}
        onRulePackFilesChange={setRulePackFilesInput}
        onRun={(ignoreInvalidPolicy) => void runScan(ignoreInvalidPolicy)}
        onCancel={() => void cancel()}
      />
      {project && <ReviewChangesPanel paged={pagedRun} review={pagedRun ? { ...reviewChanges, counts: savedFindings.data?.diffCounts ?? reviewChanges.counts, comparisonLoading: savedFindings.loading, comparisonError: savedFindings.error, hasBaseline: reviewChanges.hasBaseline && !savedFindings.error } : reviewChanges} run={run} runs={runs} newOnly={Boolean(query.newOnly)} onNewOnly={newOnly => setQuery(current => ({ ...current, newOnly }))} />}
      <RunTimeline
        kind="source"
        running={running}
        hasCompletedResult={run?.status === "completed"}
        title="Scanning source"
        progress={progress?.phase ? {
          operationId: progress.operationId,
          phase: progress.phase,
          label: progress.phase === "walking" ? "Walking the project folder" : progress.phase === "scanning" ? "Scanning files" : progress.phase === "exploitation-signal" ? "Checking exploitation signals" : progress.phase,
          done: progress.done, total: progress.total,
          unit: progress.phase === "scanning" ? "files" : undefined,
          detail: progress.file,
        } : null}
      />

      {!scanOptions.resolved && (
        <InlineState tone="running" compact title="Loading scan defaults" description="Run scan becomes available after local settings finish loading." />
      )}
      {settingsLoadError && settings === null && scanOptions.resolved && (
        <InlineState tone="unavailable" compact title="Using fallback scan defaults" description="Local settings could not be loaded. The displayed controls are the exact options that will be submitted." />
      )}
      {recentUnavailable && (
        <InlineState tone="unavailable" compact title="Recent targets are unavailable" description="You can still inspect a folder and run a scan." />
      )}
      {targetLoading && (
        <InlineState tone="running" compact title="Inspecting project" description="Loading policy status, saved options, and the latest completed run." />
      )}
      {targetError && !targetLoading && (
        <OperationError
          error={targetError}
          title="The project could not be inspected"
          onRetry={targetError.retryable ? () => { settledRevisionRef.current = null; setLoadVersion((value) => value + 1); } : undefined}
        />
      )}
      {operationError && !running && (
        <OperationError
          error={operationError}
          title="The operation could not be completed"
          onRetry={operationRetry ? () => {
            if (operationRetry.kind === "scan") void runScan(false);
            if (operationRetry.kind === "save") void retrySave();
            if (operationRetry.kind === "loadRun") void loadRun(operationRetry.runId, true, operationRetry.done);
          } : undefined}
        />
      )}
      {cancelled && !running && <ScanCancelled hasPreviousResults={Boolean(run)} />}

      {project && run && (
        <MetricGrid label="Scan summary" minTile={190}>
                <MetricTile icon={<Files size={16} aria-hidden="true" />} label="Files" value={run.summary.filesSkipped > 0 ? `${run.summary.filesScanned.toLocaleString()} · ${run.summary.filesSkipped.toLocaleString()} skipped` : run.summary.filesScanned.toLocaleString()} />
                <MetricTile icon={<KeyRound size={16} aria-hidden="true" />} label="Secrets" value={run.summary.secretsFound.toLocaleString()} />
                <MetricTile icon={<Bug size={16} aria-hidden="true" />} label="Vulnerabilities" value={run.summary.vulnerabilitiesFound.toLocaleString()} />
                <MetricTile icon={<ShieldAlert size={16} aria-hidden="true" />} label="Critical / High" value={`${run.summary.critical} / ${run.summary.high}`} attention={run.summary.critical + run.summary.high > 0} />
                <MetricTile icon={<Timer size={16} aria-hidden="true" />} label="Scanned" value={`${fmtBytes(run.summary.bytesScanned)} · ${fmtDuration(run.summary.durationMs)}`} />
              </MetricGrid>
      )}

      {evidenceFirst && evidence}

      {run?.persistence.status === "notSaved" && (
        <InlineState
          tone="unavailable"
          title="Scan complete, but history was not saved"
          description="The results remain available in this window. Retry before closing oxAudit if you want this run in project history."
          action={
            <Button type="button" onClick={() => void retrySave()} variant="primary" size="md" disabled={retryingSave}>
              <RotateCcw size={13} aria-hidden="true" />
              {retryingSave ? "Saving…" : "Retry save"}
            </Button>
          }
        />
      )}

      {recheck && recheck.originalRunId === run?.runId && (
        <section aria-label="Finding recheck outcome" className="my-3 surface-card p-4 text-[12px] text-text-secondary">
          <p role="status">{recheck.message}</p>
          <p className="mt-2 break-all font-mono">Original fingerprint: {recheck.fingerprint}</p>
          <div className="mt-2 flex gap-3">
            <Button onClick={() => { setSelectedFingerprint(recheck.fingerprint); setQuery(DEFAULT_QUERY); reviewChanges.setBaseline("automatic"); reviewChanges.setPathMode("all"); }} variant="outline">Original run {recheck.originalRunId}</Button>
            {unsavedRecheck && <Button onClick={() => void retryRecheckSave()} disabled={Boolean(activeWork || retryingSave || loadingRunId || targetLoading)} variant="primary">{retryingSave ? "Saving recheck…" : "Retry recheck save"}</Button>}
            {recheck.newRunId && <Button onClick={() => void loadRun(recheck.newRunId!)} aria-label={`Open recheck run ${recheck.newRunId}`} variant="outline">Recheck run {recheck.newRunId}</Button>}
          </div>
          {recheck.options && <details className="mt-2"><summary>Captured scan options</summary><pre className="mt-2 whitespace-pre-wrap break-all">{JSON.stringify(recheck.options, null, 2)}</pre></details>}
          <p className="mt-2">Original evidence is retained. Recheck is a scan observation and does not change the review decision.</p>
        </section>
      )}
      {run && findingsTotal > 0 && (
        <section aria-label="Source scan results" className="overflow-hidden surface-card">
          <ResultViewTabs
            value={query.view}
            counts={counts}
            loading={pagedRun && savedFindings.loading}
            onChange={(view) => {
              setQuery((current) => ({ ...current, view }));
              setSelectedFingerprint(null);
            }}
          />
          <ResultsToolbar
            countLabel={pagedRun && savedFindings.loading ? `Loading this view · ${findingsTotal} total` : pagedRun && savedFindings.error ? `This view is unavailable · ${findingsTotal} total` : `${filteredTotal} in this view · ${findingsTotal} total`}
            filters={
              <>
                <Select aria-label="Finding category" value={query.category} onChange={(event) => setQuery((current) => ({ ...current, category: event.target.value as ResultsQuery["category"] }))} variant="compact">
                  <option value="all">All categories</option>
                  <option value="secret">Secrets</option>
                  <option value="vulnerability">Vulnerabilities</option>
                </Select>
                <Select aria-label="Finding severity" value={query.severity} onChange={(event) => setQuery((current) => ({ ...current, severity: event.target.value as ResultsQuery["severity"] }))} variant="compact">
                  {SEVERITIES.map((severity) => <option key={severity} value={severity}>{severity === "all" ? "All severities" : severity}</option>)}
                </Select>
                <Select aria-label="Finding scope" value={query.scope} onChange={(event) => setQuery((current) => ({ ...current, scope: event.target.value as ResultsQuery["scope"] }))} variant="compact">
                  {SCOPES.map((scope) => <option key={scope} value={scope}>{scope === "all" ? "All scopes" : scope}</option>)}
                </Select>
                <Select aria-label="Finding language" value={query.language} onChange={(event) => setQuery((current) => ({ ...current, language: event.target.value }))} variant="compact">
                  <option value="all">All languages</option>
                  {languages.map((language) => <option key={language} value={language}>{language}</option>)}
                </Select>
                <Select aria-label="Sort findings" value={query.sort} onChange={(event) => setQuery((current) => ({ ...current, sort: event.target.value as ResultsQuery["sort"] }))} variant="compact">
                  <option value="severity">Sort: severity</option>
                  <option value="file">Sort: file</option>
                  <option value="rule">Sort: rule</option>
                </Select>
              </>
            }
            search={
              <SearchField
                aria-label="Search findings"
                wrapperClassName="w-48"
                value={query.search}
                onChange={(event) => setQuery((current) => ({ ...current, search: event.target.value }))}
                placeholder="Search findings…"
              />
            }
            actions={
              <Button type="button" onClick={() => void copyJson()} disabled={copyingJson} variant="outline" size="md">
                <Clipboard size={13} aria-hidden="true" />
                {copyingJson ? "Loading complete report…" : "Copy JSON"}
              </Button>
            }
          />

          {pagedRun && <ServerPageState page={savedFindings} />}
          <div id="source-results-panel" role="tabpanel" aria-labelledby={`source-results-tab-${query.view}`}>
            {filtered.length > 0 || pagedRun && (savedFindings.loading || savedFindings.error || loadingRunId) ? (
              <SplitWorkspace
                panelId="source-findings"
                listLabel="Findings"
                detailLabel="Finding detail"
                hasSelection={hasExplicitSelection}
                onBackToList={() => setSelectedFingerprint(null)}
                list={
                  <>
                    <FindingList
                      findings={filtered}
                      serverPagination={pagedRun ? savedFindings : undefined}
                      selectedFingerprint={effectiveSelection}
                      onSelect={setSelectedFingerprint}
                      selection={selection}
                      onToggleSelect={toggleSelect}
                    />
                    <BulkReviewBar
                      projectId={run.projectId}
                      visible={filtered}
                      selection={selection}
                      saving={bulkSaving}
                      failures={bulkFailures}
                      onClear={() => {
                        setSelection(EMPTY_SELECTION);
                        bulkAnchor.current = null;
                        setBulkFailures(0);
                      }}
                      onSelectAll={() => setSelection(selectAll(filtered))}
                      onApply={applyBulkReview}
                    />
                  </>
                }
                detail={selectedFinding ? (
                  <FindingDetail
                    onRecheck={recheckFinding}
                    recheckDisabled={Boolean(recheckBlockReason)}
                    recheckDisabledReason={recheckBlockReason}
                    projectId={run.projectId}
                    finding={selectedFinding}
                    savingReview={savingReview}
                    reviewError={reviewError}
                    onSaveReview={saveReview}
                    onResetReview={resetReview}
                    onCopy={(finding) => void copyFinding(finding)}
                    onOpenFile={openFile}
                  />
                ) : <InlineState tone="empty" title="Select a finding" compact />}
              />
            ) : pagedRun && (savedFindings.loading || savedFindings.error) ? null : (
              <InlineState
                tone="empty"
                title="No findings match this view and its filters"
                description="Change the Git path or baseline filter, widen category, severity, scope, or language, or clear all filters."
                action={<Button type="button" onClick={clearFilters} variant="outline" size="md">Clear filters</Button>}
              />
            )}
          </div>
        </section>
      )}

      {run && findingsTotal === 0 && (
        <InlineState
          tone="empty"
          title="No findings detected"
          description={`No findings were detected in ${run.summary.filesScanned} scanned files; ${run.summary.filesSkipped} files were skipped. This does not establish that unscanned files are safe.`}
          action={<Button type="button" onClick={() => void copyJson()} disabled={copyingJson} variant="outline" size="md"><Clipboard size={13} aria-hidden="true" />Copy JSON</Button>}
        />
      )}

      {!evidenceFirst && evidence}
      {project && (
        <div className="grid items-start gap-4 min-[980px]:grid-cols-[minmax(0,1fr)_20rem]">
          <div className="grid gap-4">
            <SeverityTrend runs={runs} />
            {!run && runLoadError ? (
              <InlineState
                tone="unavailable"
                title="Saved results unavailable"
                description={runLoadError}
                action={<Button variant="outline" onClick={() => { settledRevisionRef.current = null; setLoadVersion((value) => value + 1); }}>Retry loading saved results</Button>}
              />
            ) : !run ? (
              <InlineState tone="idle" title="Project ready" description="No completed source scan has been saved for this project yet." />
            ) : null}
          </div>
          <RunHistory
            runs={runs}
            selectedRunId={run?.runId ?? null}
            loadingRunId={loadingRunId}
            running={running}
            onSelect={(runId) => void loadRun(runId)}
          />
        </div>
      )}

      {!run && !project && !targetLoading && !targetError && !scanUnavailable && (
        <InlineState tone="idle" title="Choose a project to begin" description="Browse, paste a path, or drop a project folder. oxAudit will restore its latest completed run automatically." />
      )}
      {!run && running && !progress && (
        <InlineState tone="running" title="Starting source scan" description="Preparing the selected project." />
      )}

      <p className="sr-only" aria-live="polite">{reviewAnnouncement}</p>
    </ToolPage>
  );
}

function OperationError({
  error,
  title,
  onRetry,
}: {
  error: CommandError;
  title: string;
  onRetry?: () => void;
}): JSX.Element {
  return (
    <InlineState
      tone="error"
      compact
      title={title}
      description={error.message}
      action={
        <>
          {onRetry && <Button type="button" onClick={onRetry} variant="danger" size="md">Retry</Button>}
          {error.detail && (
            <details className="text-[11px] text-text-muted">
              <summary className="cursor-pointer hover:text-text-primary">Details</summary>
              <p className="selectable mt-2 max-w-prose whitespace-pre-wrap rounded-sm border border-border bg-surface-primary p-2 font-mono text-[11px] text-text-muted">{error.detail}</p>
            </details>
          )}
        </>
      }
    />
  );
}

function ScanCancelled({ hasPreviousResults }: { hasPreviousResults: boolean }): JSX.Element {
  return (
    <InlineState
      tone="idle"
      compact
      title="Scan cancelled"
      description={hasPreviousResults ? "The previous results are still available." : "No results were changed. You can run the scan again when ready."}
    />
  );
}
