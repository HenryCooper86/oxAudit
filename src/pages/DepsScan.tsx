import { PolicyDismissedBadge } from "../components/PolicyDismissedBadge";
import { phaseProgress } from "../features/runs/nativeProgress";
import { acquireScan, cancelActiveScan, detachScan, refreshScanWork, releaseScan, scanOperationId, useScanWorkStore } from "../features/project-home/coordinator";
import { useCallback, useEffect, useMemo, useRef, useState, type JSX } from "react";
import { listen, type UnlistenFn } from "../lib/events";
import { openUrl } from "../lib/opener";
import { Ban, Boxes, Bug, ExternalLink, FileText, Package, PackageSearch, Play, Search, ShieldAlert } from "lucide-react";
import { TargetInput } from "../components/workbench/TargetInput";
import { SeverityBadge } from "../components/SeverityBadge";
import { InlineState } from "../components/workbench/InlineState";
import { ResultsToolbar } from "../components/workbench/ResultsToolbar";
import { ResultPagination } from "../components/workbench/ResultPagination";
import { useCanonicalPage, useServerPage } from "../lib/serverPagination";
import { ServerPageState } from "../components/workbench/ServerPageState";
import type { Pagination } from "../lib/pagination";
import { usePagination } from "../lib/pagination";
import { SplitWorkspace } from "../components/workbench/SplitWorkspace";
import { TargetBar } from "../components/workbench/TargetBar";
import { ToolPage } from "../components/workbench/ToolPage";
import { api } from "../lib/api";
import { errorMessage, normalizeCommandError } from "../lib/commandError";
import { resolveRuntimeProject } from "../lib/assistantSessions";
import { CANONICAL_RUNS_WINDOW, latestCompletedRun, normalizedTarget } from "../lib/durableRuns";
import { fmtDate } from "../lib/format";
import { useAppStore, useToastStore } from "../lib/stores";
import type { CanonicalRun, DependencyScanResult, LockfileInfo, Vulnerability, ResultPageQuery } from "../lib/types";
import { Button, Input, MetricGrid, MetricTile, SearchField, Switch } from "../components/ui";
import { RunTimeline } from "../features/runs/RunTimeline";
import { dependencyEvidence, EvidenceSummary } from "../features/runs/EvidenceSummary";

import { upgradeGroups, vulnerabilityKey } from "../features/dependencies/decisions";
import { UpgradeDecisions } from "../features/dependencies/UpgradeDecisions";
type LockfilePreview = Omit<LockfileInfo, "packages"> & { packages: number | null };
// One empty list for every render, so memoized filters keyed on it stay cached.
const NO_VULNERABILITIES: Vulnerability[] = [];
function previewFromResult(result: DependencyScanResult): LockfilePreview[] {
  const counts = new Map<string, number>();
  const inventoryAvailable = Array.isArray(result.dependencies)
    && result.dependencies.length === result.summary.packagesFound;
  if (inventoryAvailable) {
    for (const dependency of result.dependencies) {
      counts.set(dependency.lockfile, (counts.get(dependency.lockfile) ?? 0) + 1);
    }
  }
  return result.summary.lockfilesFound.map(path => ({
    path,
    kind: path.split(/[\\/]/).pop() ?? "?",
    packages: inventoryAvailable ? counts.get(path) ?? 0 : null,
  }));
}
type FailedOperation = "discovery" | "check";
type HistoryStatus = "loading" | "ready" | "empty" | "error";

export function DepsScanPage() {
  const publishActiveProject = useAppStore((state) => state.setActiveProject);
  const ownRuntimeUpdate = useRef(false);
  const activeWork = useScanWorkStore(state => state.active);
  const recoveryRevision = useScanWorkStore(state => state.recoveryRevision);
  const setActiveProjectStore = useCallback((value: string | null) => {
    if (useAppStore.getState().activeProject === value) return;
    ownRuntimeUpdate.current = true;
    publishActiveProject(value);
    ownRuntimeUpdate.current = false;
  }, [publishActiveProject]);
  const setPageStatus = useAppStore((state) => state.setPageStatus);
  const clearPageStatus = useAppStore((state) => state.clearPageStatus);
  const activeProject = useAppStore((state) => state.activeProject);
  const push = useToastStore((state) => state.push);

  const [path, setPath] = useState(activeProject ?? useAppStore.getState().selectedProject ?? "");
  // Draft edits suspend history reads. Checks and explicit project selections
  // restore them; discovery keeps its fresh inventory instead of an older run.
  const draftEditedRef = useRef(false);
  const [localRunning, setRunning] = useState(false);
  const running = localRunning || activeWork?.owner === "dependencies";
  const [discovering, setDiscovering] = useState(false);
  const [preview, setPreview] = useState<LockfilePreview[] | null>(null);
  const [historyReload, setHistoryReload] = useState(0);
  const [handoffResult, setHandoffResult] = useState<DependencyScanResult | null>(null);
  const handoffRevisionRef = useRef(recoveryRevision);
  const [result, setResult] = useState<DependencyScanResult | null>(null);
  const [receipt, setReceipt] = useState<CanonicalRun | null>(null);
  const [savedVulnerabilityTotal, setSavedVulnerabilityTotal] = useState(0);
  // Decisions load by saved run ID; target edits already clear the receipt.
  const decisionKey = JSON.stringify(receipt?.id ?? null);
  const [decisionOwner, setDecisionOwner] = useState({ key: decisionKey, generation: 0 });
  let owner = decisionOwner;
  if (decisionOwner.key !== decisionKey) { owner = { key: decisionKey, generation: decisionOwner.generation + 1 }; setDecisionOwner(owner); }
  const [decisionRequest, setDecisionRequest] = useState<{ key: string; generation: number; data?: DependencyScanResult; loading: boolean; error: string | null } | null>(null);
  const ownedDecision = decisionRequest?.key === owner.key && decisionRequest.generation === owner.generation ? decisionRequest : null;
  const completeDecisions = ownedDecision?.data && receipt ? { runId: receipt.id, data: ownedDecision.data } : null;
  const decisionsLoading = ownedDecision?.loading ?? false;
  const decisionsError = ownedDecision?.error ?? null;
  const [attempt, setAttempt] = useState<CanonicalRun | null>(null);
  const [operationState, setOperationState] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [failedOperation, setFailedOperation] = useState<FailedOperation | null>(null);
  // Status publication reads the latest attempt without making errors trigger
  // another history request during explicit discovery or its retry.
  const preserveOperationStatus = useRef(false);
  preserveOperationStatus.current = Boolean(operationState || error);
  const [phase, setPhase] = useState<string | null>(null);
  const [progress, setProgress] = useState<{ operationId?: string; phase: string; done?: number; total?: number } | null>(null);
  const [progressBridgeAvailable, setProgressBridgeAvailable] = useState<boolean | null>(null);
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [offline, setOffline] = useState(false);
  const [useAdvisoryDb, setUseAdvisoryDb] = useState(false);
  const [advisoryDbPath, setAdvisoryDbPath] = useState("");
  const [historyStatus, setHistoryStatus] = useState<HistoryStatus | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [advisoryLookup, setAdvisoryLookup] = useState<{ status: "loading" | "error"; error: string | null } | null>(null);

  const unlistenRef = useRef<UnlistenFn | null>(null);
  const discoveryRequestRef = useRef(0);
  const historyRequestRef = useRef(0);
  const advisoryLookupRef = useRef(0);
  const scanInvocationRef = useRef<{ ownership: number; requestId: number } | null>(null);
  const ownsCurrentInvocation = useCallback(() => {
    const invocation = scanInvocationRef.current;
    return invocation !== null
      && invocation.requestId === discoveryRequestRef.current
      && useScanWorkStore.getState().active?.id === invocation.ownership;
  }, []);

  useEffect(() => {
    const requestedPath = path.trim();
    const requestId = ++historyRequestRef.current;
    if (!requestedPath || running) return;
    // A draft target performs no saved-history work: no fetches and no state
    // transitions until an explicit action commits it.
    if (draftEditedRef.current) return;
    if (handoffResult && handoffResult.summary.path === requestedPath && handoffRevisionRef.current === recoveryRevision) {
      setResult(handoffResult);
      setReceipt(null);
      setAttempt(null);
      setPreview(previewFromResult(handoffResult));
      setHistoryStatus("ready");
      setHistoryError(null);
      return;
    }

    setHistoryStatus("loading");
    setHistoryError(null);
    void (async () => {
      try {
        const runs = await api.listCanonicalRuns("dependencies", CANONICAL_RUNS_WINDOW);
        if (requestId !== historyRequestRef.current) return;
        const saved = latestCompletedRun(runs, "dependencies", requestedPath);
        if (!saved) {
          if (runs.length >= CANONICAL_RUNS_WINDOW) {
            // The window was full, so the project's run may be older than the
            // newest ones: a truncated history, not a known-empty one.
            setHistoryStatus("error");
            setHistoryError(`Only the most recent ${runs.length} dependency runs were checked; an older saved result for this project may exist.`);
            return;
          }
          setHistoryStatus("empty");
          return;
        }
        setAttempt(runs.filter(run => run.kind === "dependencies" && normalizedTarget(run.targetLabel) === normalizedTarget(requestedPath)).sort((a, b) => b.updatedAtMs - a.updatedAtMs || b.id.localeCompare(a.id))[0] ?? null);
        // Reconcile against durable history, but do not replace this run's
        // complete live inventory with its summary-only saved projection.
        if (handoffResult?.summary.runId === saved.id) {
          setResult(handoffResult);
          setReceipt(null);
          setPreview(previewFromResult(handoffResult));
          setHistoryStatus("ready");
          return;
        }
        const metadata = await api.loadCanonicalProjectionMetadata<DependencyScanResult>(saved.id);
        if (requestId !== historyRequestRef.current) return;
        const restored = metadata.projection;
        setResult(restored);
        setReceipt(saved);
        setSavedVulnerabilityTotal(metadata.sections.vulnerabilities ?? 0);
        setPreview(previewFromResult(restored));
        setHistoryStatus("ready");
        if (!preserveOperationStatus.current) {
          setPageStatus("deps-scan", {
            label: `Saved dependency results · ${restored.summary.vulnerabilitiesFound} vulnerabilities`,
            tone: "success",
          });
        }
      } catch (cause) {
        if (requestId !== historyRequestRef.current) return;
        // History is a convenience surface. A missing/corrupt saved projection
        // must never prevent a fresh scan from running, but the failure is
        // surfaced with an in-page retry instead of vanishing.
        setHistoryStatus("error");
        setHistoryError(normalizeCommandError(cause).message);
      }
    })();
    return () => { historyRequestRef.current += 1; };
  }, [handoffResult, historyReload, path, recoveryRevision, running, setPageStatus]);
  useEffect(() => {
    let disposed = false;
    const register = async () => {
      try {
        const unlisten = await listen<{ operationId?: string; phase: string; done?: number; total?: number }>("deps://progress", (event) => {
          const active = useScanWorkStore.getState().active;
          const parsed = phaseProgress(event.payload, ["parsing", "querying-osv", "loading-cache", "matching-local", "exploitation-signal"]);
          if (!disposed && parsed && active?.owner === "dependencies" && !active.terminalStatus && (parsed.operationId === active.operationId || (!parsed.operationId && ownsCurrentInvocation()))) {
            setPhase(parsed.phase);
            setProgress({ ...parsed, operationId: active.operationId });
          }
        });
        if (disposed) {
          unlisten();
        } else {
          setProgressBridgeAvailable(true);
          unlistenRef.current = unlisten;
        }
      } catch {
        if (!disposed) setProgressBridgeAvailable(false);
      }
    };

    void register();
    return () => {
      disposed = true;
      discoveryRequestRef.current += 1;
      historyRequestRef.current += 1;
      if (scanInvocationRef.current) detachScan(scanInvocationRef.current.ownership);
      unlistenRef.current?.();
      unlistenRef.current = null;
    };
  }, [ownsCurrentInvocation]);

  useEffect(() => {
    if (!running || !ownsCurrentInvocation()) return;
    setPageStatus("deps-scan", {
      label: "Checking dependencies",
      tone: "running",
      detail: phase === "parsing" ? "Parsing lockfiles" : phase === "querying-osv" ? "Querying OSV" : phase === "loading-cache" ? "Loading cached advisories" : undefined,
    });
  }, [ownsCurrentInvocation, phase, running, setPageStatus]);

  const changeAdvisoryDb = useCallback((enabled: boolean) => {
    setUseAdvisoryDb(enabled);
    advisoryLookupRef.current += 1;
    if (!enabled || advisoryDbPath.trim()) {
      setAdvisoryLookup(null);
      return;
    }
    const requestId = advisoryLookupRef.current;
    setAdvisoryLookup({ status: "loading", error: null });
    api.defaultAdvisoryDbPath().then((defaultPath) => {
      if (requestId !== advisoryLookupRef.current) return;
      setAdvisoryLookup(null);
      setAdvisoryDbPath((current) => current || defaultPath);
    }).catch((cause) => {
      if (requestId !== advisoryLookupRef.current) return;
      // The field stays editable, but a failed lookup is surfaced: the enabled
      // option must never silently fall back to `advisoryDbPath: null`.
      setAdvisoryLookup({ status: "error", error: normalizeCommandError(cause).message });
    });
  }, [advisoryDbPath]);

  const changePath = useCallback((nextPath: string) => {
    if (nextPath === path) return;
    draftEditedRef.current = true;
    discoveryRequestRef.current += 1;
    historyRequestRef.current += 1;
    setHandoffResult(null);
    setPath(nextPath);
    setDiscovering(false);
    setPreview(null);
    setResult(null);
    setReceipt(null);
    setAttempt(null);
    setHistoryStatus(null);
    setHistoryError(null);
    setOperationState(null);
    setError(null);
    setFailedOperation(null);
    setProgress(null);
    setPhase(null);
    setSelectedKey(null);
    setQuery("");
    if (useAppStore.getState().pageStatus["deps-scan"]) clearPageStatus("deps-scan");
    // Target edits stay local. Find/Check activate and persist the project.
  }, [path, clearPageStatus]);

  useEffect(() => {
    const applyHandoff = () => {
      const handoff = useAppStore.getState().projectHandoff;
      if (handoff?.page === "deps-scan") {
        changePath(handoff.path);
        draftEditedRef.current = false;
        handoffRevisionRef.current = useScanWorkStore.getState().recoveryRevision;
        setHandoffResult(handoff.dependencyResult ?? null);
        historyRequestRef.current += 1;
        // Same-path handoffs must replace the invalidated request even when
        // there is no in-memory receipt and the path itself did not change.
        setHistoryReload(value => value + 1);
        useAppStore.setState({ projectHandoff: null });
      }
    };
    applyHandoff();
    return useAppStore.subscribe((state, previous) => {
      if (state.projectHandoff !== previous.projectHandoff) applyHandoff();
      else if (!ownRuntimeUpdate.current && state.activeProject !== previous.activeProject && state.activeProject) {
        // External selection is a commitment, not a draft.
        changePath(state.activeProject);
        draftEditedRef.current = false;
        setHistoryReload(value => value + 1);
      }
    });
  }, [changePath]);

  const findLockfiles = async () => {
    if (!path || running || discovering) return;
    const requestId = ++discoveryRequestRef.current;
    historyRequestRef.current += 1;
    // Discovery invalidates any pending history restore; its status must not
    // linger as a loading/empty claim the discarded request can never settle.
    setHistoryStatus(null);
    setHistoryError(null);
    const requestedPath = path;
    setDiscovering(true);
    setError(null);
    setFailedOperation(null);
    setPageStatus("deps-scan", { label: "Finding lockfiles", tone: "running" });
    try {
      const runtime = await resolveRuntimeProject(
        requestedPath,
        api.setActiveProject,
      );
      if (requestId !== discoveryRequestRef.current) return;
      setActiveProjectStore(runtime.runtimePath);
      if (runtime.runtimePath !== requestedPath) {
        throw new Error(runtime.warning ?? "The selected project is unavailable.");
      }
      useAppStore.getState().setSelectedProject(runtime.runtimePath);
      const foundLockfiles = await api.findLockfiles(requestedPath);
      if (requestId !== discoveryRequestRef.current) return;
      setPreview(foundLockfiles);
      if (result) {
        setPageStatus("deps-scan", {
          label: `Dependencies checked · ${result.summary.vulnerabilitiesFound} vulnerabilities`,
          tone: "success",
        });
      } else {
        clearPageStatus("deps-scan");
      }
    } catch (findError) {
      if (requestId !== discoveryRequestRef.current) return;
      setError(String(findError));
      setFailedOperation("discovery");
      setPageStatus("deps-scan", { label: "Lockfile discovery failed", tone: "error" });
    } finally {
      if (requestId === discoveryRequestRef.current) setDiscovering(false);
    }
  };

  const run = async () => {
    if (!path || running || discovering) return;
    // An enabled local advisory database must never be dropped from the request
    // as a silent `advisoryDbPath: null`; the toolbar stays disabled until a
    // usable path exists.
    if (useAdvisoryDb && !advisoryDbPath.trim()) return;
    const ownership = acquireScan("dependencies", path, "Checking dependencies");
    if (ownership === null) return;
    const requestId = ++discoveryRequestRef.current;
    scanInvocationRef.current = { ownership, requestId };
    historyRequestRef.current += 1;
    setHistoryStatus(null);
    setHistoryError(null);
    setRunning(true);
    setPhase(null);
    setError(null);
    setFailedOperation(null);
    setOperationState(null);
    setProgress(null);
    const requestedPath = path;
    try {
      const runtime = await resolveRuntimeProject(
        requestedPath,
        api.setActiveProject,
      );
      if (requestId !== discoveryRequestRef.current) return;
      setActiveProjectStore(runtime.runtimePath);
      if (runtime.runtimePath !== requestedPath) {
        throw new Error(runtime.warning ?? "The selected project is unavailable.");
      }
      useAppStore.getState().setSelectedProject(runtime.runtimePath);
      draftEditedRef.current = false;
      if (useScanWorkStore.getState().active?.cancelling) return;
      const advisoryDb = useAdvisoryDb && advisoryDbPath.trim() ? advisoryDbPath.trim() : null;
      const scanResult = await api.scanDependencies(requestedPath, offline, advisoryDb, scanOperationId(ownership));
      if (requestId !== discoveryRequestRef.current || useScanWorkStore.getState().active?.id !== ownership) return;
      if (useScanWorkStore.getState().active?.cancelling || useScanWorkStore.getState().active?.terminalStatus === "cancelled") {
        setOperationState("Latest operation cancelled");
        setPageStatus("deps-scan", { label: "Dependency check cancelled", tone: "neutral" });
        scanInvocationRef.current = null;
        return;
      }
      // Terminal publication must invalidate running effects synchronously;
      // React may flush an older running render before finally commits.
      scanInvocationRef.current = null;
      handoffRevisionRef.current = useScanWorkStore.getState().recoveryRevision;
      setHandoffResult(scanResult);
      setResult(scanResult);
      setReceipt(null);
      setAttempt(null);
      setOperationState(null);
      setSelectedKey(null);
      setPreview(previewFromResult(scanResult));
      setPageStatus("deps-scan", {
        label: `Dependencies checked · ${scanResult.summary.vulnerabilitiesFound} vulnerabilities`,
        tone: "success",
      });
      push(
        "success",
        `Dependency scan complete — ${scanResult.summary.vulnerabilitiesFound} vulnerabilities across ${scanResult.summary.packagesQueried} packages`,
      );
    } catch (scanError) {
      if (requestId !== discoveryRequestRef.current) return;
      scanInvocationRef.current = null;
      const message = normalizeCommandError(scanError).message;
      const active = useScanWorkStore.getState().active;
      const cancelled = Boolean(active?.cancelling)
        || active?.terminalStatus === "cancelled"
        || message.toLowerCase().includes("cancelled");
      if (cancelled) {
        // User-requested cancellation is not a failure: previous evidence is
        // preserved and no retry affordance or error toast is published.
        setOperationState("Latest operation cancelled");
        setPageStatus("deps-scan", { label: "Dependency check cancelled", tone: "neutral" });
        return;
      }
      setError(message);
      setOperationState("Latest operation failed");
      setFailedOperation("check");
      setPageStatus("deps-scan", { label: "Dependency check failed", tone: "error" });
      push("error", "Dependency checking failed");
    } finally {
      if (scanInvocationRef.current?.ownership === ownership) {
        scanInvocationRef.current = null;
        if (requestId === discoveryRequestRef.current) {
          setPageStatus("deps-scan", {
            label: useScanWorkStore.getState().active?.cancelling ? "Dependency check cancelled" : "Dependency check not started",
            tone: "neutral",
          });
          if (useScanWorkStore.getState().active?.cancelling) setOperationState("Latest operation cancelled");
        }
      }
      releaseScan(ownership);
      void refreshScanWork();
      setRunning(false);
      setProgress(null);
      setPhase(null);
    }
  };

  const cancel = async () => {
    // The run publishes its own outcome; what it cannot say is that the
    // request to stop it never reached the backend.
    if ((await cancelActiveScan()) === "failed") {
      push("error", "The dependency check could not be cancelled. It keeps running until it finishes.");
    }
  };

  const openReference = async (reference: string) => {
    try {
      await openUrl(reference);
    } catch {
      push("error", "The advisory reference could not be opened");
    }
  };

  const vulns = result?.vulnerabilities ?? NO_VULNERABILITIES;
  const filteredVulns = useMemo(() => vulns.filter((vulnerability) => {
    const normalizedQuery = query.trim().toLowerCase();
    if (!normalizedQuery) return true;
    return `${vulnerability.id} ${vulnerability.packageName} ${vulnerability.summary} ${vulnerability.aliases.join(" ")}`
      .toLowerCase()
      .includes(normalizedQuery);
  }), [vulns, query]);
  const savedVulns = useCanonicalPage<Vulnerability>(receipt?.id ?? null, "vulnerabilities", { search: query }, savedVulnerabilityTotal);
  const savedCritical = useCanonicalCount(receipt?.id ?? null, "critical");
  const savedHigh = useCanonicalCount(receipt?.id ?? null, "high");
  const visibleVulns = receipt ? savedVulns.items : filteredVulns;
  const vulnerabilityTotal = receipt ? savedVulnerabilityTotal : vulns.length;
  const decisionAdvisory = completeDecisions?.data ? completeDecisions.data.vulnerabilities.find(v => vulnerabilityKey(v) === selectedKey) : null;
  const selected = visibleVulns.find((v) => vulnerabilityKey(v) === selectedKey) ?? (!savedVulns.loading && !savedVulns.error && !query ? decisionAdvisory : null) ?? visibleVulns[0] ?? null;
  const hasExplicitSelection = selectedKey !== null && selected !== null && vulnerabilityKey(selected) === selectedKey;
  const loadCompleteDecisions = async () => {
    if (!receipt || decisionsLoading) return;
    const { key, generation } = owner;
    setDecisionRequest({ key, generation, loading: true, error: null });
    const publish = (result: { data?: DependencyScanResult; error: string | null }) => setDecisionRequest(current =>
      current?.key === key && current.generation === generation ? { key, generation, ...result, loading: false } : current);
    try {
      const data = await api.loadCanonicalProjection<DependencyScanResult>(receipt.id);
      publish({ data, error: null });
    } catch (cause) { publish({ error: errorMessage(cause) }); }
  };
  const critical = receipt ? savedCritical ?? "…" : vulns.filter((vulnerability) => vulnerability.severity === "critical").length;
  const high = receipt ? savedHigh ?? "…" : vulns.filter((vulnerability) => vulnerability.severity === "high").length;
  const progressLabel = phase === "parsing" ? "Parsing lockfiles"
    : phase === "querying-osv" ? "Querying OSV advisories"
    : phase === "loading-cache" ? "Loading cached advisories"
    : phase === "matching-local" ? "Matching local advisories"
    : phase === "exploitation-signal" ? "Checking exploitation signals"
    : phase || "Checking dependencies";
  const advisoryDbRequired = useAdvisoryDb && !advisoryDbPath.trim();
  const advisoryDbLookingUp = advisoryDbRequired && advisoryLookup?.status === "loading";

  const recorded = result ? dependencyEvidence(result, receipt) : null;
  // As on the Source page: findings first, unless something limits them.
  const evidenceFirst = Boolean(recorded && (recorded.caveats.length > 0 || running || error || vulnerabilityTotal === 0
    || (operationState && operationState !== "Operation completed") || (attempt && attempt.id !== receipt?.id)));
  const evidence = result && recorded && (
    <EvidenceSummary label="Dependency" evidence={recorded} running={running} cancelling={activeWork?.cancelling} attempt={attempt} operation={operationState}>
        <p>Target: <span className="break-all font-mono">{result.summary.path}</span></p>
        <p>Advisory fetched time: {result.summary.advisoryFetchedAtMs == null ? "Unknown" : new Date(result.summary.advisoryFetchedAtMs).toISOString()}</p>
        <p>Exploitation enrichment: {result.summary.enrichment?.status ?? "unknown"}</p>
      </EvidenceSummary>
  );

  return (
    <ToolPage
      title="Dependencies"
      description="Detect supported lockfiles and check their pinned packages against the OSV vulnerability database."
    >
      <TargetBar
        primary={
          <>
            <Button
              type="button"
              onClick={findLockfiles}
              disabled={!path.trim() || running || discovering || Boolean(activeWork)}
              variant="outline"
              size="md"
            >
              <Search size={13} aria-hidden="true" />
              {discovering ? "Finding…" : "Find lockfiles"}
            </Button>
            {running ? (
              <Button type="button" onClick={() => void cancel()} disabled={activeWork?.cancelling} variant="danger" size="md">
                <Ban size={13} aria-hidden="true" />Cancel
              </Button>
            ) : (
              <Button type="button" onClick={run} disabled={!path.trim() || discovering || Boolean(activeWork) || advisoryDbRequired} variant="primary" size="md">
                <Play size={13} aria-hidden="true" />Check dependencies
              </Button>
            )}
          </>
        }
        secondary={
          <>
            {discovering && (
              <InlineState
                tone="running"
                compact
                title="Finding lockfiles"
                description="Looking for supported lockfiles in the selected project."
              />
            )}
            {progressBridgeAvailable === false && (
              <InlineState
                tone="unavailable"
                compact
                title="Live progress unavailable"
                description="Dependency checks can still run, but live progress updates are unavailable in this environment."
              />
            )}
            {advisoryDbRequired && (
              <InlineState
                tone={advisoryDbLookingUp ? "running" : "unavailable"}
                compact
                title={advisoryDbLookingUp ? "Looking up the default advisory database" : "Local advisory database needs a path"}
                description={advisoryDbLookingUp
                  ? "Dependency checking starts once the default database path is known."
                  : advisoryLookup?.status === "error"
                    ? `${advisoryLookup.error} Enter the advisory database path, or turn off Local advisory database to check against OSV.`
                    : "Enter the advisory database path, or turn off Local advisory database to check against OSV."}
              />
            )}
            {preview && preview.length > 0 && !running && (
              <div className="flex flex-wrap gap-2" aria-label="Detected lockfiles">
                {preview.map((lockfile) => (
                  <span
                    key={lockfile.path}
                    title={lockfile.path}
                    className="inline-flex items-center gap-1.5 rounded-sm border border-border bg-surface-secondary px-2.5 py-1 font-mono text-[11px] text-text-muted"
                  >
                    <Boxes size={11} aria-hidden="true" className="text-info" />
                    {lockfile.path.split(/[\\/]/).pop()}
                    <span className="text-text-muted">{lockfile.packages === null ? "(packages unknown)" : `(${lockfile.packages} pkgs)`}</span>
                    {lockfile.parseError && <span className="text-warning">{lockfile.parseError}</span>}
                  </span>
                ))}
              </div>
            )}
            {error && result && !running && failedOperation && (
              <DependencyError
                detail={error}
                operation={failedOperation}
                onRetry={failedOperation === "discovery" ? findLockfiles : run}
                disabled={discovering || Boolean(activeWork) || (failedOperation === "check" && advisoryDbRequired)}
              />
            )}
          </>
        }
      >
        <TargetInput
          label="Project folder"
          value={path}
          onChange={changePath}
          disabled={running || discovering || Boolean(activeWork)}
          inputLabel="Project folder path"
          pickers={["folder"]}
          placeholder="Choose a project folder…"
          hint="Supports a project folder with lockfiles. Choose Check dependencies when ready."
        />
        <div className="mt-3 flex flex-wrap items-center gap-x-5 gap-y-2">
          <Switch
            checked={useAdvisoryDb}
            onChange={changeAdvisoryDb}
            disabled={running || discovering}
            label="Local advisory database"
          />
          <Switch checked={offline} onChange={setOffline} disabled={running || discovering} label="Offline (use exact saved OSV queries only)" />
          {useAdvisoryDb && (
            <Input
              aria-label="Advisory database path"
              title="Answer advisories from this local database instead of the network, built on the Advisory Database page"
              className="h-8 min-w-0 basis-full font-mono text-[12px] sm:flex-1 sm:basis-auto"
              placeholder="advisories.sqlite3"
              value={advisoryDbPath}
              onChange={(event) => {
                const value = event.target.value;
                setAdvisoryDbPath(value);
                // A user-provided path satisfies the requirement; any pending or
                // failed default lookup is retired and must not overwrite it.
                if (value.trim()) {
                  advisoryLookupRef.current += 1;
                  setAdvisoryLookup(null);
                }
              }}
              disabled={running || discovering}
            />
          )}
        </div>
      </TargetBar>

      <RunTimeline
        kind="dependencies"
        running={running}
        hasCompletedResult={Boolean(result)}
        title="Checking dependencies"
        unavailable={progressBridgeAvailable === false}
        progress={progress && phase ? { ...progress, label: progressLabel, unit: phase === "parsing" ? "lockfiles" : undefined } : null}
      />

      {result && (
        <MetricGrid label="Dependency scan summary" minTile={170}>
          <MetricTile icon={<FileText size={16} aria-hidden="true" />} label="Lockfiles" value={result.summary.lockfilesFound.length.toLocaleString()} />
          <MetricTile icon={<Package size={16} aria-hidden="true" />} label="Packages found" value={result.summary.packagesFound.toLocaleString()} />
          <MetricTile icon={<PackageSearch size={16} aria-hidden="true" />} label="Packages checked" value={result.summary.packagesQueried.toLocaleString()} />
          <MetricTile icon={<Bug size={16} aria-hidden="true" />} label="Vulnerabilities" value={vulnerabilityTotal.toLocaleString()} />
          <MetricTile icon={<ShieldAlert size={16} aria-hidden="true" />} label="Critical / High" value={`${critical} / ${high}`} attention={Number(critical) + Number(high) > 0} />
        </MetricGrid>
      )}

      {evidenceFirst && evidence}

      {result && vulnerabilityTotal > 0 && (
        <section id="dependency-advisories" aria-label="Dependency vulnerabilities" className="overflow-hidden surface-card">
          <ResultsToolbar
            countLabel={receipt && savedVulns.loading ? `Loading this view · ${vulnerabilityTotal} vulnerabilities` : receipt && savedVulns.error ? `This view is unavailable · ${vulnerabilityTotal} vulnerabilities` : `${receipt ? savedVulns.total : filteredVulns.length} of ${vulnerabilityTotal} vulnerabilities`}
            search={
              <SearchField
                aria-label="Search dependency vulnerabilities"
                wrapperClassName="w-56"
                value={query}
                onChange={(event) => setQuery(event.target.value)}
                placeholder="Search package or advisory…"
              />
            }
          />
          {receipt && <ServerPageState page={savedVulns} />}
          {visibleVulns.length > 0 || receipt && (savedVulns.loading || savedVulns.error) ? (
            <SplitWorkspace
              panelId="dependency-vulnerabilities"
              listLabel="Vulnerable packages"
              detailLabel="Advisory detail"
              hasSelection={hasExplicitSelection}
              onBackToList={() => setSelectedKey(null)}
              list={<VulnerabilityTable serverPagination={receipt ? savedVulns : undefined} vulnerabilities={visibleVulns} selected={selected} onSelect={setSelectedKey} />}
              detail={selected ? <AdvisoryDetail vulnerability={selected} onOpenReference={openReference} /> : <InlineState tone="empty" compact title="Select an advisory" />}
            />
          ) : receipt && (savedVulns.loading || savedVulns.error) ? null : (
            <InlineState
              tone="empty"
              compact
              title="No vulnerabilities match the current search"
              description="Clear or broaden the search to review the remaining advisories."
              action={
                <Button variant="outline" onClick={() => setQuery("")}>
                  Clear search
                </Button>
              }
            />
          )}
        </section>
      )}

      {result && (!receipt || completeDecisions?.runId === receipt.id) && <UpgradeDecisions result={receipt ? completeDecisions!.data : result} disabled={running || discovering || activeWork !== null || advisoryDbRequired} onRecheck={() => { void run(); }} onSelect={(advisory) => {
        setQuery(""); setSelectedKey(vulnerabilityKey(advisory));
        document.getElementById("dependency-advisories")?.scrollIntoView?.({ block: "start", behavior: "smooth" });
      }} />}

      {result && receipt && completeDecisions?.runId !== receipt.id && <InlineState tone="idle" compact title="Upgrade decisions need the complete saved inventory" description="Load all packages and advisories explicitly to compare upgrade groups." action={<Button disabled={decisionsLoading} variant="outline" onClick={() => void loadCompleteDecisions()}>{decisionsLoading ? "Loading complete upgrade decisions…" : "Load complete upgrade decisions"}</Button>} />}
      {decisionsError && <InlineState tone="error" compact title="Upgrade decisions unavailable" description={decisionsError} />}

      {!evidenceFirst && evidence}

      {result && vulnerabilityTotal === 0 && result.summary.advisoryCoverage === "complete" && (
        <InlineState
          tone="empty"
          title={result.summary.packagesQueried === 0 ? "No packages to query" : "OSV returned no published vulnerabilities for the queried packages."}
          description={result.summary.packagesQueried === 0 ? "No OSV request was made because no queryable packages were found." : undefined}
        />
      )}

      {result && vulnerabilityTotal === 0 && result.summary.advisoryCoverage !== "complete" && (
        <InlineState
          tone="unavailable"
          title="Advisory coverage was not recorded for these saved results."
          description="Run the dependency scan again before treating an empty advisory list as clean."
        />
      )}

      {!result && error && !running && failedOperation && (
        <DependencyError
          detail={error}
          operation={failedOperation}
          onRetry={failedOperation === "discovery" ? findLockfiles : run}
          disabled={discovering || Boolean(activeWork) || (failedOperation === "check" && advisoryDbRequired)}
        />
      )}

      {!result && !error && !running && preview?.length === 0 && (
        <InlineState tone="empty" title="No supported lockfiles were found in this project." />
      )}

      {!result && !error && !running && preview === null && historyStatus === "loading" && (
        <InlineState
          tone="running"
          title="Looking for saved dependency results"
          description="Reading the most recent saved dependency check for the selected project."
        />
      )}

      {!result && !error && !running && preview === null && historyStatus === "empty" && (
        <InlineState
          tone="empty"
          title="No saved dependency results for this project."
          description="Run Check dependencies to record the first dependency check for the selected project."
        />
      )}

      {!result && !error && !running && preview === null && historyStatus === "error" && (
        <InlineState
          tone="error"
          title="Saved dependency results could not be loaded."
          description={historyError ? `${historyError} A fresh dependency check can still record new results.` : "A fresh dependency check can still record new results."}
          action={
            <Button type="button" variant="outline" size="md" onClick={() => setHistoryReload((value) => value + 1)}>
              Retry loading saved results
            </Button>
          }
        />
      )}

      {!result && !error && !running && preview === null && !path.trim() && (
        <InlineState tone="idle" title="Choose a project to detect supported lockfiles." />
      )}
    </ToolPage>
  );
}

/**
 * The version that fixes this advisory for what is installed. An advisory lists
 * a fix for each release line, so the first one listed can be a downgrade.
 */
function fixVersion(vulnerability: Vulnerability): string | null {
  return upgradeGroups([vulnerability]).map((group) => group.candidate).find((candidate) => candidate !== null) ?? null;
}

function VulnerabilityTable({
  vulnerabilities,
  serverPagination,
  selected,
  onSelect,
}: {
  vulnerabilities: Vulnerability[];
  serverPagination?: Pagination & { setPage(page: number): void };
  selected: Vulnerability | null;
  onSelect: (key: string) => void;
}): JSX.Element {
  const localPagination = usePagination(vulnerabilities, 50, selected ? vulnerabilities.indexOf(selected) : -1);
  const pagination = serverPagination ? { ...serverPagination, items: vulnerabilities } : localPagination;
  return (
    <div className="min-w-0">
    <div className="min-w-0 overflow-x-auto" aria-label="Scrollable vulnerable package table">
      <table className="min-w-[44rem] w-full table-fixed border-collapse text-left">
        <caption className="sr-only">Vulnerable packages and their advisory risk</caption>
        <thead className="border-b border-border bg-surface-secondary text-[11px] font-semibold uppercase tracking-[0.06em] text-text-muted">
          <tr>
            <th scope="col" className="w-[31%] px-3 py-2">Package</th>
            <th scope="col" className="w-[17%] px-3 py-2">Installed</th>
            <th scope="col" className="w-[18%] px-3 py-2">Fixed</th>
            <th scope="col" className="w-[18%] px-3 py-2">Ecosystem</th>
            <th scope="col" className="w-[16%] px-3 py-2">Risk</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {pagination.items.map((vulnerability) => {
            const current = selected !== null && vulnerabilityKey(selected) === vulnerabilityKey(vulnerability);
            const select = () => onSelect(vulnerabilityKey(vulnerability));
            return (
              <tr
                key={vulnerabilityKey(vulnerability)}
                tabIndex={0}
                aria-current={current}
                aria-label={`Select ${vulnerability.packageName} advisory ${vulnerability.id}`}
                data-detail-trigger
                onClick={select}
                onKeyDown={(event) => {
                  if (event.key === "Enter" || event.key === " ") {
                    event.preventDefault();
                    event.currentTarget.click();
                  }
                }}
                className={`cursor-pointer border-l-2 text-[13px] text-text-secondary transition-colors ${ current ? "border-accent-glow bg-accent-subtle" : "border-transparent hover:bg-surface-hover" }`}
              >
                <td className="min-w-0 px-3 py-2.5">
                  <span className="block truncate font-mono text-[14px] font-medium text-text-primary">{vulnerability.packageName}</span>
                  <span className="mt-0.5 flex items-center gap-1.5 truncate text-[11px] text-text-muted">
                    {vulnerability.id}
                    <PolicyDismissedBadge review={vulnerability.review} />
                    {vulnerability.knownExploited && (
                      <span
                        title={
                          vulnerability.ransomware
                            ? "In CISA KEV — used in ransomware campaigns"
                            : "In CISA's Known Exploited Vulnerabilities catalog"
                        }
                        className="inline-flex shrink-0 items-center rounded-full bg-sev-critical px-1.5 py-px font-mono text-[9px] font-semibold uppercase tracking-wide text-white"
                      >
                        {vulnerability.ransomware ? "KEV · ransomware" : "KEV"}
                      </span>
                    )}
                    {vulnerability.publicExploit && (
                      <span
                        title="Public exploit code exists for this CVE (Exploit-DB)"
                        className="inline-flex shrink-0 items-center rounded-full bg-sev-high px-1.5 py-px font-mono text-[9px] font-semibold uppercase tracking-wide text-white"
                      >
                        PoC
                      </span>
                    )}
                    {vulnerability.directUsage?.referenced === true && (
                      <span
                        title={`Directly referenced by this project's source (${vulnerability.directUsage.referencedFiles} file${vulnerability.directUsage.referencedFiles === 1 ? "" : "s"}, e.g. ${vulnerability.directUsage.exampleFile ?? "…"})`}
                        className="inline-flex shrink-0 items-center rounded-full border border-accent px-1.5 py-px font-mono text-[9px] font-semibold uppercase tracking-wide text-accent"
                      >
                        in use
                      </span>
                    )}
                    {vulnerability.epss !== null && (
                      <span
                        title={`EPSS: ${(vulnerability.epss * 100).toFixed(1)}% chance of exploitation in 30 days`}
                        className="shrink-0 font-mono text-[10px] tabular-nums text-text-muted"
                      >
                        EPSS {(vulnerability.epss * 100).toFixed(0)}%
                      </span>
                    )}
                  </span>
                </td>
                <td className="truncate px-3 py-2.5 font-mono text-text-secondary" title={vulnerability.installedVersion}>
                  {vulnerability.installedVersion}
                </td>
                <td className="truncate px-3 py-2.5 font-mono text-text-secondary" title={vulnerability.fixedVersions.join(", ")}>
                  {fixVersion(vulnerability) ?? (vulnerability.fixedVersions.join(", ") || "—")}
                </td>
                <td className="truncate px-3 py-2.5 text-text-secondary" title={vulnerability.ecosystem}>
                  {vulnerability.ecosystem}
                </td>
                <td className="px-3 py-2.5"><SeverityBadge severity={vulnerability.severity} /></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
    <ResultPagination pagination={pagination} label="dependency advisories" onPageChange={pagination.setPage} />
    </div>
  );
}

function AdvisoryDetail({
  vulnerability,
  onOpenReference,
}: {
  vulnerability: Vulnerability;
  onOpenReference: (reference: string) => Promise<void>;
}): JSX.Element {
  const fixCandidate = fixVersion(vulnerability);
  return (
    <article className="p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="font-mono text-[12px] text-info">{vulnerability.id}</p>
          <h2 className="mt-1 break-words text-[16px] font-semibold text-text-primary">{vulnerability.packageName}</h2>
          <p className="mt-1 text-[13px] text-text-muted">{vulnerability.summary || "No advisory summary provided."}</p>
        </div>
        <SeverityBadge severity={vulnerability.severity} />
      </div>

      <section className="mt-5 space-y-4 text-[13px]">
        <DetailSection label="Details">
          <p className="whitespace-pre-wrap leading-relaxed text-text-secondary">{vulnerability.details || vulnerability.summary || "No additional details provided."}</p>
        </DetailSection>
        {(vulnerability.knownExploited || vulnerability.publicExploit || vulnerability.epss !== null) && (
          <DetailSection label="Exploitation">
            <div className="flex flex-wrap items-center gap-2">
              {vulnerability.knownExploited && (
                <span className="inline-flex items-center rounded-full bg-sev-critical px-2 py-0.5 font-mono text-[11px] font-semibold text-white">
                  {vulnerability.ransomware ? "CISA KEV · ransomware campaign" : "CISA KEV — exploited in the wild"}
                </span>
              )}
              {vulnerability.publicExploit && (
                <span className="inline-flex items-center rounded-full bg-sev-high px-2 py-0.5 font-mono text-[11px] font-semibold text-white">
                  Public exploit available
                </span>
              )}
              {vulnerability.epss !== null && (
                <span className="text-text-secondary">
                  EPSS <span className="font-mono text-text-primary">{(vulnerability.epss * 100).toFixed(1)}%</span>
                  {vulnerability.epssPercentile !== null && (
                    <span className="text-text-muted"> ({(vulnerability.epssPercentile * 100).toFixed(0)}th percentile)</span>
                  )}
                  <span className="text-text-muted"> chance of exploitation in 30 days</span>
                </span>
              )}
            </div>
          </DetailSection>
        )}
        {vulnerability.directUsage && (
          <DetailSection label="Reachability">
            <p className="leading-relaxed text-text-secondary">
              {vulnerability.directUsage.referenced === true && (
                <>
                  Directly referenced by this project's source —{" "}
                  <span className="font-mono text-text-primary">{vulnerability.directUsage.referencedFiles}</span>{" "}
                  file{vulnerability.directUsage.referencedFiles === 1 ? "" : "s"}, e.g.{" "}
                  <span className="font-mono text-text-primary">{vulnerability.directUsage.exampleFile ?? "…"}</span>.
                </>
              )}
              {vulnerability.directUsage.referenced === false && (
                <>
                  No direct reference found in this project's source. The package may still be reachable
                  through other dependencies — this answers where it is imported from, not whether it can
                  be reached at all.
                </>
              )}
              {vulnerability.directUsage.referenced === null && (
                <>
                  Direct-usage reachability could not be established: the ecosystem is not mapped,
                  the package may import under a name different from how it is distributed, or the
                  bounded source index was incomplete — oxAudit says nothing either way.
                </>
              )}
            </p>
          </DetailSection>
        )}
        <div className="grid gap-4 min-[540px]:grid-cols-2">
          <DetailSection label="Installed version">
            <p className="font-mono text-text-primary">{vulnerability.installedVersion}</p>
          </DetailSection>
          <DetailSection label="Ecosystem">
            <p className="text-text-primary">{vulnerability.ecosystem}</p>
          </DetailSection>
          <DetailSection label="CVSS">
            <p className="font-mono text-text-primary">{vulnerability.cvssScore === null ? "Not published" : vulnerability.cvssScore.toFixed(1)}</p>
          </DetailSection>
          <DetailSection label="Published">
            <p className="text-text-primary">{vulnerability.published ? fmtDate(vulnerability.published) : "Not published"}</p>
          </DetailSection>
          <DetailSection label="Affected range">
            <p className="font-mono text-text-primary">{vulnerability.affectedRange ?? "Not published"}</p>
          </DetailSection>
          <DetailSection label="Lockfile">
            <p className="break-all font-mono text-text-primary">{vulnerability.lockfile || "Not reported"}</p>
          </DetailSection>
        </div>
        <DetailSection label="Advisory aliases">
          {vulnerability.aliases.length > 0 ? (
            <div className="flex flex-wrap gap-1.5">
              {vulnerability.aliases.map((alias) => (
                <span key={alias} className="rounded-sm border border-border bg-surface-tertiary px-1.5 py-0.5 font-mono text-[11px] text-info">
                  {alias}
                </span>
              ))}
            </div>
          ) : (
            <p className="text-text-muted">No aliases reported.</p>
          )}
        </DetailSection>
        {fixCandidate ? (
          <DetailSection label="Recommended fix">
            <p className="font-mono text-text-primary">Fix: upgrade to {fixCandidate}</p>
          </DetailSection>
        ) : vulnerability.fixedVersions.length > 0 ? (
          <DetailSection label="Advisory-reported fixed versions">
            <div className="flex flex-wrap gap-1.5">
              {vulnerability.fixedVersions.map((version) => (
                <span key={version} className="rounded-sm border border-success-border bg-success-subtle px-1.5 py-0.5 font-mono text-[11px] text-success">
                  {version}
                </span>
              ))}
            </div>
          </DetailSection>
        ) : null}
        {vulnerability.references.length > 0 && (
          <DetailSection label="References">
            <div className="flex flex-wrap gap-1.5">
              {vulnerability.references.map((reference) => (
                <button
                  key={reference}
                  type="button"
                  onClick={() => {
                    void onOpenReference(reference);
                  }}
                  className="inline-flex max-w-full items-center gap-1 rounded-sm border border-border bg-surface-tertiary px-2 py-1 text-[12px] text-info hover:border-info"
                >
                  <ExternalLink size={10} aria-hidden="true" />
                  <span className="max-w-64 truncate">{reference.replace(/^https?:\/\//, "")}</span>
                </button>
              ))}
            </div>
          </DetailSection>
        )}
      </section>
    </article>
  );
}

function DetailSection({ label, children }: { label: string; children: JSX.Element }): JSX.Element {
  return (
    <div>
      <h3 className="mb-1 text-[10.5px] font-semibold uppercase tracking-[0.08em] text-text-muted">{label}</h3>
      {children}
    </div>
  );
}

function DependencyError({
  detail,
  operation,
  onRetry,
  disabled,
}: {
  detail: string;
  operation: FailedOperation;
  onRetry: () => void;
  disabled: boolean;
}): JSX.Element {
  const discovery = operation === "discovery";
  return (
    <InlineState
      tone="error"
      compact
      title={discovery ? "Lockfile discovery failed" : "Dependency checking failed"}
      action={
        <>
          <Button
            type="button"
            onClick={onRetry}
            disabled={disabled}
            variant="danger"
            size="md"
          >
            {discovery ? "Retry discovery" : "Retry dependency check"}
          </Button>
          <details className="text-[11px] text-text-muted">
            <summary className="cursor-pointer hover:text-text-primary">Technical details</summary>
            <pre className="selectable mt-2 max-h-28 max-w-full overflow-auto whitespace-pre-wrap rounded-md border border-border bg-surface-primary p-2 font-mono text-[11px] text-text-muted">
              {detail}
            </pre>
          </details>
        </>
      }
    />
  );
}

const loadVulnerabilityCount = (id: string, query: ResultPageQuery) => api.loadCanonicalProjectionPage<Vulnerability>(id, "vulnerabilities", query);
function useCanonicalCount(runId: string | null, severity: "critical" | "high") {
  const page = useServerPage<Vulnerability>(runId, { severity }, loadVulnerabilityCount, 0, 0, 1);
  return page.data?.filteredTotal ?? null;
}
