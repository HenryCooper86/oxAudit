import type {
  AppSettings,
  DependencyScanResult,
  ProjectContext,
  ProjectFindingsSummary,
  ProjectSummary,
  ScanRunDetail,
} from "../../src/lib/types";
export const projectSettings: AppSettings = {
  editor: "system",
  ai: {
    enabled: false,
    baseUrl: "",
    model: "",
    temperature: 0.2,
    timeoutSecs: 60,
    maxTokens: 2048,
    contextWindow: 128000,
    systemPrompt: "",
  },
  scan: {
    scanSecrets: true,
    scanVulnerabilities: true,
    maxFileSizeKb: 777,
    includeGit: false,
    followSymlinks: false,
    ignoredDirs: [],
  },
  credentials: { aiApiKey: false, nvdApiKey: false },
  theme: "dark",
  binaryScannerPath: null,
  binaryScannerRuntime: null,
  grypePath: null,
  agentAllowedFetchHosts: [],
  liveScan: {
    requestsPerSecond: 50,
    perHostConcurrency: 10,
    timeoutSeconds: 10,
    maxResponseKb: 4096,
    maxRequests: 100000,
    proxy: null,
  },
};
export function projectContext(path: string): ProjectContext {
  return {
    projectId: path,
    canonicalPath: path,
    displayName: path.split("/").pop() ?? path,
    lastCompletedRunId: null,
    lastOptions: null,
    policy: { status: "missing" },
  };
}
export function sourceResult(path = "/real/project"): ScanRunDetail {
  return {
    projectId: path,
    runId: "s",
    baselineRunId: null,
    status: "completed",
    persistence: { status: "saved" },
    policy: { status: "missing" },
    startedAt: "2026-09-07T00:00:00Z",
    completedAt: "2026-09-07T00:01:00Z",
    maintenanceWarning: null,
    findings: [],
    summary: {
      path,
      filesScanned: 1,
      filesSkipped: 0,
      bytesScanned: 10,
      durationMs: 1,
      secretsFound: 0,
      vulnerabilitiesFound: 0,
      totalFindings: 0,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
      rulesFired: {},
    },
  };
}
export function dependencyResult(path = "/real/project"): DependencyScanResult {
  return {
    summary: {
      path,
      lockfilesFound: ["package-lock.json"],
      packagesFound: 1,
      packagesQueried: 1,
      vulnerabilitiesFound: 0,
      durationMs: 1,
      advisoryCoverage: "complete",
    },
    dependencies: [],
    vulnerabilities: [],
  };
}

/** A project no scan has covered yet: no runs, so no counts to trust. */
export function projectFindings(summary: Partial<ProjectSummary> = {}): ProjectFindingsSummary {
  const none = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };
  return {
    project: "project",
    target: "/project",
    summary: {
      open: none, openCode: none, openSecrets: none, openComponents: none,
      knownExploited: 0, dismissed: 0, outOfScope: 0, fixFirst: [], moreActions: 0,
      runs: [], notEvaluated: ["source", "dependencies", "binary", "image", "history"], limits: [],
      ...summary,
    },
  };
}
