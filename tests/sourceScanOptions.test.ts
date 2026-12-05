import assert from "node:assert/strict";
import test from "node:test";
import {
  buildSourceScanRequest,
  createSourceScanOptions,
  editSourceScanOption,
  hydrateSourceScanOptions,
  hydrateSourceScanOptionsFromProject,
  isValidMaxFileSizeKb,
  resolveSourceScanOptionsUnavailable,
} from "../src/lib/sourceScanOptions";
import type { ScanSettings } from "../src/lib/types";

const savedDefaults: ScanSettings = {
  scanSecrets: false,
  scanVulnerabilities: true,
  includeGit: false,
  followSymlinks: true,
  maxFileSizeKb: 777,
  ignoredDirs: ["saved-only"],
};

test("editing one Source option before load preserves only that field while untouched defaults hydrate", () => {
  const initial = createSourceScanOptions(null);
  const edited = editSourceScanOption(initial, "includeGit", true);

  const hydrated = hydrateSourceScanOptions(edited, savedDefaults);

  assert.deepEqual(hydrated.values, {
    scanSecrets: false,
    scanVulnerabilities: true,
    includeGit: true,
    followSymlinks: true,
    maxFileSizeKb: 777,
  });
  assert.equal(hydrated.resolved, true);
});

test("a failed settings attempt releases truthful fallback controls instead of blocking scans", () => {
  const initial = editSourceScanOption(
    createSourceScanOptions(null),
    "maxFileSizeKb",
    333,
  );

  const fallback = resolveSourceScanOptionsUnavailable(initial);

  assert.equal(fallback.resolved, true);
  assert.deepEqual(buildSourceScanRequest("/project", fallback), {
    path: "/project",
    scanSecrets: true,
    scanVulnerabilities: true,
    includeGit: false,
    followSymlinks: false,
    maxFileSizeKb: 333,
    extraIgnoredDirs: [],
    ignoreInvalidPolicy: false,
    extraRulePackFiles: [],
  });
});

test("the submitted Source request is exactly the effective displayed controls", () => {
  let state = createSourceScanOptions(savedDefaults);
  state = editSourceScanOption(state, "scanSecrets", true);
  state = editSourceScanOption(state, "scanVulnerabilities", false);
  state = editSourceScanOption(state, "includeGit", true);
  state = editSourceScanOption(state, "followSymlinks", false);
  state = editSourceScanOption(state, "maxFileSizeKb", 333);

  assert.deepEqual(buildSourceScanRequest("/shown/project", state), {
    path: "/shown/project",
    scanSecrets: true,
    scanVulnerabilities: false,
    includeGit: true,
    followSymlinks: false,
    maxFileSizeKb: 333,
    extraIgnoredDirs: [],
    ignoreInvalidPolicy: false,
    extraRulePackFiles: [],
  });
});

test("max file size validation accepts only whole numbers in the documented range", () => {
  assert.equal(isValidMaxFileSizeKb(1), true);
  assert.equal(isValidMaxFileSizeKb(1024), true);
  assert.equal(isValidMaxFileSizeKb(10240), true);
  assert.equal(isValidMaxFileSizeKb(0), false);
  assert.equal(isValidMaxFileSizeKb(-5), false);
  assert.equal(isValidMaxFileSizeKb(1.5), false);
  assert.equal(isValidMaxFileSizeKb(10241), false);
  assert.equal(isValidMaxFileSizeKb(Number.NaN), false);
  assert.equal(isValidMaxFileSizeKb(Number.MAX_SAFE_INTEGER), false);
});

test("project options hydrate untouched controls without overwriting edits", () => {
  let state = createSourceScanOptions(savedDefaults);
  state = editSourceScanOption(state, "includeGit", true);

  const hydrated = hydrateSourceScanOptionsFromProject(state, {
    path: "/canonical/project",
    scanSecrets: true,
    scanVulnerabilities: false,
    includeGit: false,
    followSymlinks: false,
    maxFileSizeKb: 2048,
    extraIgnoredDirs: ["generated"],
    ignoreInvalidPolicy: false,
  });

  assert.deepEqual(hydrated.values, {
    scanSecrets: true,
    scanVulnerabilities: false,
    includeGit: true,
    followSymlinks: false,
    maxFileSizeKb: 2048,
  });
  assert.equal(
    buildSourceScanRequest("/canonical/project", hydrated, true).ignoreInvalidPolicy,
    true,
  );
});
