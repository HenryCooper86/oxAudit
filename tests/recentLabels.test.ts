import assert from "node:assert/strict";
import test from "node:test";
import { recentLabels } from "../src/lib/recentLabels";

const recent = (canonicalPath: string, displayName: string) => ({ canonicalPath, displayName });

test("unique names stay bare", () => {
  const labels = recentLabels([recent("/work/api", "api"), recent("/work/web", "web")]);
  assert.deepEqual(labels.get("/work/api"), { name: "api" });
  assert.deepEqual(labels.get("/work/web"), { name: "web" });
});

test("colliding names gain their parent folder", () => {
  const labels = recentLabels([recent("/work/api", "api"), recent("/forks/api/", "api")]);
  assert.deepEqual(labels.get("/work/api"), { name: "api", parent: "work" });
  assert.deepEqual(labels.get("/forks/api/"), { name: "api", parent: "forks" });
});

test("Windows paths split on backslashes", () => {
  const labels = recentLabels([recent("C:\\src\\app", "app"), recent("D:\\mirror\\app", "app")]);
  assert.deepEqual(labels.get("C:\\src\\app"), { name: "app", parent: "src" });
  assert.deepEqual(labels.get("D:\\mirror\\app"), { name: "app", parent: "mirror" });
});

test("a colliding project at a root has no parent to add", () => {
  const labels = recentLabels([recent("/app", "app"), recent("/srv/app", "app")]);
  assert.deepEqual(labels.get("/app"), { name: "app" });
  assert.deepEqual(labels.get("/srv/app"), { name: "app", parent: "srv" });
});
