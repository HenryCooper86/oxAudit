import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const script = fileURLToPath(new URL("../../tools/check-action-pins.mjs", import.meta.url));
const SHA = "11bd71901bbe5b1630ceea73d27597364c9af683";
const workflow = (reference: string) =>
  `jobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: ${reference}\n`;

/** A repository holding only the files given, by path. */
async function repository(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(path.join(tmpdir(), "oxaudit-action-pins-"));
  for (const [file, content] of Object.entries(files)) {
    await mkdir(path.dirname(path.join(root, file)), { recursive: true });
    await writeFile(path.join(root, file), content);
  }
  return root;
}

function check(root: string) {
  const result = spawnSync(process.execPath, [script], { cwd: root, encoding: "utf8" });
  return { status: result.status, output: result.stdout + result.stderr };
}

test("a workflow named .yaml is held to the commit SHA rule like a .yml one", async (t) => {
  const root = await repository({
    ".github/workflows/pinned.yml": workflow(`actions/checkout@${SHA}`),
    ".github/workflows/tagged.yaml": workflow("actions/checkout@v4"),
  });
  t.after(() => rm(root, { recursive: true, force: true }));

  const { status, output } = check(root);
  assert.equal(status, 1);
  assert.match(output, /tagged\.yaml:5: `actions\/checkout@v4` is pinned to a tag/);
});

test("an action manifest named action.yaml is checked like action.yml", async (t) => {
  const root = await repository({
    ".github/workflows/pinned.yml": workflow(`actions/checkout@${SHA}`),
    "action/action.yaml": "runs:\n  using: composite\n  steps:\n    - run: echo\n    - uses: actions/setup-node@v4\n",
  });
  t.after(() => rm(root, { recursive: true, force: true }));

  const { status, output } = check(root);
  assert.equal(status, 1);
  assert.match(output, /action\/action\.yaml:5: `actions\/setup-node@v4` is pinned to a tag/);
});

test("SHA-pinned references pass, and a local action is not counted", async (t) => {
  const root = await repository({
    ".github/workflows/pinned.yml": workflow(`actions/checkout@${SHA}`),
    "action/action.yml": `runs:\n  using: composite\n  steps:\n    - uses: ./.github/actions/local\n    - uses: actions/cache@${SHA}\n`,
  });
  t.after(() => rm(root, { recursive: true, force: true }));

  const { status, output } = check(root);
  assert.equal(status, 0);
  assert.match(output, /All 2 action references are pinned/);
});
