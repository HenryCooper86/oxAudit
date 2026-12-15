import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

import { formula, parseSums } from "../tools/homebrew-formula.mjs";
import { mirrorFiles } from "../tools/prepare-action-mirror.mjs";

const read = (name: string) => readFile(new URL(`../${name}`, import.meta.url), "utf8");
const actionSource = await read("action/action.yml");
const digest = (n: number) => String(n).repeat(64).slice(0, 64);
const sums = [
  `${digest(1)}  oxaudit-cli-macos-universal`,
  `${digest(2)}  oxaudit-cli-linux-x86_64`,
  `${digest(3)} *oxaudit-cli-linux-aarch64`,
  `${digest(4)}  oxaudit-cli-windows-x86_64.exe`,
  "",
].join("\n");

test("the formula pins every platform's binary to its listed digest at the tag", () => {
  const text = formula("v1.2.3", sums);
  const base = "https://github.com/HenryCooper86/oxAudit/releases/download/v1.2.3";
  const pairs = [...text.matchAll(/url "([^"]+)"\n\s+sha256 "([0-9a-f]{64})"/g)].map(([, url, sha]) => [url, sha]);
  assert.deepEqual(pairs, [
    [`${base}/oxaudit-cli-macos-universal`, digest(1)],
    [`${base}/oxaudit-cli-macos-universal`, digest(1)],
    [`${base}/oxaudit-cli-linux-x86_64`, digest(2)],
    [`${base}/oxaudit-cli-linux-aarch64`, digest(3)],
  ]);
  assert.match(text, /bin\.install Dir\["oxaudit-cli-\*"\]\.fetch\(0\) => "oxaudit-cli"/);
  assert.match(text, /license "Apache-2\.0"/);
  // The test scans a planted finding, so a binary that runs but finds nothing fails.
  assert.match(text, /assert_includes report\["findings"\]\.map \{ \|finding\| finding\["ruleId"\] \}, "js-eval"/);
});

test("the formula refuses a missing asset, a repeated one, an unreadable line or a bad tag", () => {
  assert.throws(() => formula("v1.2.3", sums.replace(/.*linux-aarch64\n/, "")), /does not list oxaudit-cli-linux-aarch64/);
  assert.throws(() => parseSums(`${sums}${digest(5)}  oxaudit-cli-linux-x86_64\n`), /more than once/);
  assert.throws(() => parseSums("not a checksum line\n"), /unreadable line/);
  assert.throws(() => formula("main", sums), /release tag/);
  assert.throws(() => formula("v1.2", sums), /release tag/);
});

test("the action mirror installs the release it is tagged with", async () => {
  const files = mirrorFiles("v9.8.7", {
    action: actionSource,
    readme: await read("action/README.md"),
    license: await read("LICENSE"),
  });
  assert.deepEqual(Object.keys(files), ["action.yml", "README.md", "LICENSE"]);
  const version = files["action.yml"].split("\n  version:\n")[1].split("\n  fail-on:\n")[0];
  assert.match(version, /\n {4}default: v9\.8\.7$/);
  // Only that one line differs from the source.
  const changed = files["action.yml"].split("\n").filter((line, i) => line !== (actionSource.split("\n")[i] ?? ""));
  assert.deepEqual(changed, ["    default: v9.8.7"]);
  assert.doesNotMatch(files["README.md"], /oxaudit-action@v(?!9\.8\.7)/);
  assert.match(files["README.md"], /HenryCooper86\/oxaudit-action@v9\.8\.7/);
  // Called twice, the global pattern must not carry state between calls.
  assert.doesNotThrow(() => mirrorFiles("v9.8.8", { action: files["action.yml"], readme: files["README.md"], license: "" }));
});

test("the action mirror refuses what Marketplace or the mirror could not use", async () => {
  const action = await read("action/action.yml");
  const readme = await read("action/README.md");
  assert.throws(() => mirrorFiles("latest", { action, readme, license: "" }), /release tag/);
  assert.throws(() => mirrorFiles("v1.0.0", { action: action.replace(/default: v\d+\.\d+\.\d+/, "default: latest"), readme, license: "" }), /no `default: vX\.Y\.Z`/);
  assert.throws(() => mirrorFiles("v1.0.0", { action: `${action}\n    - uses: ./other\n`, readme, license: "" }), /local path/);
  assert.throws(() => mirrorFiles("v1.0.0", { action, readme: "no pin here", license: "" }), /example/);
  const long = action.replace(/^description: .+$/m, `description: ${"x".repeat(125)}`);
  assert.throws(() => mirrorFiles("v1.0.0", { action: long, readme, license: "" }), /under 125 characters/);
  assert.throws(() => mirrorFiles("v1.0.0", { action: action.replace(/^ {2}icon: .+\n/m, ""), readme, license: "" }), /branding/);
});
