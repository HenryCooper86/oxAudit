// The composite action's shell steps, run under bash against stand-in curl,
// gh and oxaudit-cli programs. The workflow .github/workflows/action-test.yml
// runs the real action on hosted runners against a real release.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { promisify } from "node:util";

const exec = promisify(execFile);
const actionText = await readFile(new URL("../../action/action.yml", import.meta.url), "utf8");

/** The script of the step with this name: the indented block after `run: |`. */
function stepScript(name: string): string {
  const step = actionText.split(`- name: ${name}\n`)[1];
  assert.ok(step, `no step named ${name}`);
  const lines = step.split("run: |\n")[1].split("\n");
  const body: string[] = [];
  for (const line of lines) {
    if (line.trim() !== "" && !line.startsWith("        ")) break;
    body.push(line.slice(8));
  }
  return body.join("\n");
}

function stepEnvNames(name: string): string[] {
  const step = actionText.split(`- name: ${name}\n`)[1].split("run: |\n")[0];
  return [...step.matchAll(/^ {8}([A-Z_]+): \$\{\{/gm)].map((match) => match[1]);
}

async function sandbox() {
  const root = await mkdtemp(path.join(tmpdir(), "oxaudit action "));
  const bin = path.join(root, "bin");
  const temp = path.join(root, "runner temp");
  await mkdir(bin);
  await mkdir(temp);
  for (const file of ["output", "path"]) await writeFile(path.join(root, file), "");
  return { root, bin, temp };
}

async function program(file: string, script: string) {
  await writeFile(file, `#!/usr/bin/env bash\n${script}`);
  await chmod(file, 0o755);
}

function outputs(text: string): Record<string, string> {
  return Object.fromEntries(
    text.split("\n").filter(Boolean).map((line) => [line.slice(0, line.indexOf("=")), line.slice(line.indexOf("=") + 1)]),
  );
}

async function runStep(name: string, root: string, env: Record<string, string>) {
  const script = path.join(root, `${name}.sh`);
  await writeFile(script, stepScript(name));
  try {
    const result = await exec("bash", ["-e", script], {
      cwd: root,
      env: { GITHUB_OUTPUT: path.join(root, "output"), GITHUB_PATH: path.join(root, "path"), ...env },
    });
    return { code: 0, ...result };
  } catch (error) {
    const failed = error as { code: number; stdout: string; stderr: string };
    return { code: failed.code, stdout: failed.stdout, stderr: failed.stderr };
  }
}

// --- Install ---------------------------------------------------------------

const ASSET_BODY = "#!/bin/sh\necho oxaudit 0.4.0\n";

async function installSandbox({ sums, ghFails = false }: { sums?: string; ghFails?: boolean } = {}) {
  const box = await sandbox();
  const digest = createHash("sha256").update(ASSET_BODY).digest("hex");
  const sumsText = sums ?? `${digest}  oxaudit-cli-linux-x86_64\n${"1".repeat(64)}  oxaudit-cli-linux-aarch64\n`;
  await writeFile(path.join(box.root, "sums"), sumsText);
  await writeFile(path.join(box.root, "asset"), ASSET_BODY);
  // A stand-in curl: -I answers the latest-release redirect, -o writes the asset.
  await program(path.join(box.bin, "curl"), `
out=""; url=""; head=no
while [ $# -gt 0 ]; do
  case "$1" in -o) out="$2"; shift ;; -w) shift ;; -fsSLI) head=yes ;; *) url="$1" ;; esac
  shift
done
echo "$url" >> "${box.root}/urls"
if [ "$head" = yes ]; then printf 'https://github.com/HenryCooper86/oxAudit/releases/tag/v0.4.0'; exit 0; fi
case "$url" in
  */SHA256SUMS.txt) cp "${box.root}/sums" "$out" ;;
  *) cp "${box.root}/asset" "$out" ;;
esac
`);
  await program(path.join(box.bin, "gh"), `echo "$*" >> "${box.root}/gh"\n${ghFails ? "exit 1" : "exit 0"}\n`);
  const env = (overrides: Record<string, string> = {}) => ({
    PATH: `${box.bin}:${process.env.PATH}`,
    RUNNER_OS: "Linux",
    RUNNER_ARCH: "X64",
    RUNNER_TEMP: box.temp,
    OXAUDIT_VERSION: "v0.4.0",
    OXAUDIT_REPO: "HenryCooper86/oxAudit",
    OXAUDIT_VERIFY: "true",
    GH_TOKEN: "token",
    ...overrides,
  });
  return { ...box, env };
}

test("install checks the checksum and the provenance at the release's tag, then puts the CLI on PATH", async () => {
  const box = await installSandbox();
  const result = await runStep("Install oxaudit-cli", box.root, box.env());
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.stdout, /oxaudit 0\.4\.0/);
  const out = outputs(await readFile(path.join(box.root, "output"), "utf8"));
  assert.equal(out.version, "v0.4.0");
  assert.equal(out.cli, path.join(box.temp, "oxaudit-cli-v0.4.0", "oxaudit-cli"));
  assert.equal((await readFile(path.join(box.root, "path"), "utf8")).trim(), path.dirname(out.cli));
  assert.equal(
    (await readFile(path.join(box.root, "gh"), "utf8")).trim(),
    "attestation verify oxaudit-cli-linux-x86_64 --repo HenryCooper86/oxAudit " +
      "--signer-workflow HenryCooper86/oxAudit/.github/workflows/release.yml --source-ref refs/tags/v0.4.0",
  );
  assert.match(await readFile(path.join(box.root, "urls"), "utf8"),
    /^https:\/\/github\.com\/HenryCooper86\/oxAudit\/releases\/download\/v0\.4\.0\/oxaudit-cli-linux-x86_64$/m);
});

test("install resolves latest to a tag and accepts a version without its v", async () => {
  const latest = await installSandbox();
  assert.equal((await runStep("Install oxaudit-cli", latest.root, latest.env({ OXAUDIT_VERSION: "latest" }))).code, 0);
  assert.equal(outputs(await readFile(path.join(latest.root, "output"), "utf8")).version, "v0.4.0");
  assert.match(await readFile(path.join(latest.root, "gh"), "utf8"), /--source-ref refs\/tags\/v0\.4\.0/);

  const bare = await installSandbox();
  assert.equal((await runStep("Install oxaudit-cli", bare.root, bare.env({ OXAUDIT_VERSION: "0.4.0" }))).code, 0);
  assert.equal(outputs(await readFile(path.join(bare.root, "output"), "utf8")).version, "v0.4.0");
});

test("install refuses a binary whose checksum is wrong or missing, or whose provenance fails", async () => {
  for (const sums of [`${"0".repeat(64)}  oxaudit-cli-linux-x86_64\n`, `${"0".repeat(64)}  something-else\n`]) {
    const box = await installSandbox({ sums });
    const result = await runStep("Install oxaudit-cli", box.root, box.env());
    assert.notEqual(result.code, 0);
    assert.equal(await readFile(path.join(box.root, "output"), "utf8"), "");
  }
  const box = await installSandbox({ ghFails: true });
  const result = await runStep("Install oxaudit-cli", box.root, box.env());
  assert.notEqual(result.code, 0);
  assert.equal(await readFile(path.join(box.root, "path"), "utf8"), "");
});

test("install skips the provenance check only when asked to", async () => {
  const box = await installSandbox();
  assert.equal((await runStep("Install oxaudit-cli", box.root, box.env({ OXAUDIT_VERIFY: "false" }))).code, 0);
  await assert.rejects(readFile(path.join(box.root, "gh")));
  const odd = await installSandbox();
  assert.equal((await runStep("Install oxaudit-cli", odd.root, odd.env({ OXAUDIT_VERIFY: "no" }))).code, 2);
});

test("install refuses a malformed version or repository before downloading anything", async () => {
  for (const overrides of [{ OXAUDIT_VERSION: "v1.0.0;id" }, { OXAUDIT_VERSION: "main" }, { OXAUDIT_REPO: "a/b/c" }]) {
    const box = await installSandbox();
    const result = await runStep("Install oxaudit-cli", box.root, box.env(overrides));
    assert.equal(result.code, 2, JSON.stringify(overrides));
    await assert.rejects(readFile(path.join(box.root, "urls")));
  }
});

test("install names the right asset for every published platform", async () => {
  const cases: [string, string, string][] = [
    ["Linux", "ARM64", "oxaudit-cli-linux-aarch64"],
    ["macOS", "ARM64", "oxaudit-cli-macos-universal"],
    ["macOS", "X64", "oxaudit-cli-macos-universal"],
  ];
  for (const [os, arch, asset] of cases) {
    const box = await installSandbox();
    await runStep("Install oxaudit-cli", box.root, box.env({ RUNNER_OS: os, RUNNER_ARCH: arch }));
    assert.match(await readFile(path.join(box.root, "urls"), "utf8"), new RegExp(`/${asset}$`, "m"), `${os}-${arch}`);
  }
  const box = await installSandbox();
  assert.equal((await runStep("Install oxaudit-cli", box.root, box.env({ RUNNER_ARCH: "ARM" }))).code, 2);
});

// --- Run -------------------------------------------------------------------

async function runSandbox(exitCode = 0, writesSarif = true) {
  const box = await sandbox();
  const cli = path.join(box.bin, "oxaudit-cli");
  // Records its arguments one per line, writes the --output file, exits as told.
  await program(cli, `
printf '%s\\n' "$@" > "${box.root}/args"
while [ $# -gt 0 ]; do
  if [ "$1" = --output ] && [ ${writesSarif} = true ]; then printf '{"version":"2.1.0"}' > "$2"; fi
  shift
done
exit ${exitCode}
`);
  const env = (overrides: Record<string, string> = {}) => ({
    PATH: process.env.PATH ?? "",
    RUNNER_TEMP: box.temp,
    GITHUB_RUN_ID: "7",
    GITHUB_ACTION: "oxaudit",
    OXAUDIT_CLI: cli,
    INPUT_COMMAND: "scan",
    INPUT_TARGET: ".",
    INPUT_ARGS: "",
    INPUT_FAIL_ON: "",
    INPUT_SARIF: "",
    INPUT_UPLOAD: "false",
    ...overrides,
  });
  const args = async () => (await readFile(path.join(box.root, "args"), "utf8")).trimEnd().split("\n");
  return { ...box, env, args };
}

test("run passes the threshold, the SARIF report and the target after --", async () => {
  const box = await runSandbox(1);
  const result = await runStep("Run oxaudit-cli", box.root, box.env({
    INPUT_FAIL_ON: "high", INPUT_SARIF: "reports/oxaudit.sarif", INPUT_TARGET: "-src", INPUT_ARGS: "--no-secrets  --ignore-dir vendor",
  }));
  // The gate's exit code is recorded, not raised, so the upload can still run.
  assert.equal(result.code, 0, result.stderr);
  assert.deepEqual(await box.args(), [
    "scan", "--no-secrets", "--ignore-dir", "vendor", "--fail-on", "high",
    "--format", "sarif", "--output", "reports/oxaudit.sarif", "--", "-src",
  ]);
  assert.deepEqual(outputs(await readFile(path.join(box.root, "output"), "utf8")),
    { "exit-code": "1", sarif: "reports/oxaudit.sarif" });
});

test("run leaves args literal: no globbing, expansion or command substitution", async () => {
  const box = await runSandbox();
  await runStep("Run oxaudit-cli", box.root, box.env({ INPUT_ARGS: "--ignore-dir * $(touch pwned) ;id" }));
  assert.deepEqual(await box.args(), ["scan", "--ignore-dir", "*", "$(touch", "pwned)", ";id", "--", "."]);
  await assert.rejects(readFile(path.join(box.root, "pwned")));
});

test("upload-sarif writes the report to a temporary file when no path is given", async () => {
  const box = await runSandbox();
  assert.equal((await runStep("Run oxaudit-cli", box.root, box.env({ INPUT_UPLOAD: "true", INPUT_COMMAND: "deps" }))).code, 0);
  const sarif = path.join(box.temp, "oxaudit-deps-7-oxaudit.sarif");
  assert.equal(outputs(await readFile(path.join(box.root, "output"), "utf8")).sarif, sarif);
  assert.deepEqual((await box.args()).slice(-4), ["--output", sarif, "--", "."]);
});

test("run refuses conflicting or unsupported inputs before running the CLI", async () => {
  const refused: Record<string, string>[] = [
    { INPUT_COMMAND: "export" },
    { INPUT_COMMAND: "scan;id" },
    { INPUT_FAIL_ON: "severe" },
    { INPUT_FAIL_ON: "high", INPUT_ARGS: "--fail-on=low" },
    { INPUT_SARIF: "x.sarif", INPUT_ARGS: "--format json" },
    { INPUT_SARIF: "x.sarif", INPUT_ARGS: "-o other.sarif" },
    { INPUT_COMMAND: "sca", INPUT_UPLOAD: "true" },
    { INPUT_UPLOAD: "yes" },
  ];
  for (const overrides of refused) {
    const box = await runSandbox();
    const result = await runStep("Run oxaudit-cli", box.root, box.env(overrides));
    assert.equal(result.code, 2, JSON.stringify(overrides));
    await assert.rejects(readFile(path.join(box.root, "args")), JSON.stringify(overrides));
  }
});

test("a completed run that wrote no SARIF fails instead of skipping the upload silently", async () => {
  const box = await runSandbox(0, false);
  const result = await runStep("Run oxaudit-cli", box.root, box.env({ INPUT_SARIF: "x.sarif" }));
  assert.equal(result.code, 2);
  // An incomplete run (exit 3) without a report is left to the result step.
  const incomplete = await runSandbox(3, false);
  assert.equal((await runStep("Run oxaudit-cli", incomplete.root, incomplete.env({ INPUT_SARIF: "x.sarif" }))).code, 0);
  assert.deepEqual(outputs(await readFile(path.join(incomplete.root, "output"), "utf8")), { "exit-code": "3" });
});

// --- Result ----------------------------------------------------------------

test("the result step fails on findings, incomplete scans and errors", async () => {
  for (const [status, code] of [["0", 0], ["1", 1], ["3", 3], ["2", 2], ["", 2]] as const) {
    const box = await sandbox();
    const result = await runStep("Apply the result", box.root, { PATH: process.env.PATH ?? "", STATUS: status });
    assert.equal(result.code, code, `status ${status || "(none)"}`);
  }
});

// --- Shape -----------------------------------------------------------------

test("inputs reach the shell through env only, and the upload is pinned and conditional", () => {
  for (const name of ["Install oxaudit-cli", "Run oxaudit-cli", "Apply the result"]) {
    assert.doesNotMatch(stepScript(name), /\$\{\{/, `${name}: no template substitution in the script`);
    assert.ok(stepEnvNames(name).length > 0, `${name} takes its inputs from env`);
  }
  const upload = actionText.split("- name: Upload SARIF to code scanning\n")[1].split("\n    - name:")[0];
  assert.match(upload, /uses: github\/codeql-action\/upload-sarif@[0-9a-f]{40} /);
  assert.match(upload, /inputs\.upload-sarif == 'true' && steps\.run\.outputs\.sarif != ''/);
  // The gate is applied after the upload, so findings still reach code scanning.
  assert.ok(actionText.indexOf("- name: Apply the result") > actionText.indexOf("- name: Upload SARIF"));
});
