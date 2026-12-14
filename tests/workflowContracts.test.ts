import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import test from "node:test";

const packageJson = JSON.parse(
  await readFile(new URL("../package.json", import.meta.url), "utf8"),
);
const securityWorkflow = await readFile(
  new URL("../.github/workflows/security.yml", import.meta.url),
  "utf8",
);
const releaseWorkflow = await readFile(
  new URL("../.github/workflows/release.yml", import.meta.url),
  "utf8",
);
const selfScanWorkflow = await readFile(
  new URL("../.github/workflows/self-scan.yml", import.meta.url),
  "utf8",
);

test("the JavaScript dependency audit is an executable CI contract", () => {
  // Scoped to shipped dependencies while GHSA-fc5q-39xc-vjpf (picomatch, every
  // release through 4.0.7, no patched version) affects only dev tooling.
  // Drop --omit=dev once a patched picomatch is published.
  assert.equal(
    packageJson.scripts["audit:dependencies"],
    "npm audit --omit=dev --audit-level=high",
  );
  assert.match(securityWorkflow, /npm run audit:dependencies/);
});

test("release SBOM generators use exact versions", () => {
  assert.match(
    releaseWorkflow,
    /cargo install cargo-cyclonedx --version 0\.5\.10 --locked/,
  );
  assert.match(releaseWorkflow, /@cyclonedx\/cyclonedx-npm@6\.0\.1/);
  assert.doesNotMatch(releaseWorkflow, /cyclonedx-npm@latest/);
});

test("desktop installers are signed, or unsigned by a recorded decision the notes repeat", () => {
  const desktop = releaseWorkflow.split("\n  bundle-desktop:\n")[1]?.split("\n  bundle-cli:\n")[0] ?? "";
  assert.match(
    desktop,
    /node tools\/require-release-signing\.mjs "\$\{\{ runner\.os \}\}" \$UNSIGNED_DESKTOP/,
  );
  assert.match(releaseWorkflow, /^ {2}UNSIGNED_DESKTOP: /m);
  // The signing secrets reach the decision and the signed build, never the
  // unsigned one.
  const unsigned = desktop.split("- name: Build the unsigned bundle")[1]?.split("- name:")[0] ?? "";
  assert.match(unsigned, /steps\.signing\.outputs\.signed != 'true'/);
  assert.doesNotMatch(unsigned, /secrets\./);
  assert.match(desktop, /steps\.signing\.outputs\.signed == 'true'/);
  // An unsigned installer is never published without saying so.
  assert.match(releaseWorkflow, /The macOS app is not signed by an Apple developer account/);
  assert.match(releaseWorkflow, /The Windows installers are not signed/);
});

test("the universal macOS app gets a merged command line before it is bundled", () => {
  const desktop = releaseWorkflow.split("\n  bundle-desktop:\n")[1]?.split("\n  bundle-cli:\n")[0] ?? "";
  const order = [
    "tauri build -- --no-bundle",
    "lipo -create -output src-tauri/target/universal-apple-darwin/release/oxaudit-cli",
    "tauri bundle --",
    "for binary in oxaudit oxaudit-cli",
  ].map((text) => desktop.indexOf(text));
  assert.ok(order.every((position) => position >= 0), String(order));
  assert.deepEqual(order, [...order].sort((a, b) => a - b));
});

test("every shipped command line finds the planted findings before it is staged", () => {
  const cli = releaseWorkflow.split("\n  bundle-cli:\n")[1]?.split("\n  container-build:\n")[0] ?? "";
  const smoke = cli.indexOf("- name: Smoke-test the command line");
  assert.ok(smoke > 0);
  assert.ok(smoke < cli.indexOf("- name: Stage and checksum the artifact"));
  // Windows programs cannot open the shell's /tmp.
  assert.doesNotMatch(cli, /\/tmp\/smoke/);
});

test("a release needs no configured secret, and minisign signs only when its key exists", () => {
  // Provenance and keyless Sigstore signatures come from the run's own
  // identity, so their steps carry no condition.
  assert.match(
    releaseWorkflow,
    /- uses: actions\/attest-build-provenance@[0-9a-f]{40}[^\n]*\n\s+with:/,
  );
  assert.match(
    releaseWorkflow,
    /- name: Sign the CLI binaries and checksums keylessly\n\s+env:/,
  );
  // minisign depends on a stored key: skipped, not failed, without it.
  assert.match(
    releaseWorkflow,
    /MINISIGN_CONFIGURED: \$\{\{ secrets\.MINISIGN_PRIVATE_KEY != '' \}\}/,
  );
  assert.match(
    releaseWorkflow,
    /- name: Sign the CLI binaries and checksums with minisign\n\s+if: env\.MINISIGN_CONFIGURED == 'true'/,
  );
  // The key reaches exactly one step.
  assert.equal(
    releaseWorkflow.match(/secrets\.MINISIGN_PRIVATE_KEY \}\}/g)?.length,
    1,
  );
  // The notes say which case a release is, so a missing .minisig is not
  // mistaken for a removed one.
  assert.match(releaseWorkflow, /This release carries no minisign signatures/);
  assert.match(releaseWorkflow, /They are signed with minisign as well/);
});

test("a refused container push does not block the release, and everything else does", () => {
  const publish = releaseWorkflow.split("\n  publish:\n")[1] ?? "";
  const condition = publish.split("runs-on:")[0];
  for (const need of ["bundle-linux", "bundle-cli", "bundle-desktop", "sbom"]) {
    assert.match(
      condition,
      new RegExp(`needs\\.${need}\\.result == 'success'`),
      need,
    );
  }
  assert.doesNotMatch(condition, /needs\.container/);
  assert.doesNotMatch(condition, /!failure\(\)/);
  assert.match(condition, /!cancelled\(\)/);
  assert.match(
    condition,
    /startsWith\(github\.ref, 'refs\/tags\/v'\) && !inputs\.dry_run/,
  );
  // The notes state the absence instead of staying silent about it.
  assert.match(releaseWorkflow, /This release has no container image/);
});

test("CI-installed Rust security tools use exact versions", () => {
  assert.match(
    securityWorkflow,
    /cargo install cargo-deny --version 0\.20\.2 --locked/,
  );
  assert.match(
    securityWorkflow,
    /cargo install cargo-fuzz --version 0\.13\.2 --locked/,
  );
});

test("self-scan excludes the intentionally vulnerable benchmark corpus", async () => {
  // The exclusion lives in the repository's own project config, which the
  // self-scan reads; the workflow must not opt out of it.
  const config = await readFile(
    new URL("../.oxaudit/config.toml", import.meta.url),
    "utf8",
  );
  const ignored = config.match(/^ignore_dirs\s*=\s*\[([^\]]*)\]/m)?.[1] ?? "";
  assert.match(ignored, /"benchmarks"/);
  assert.doesNotMatch(selfScanWorkflow, /--no-config/);
});
