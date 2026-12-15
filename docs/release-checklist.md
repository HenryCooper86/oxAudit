# Release checklist

Last reviewed **2026-12-14** against the GitHub repository/release API, the
release workflow runs, the container registry, and a live download-and-verify
exercise. The repository is public and
[v0.4.0](https://github.com/HenryCooper86/oxAudit/releases/tag/v0.4.0) is the
latest published release (GitHub's release list on 2026-12-14). Earlier
reviews (2026-10-10, 2026-10-20, 2026-10-29, 2026-11-02, 2026-11-17) covered earlier
release states; their exercised evidence is kept below.

**The repository was re-created on 2026-11-07.** Observed on 2026-11-17:

- Its tags came across, but no GitHub release older than v0.3.1 exists in it: the
  release API listed none before v0.3.1 was published, and
  `releases/download/v0.2.7/SHA256SUMS.txt` returned 404. The rows for
  earlier releases below describe the repository before it was re-created.
- The container package `ghcr.io/henrycooper86/oxaudit` survived the
  re-creation but was linked to no repository, and the registry refused
  pushes from this repository's release workflow with
  `permission_denied: write_package` for v0.3.0, v0.3.1, v0.3.2 and the first
  v0.3.3 run. The workflow token had `Packages: write` and `docker login`
  succeeded each time; the owner's own token was accepted. The refusal ended
  once the owner granted this repository the Write role under the package's
  "Manage Actions access", and the second v0.3.3 run pushed and signed the
  image. `gh workflow run registry-access.yml` asks the registry the same
  question in about a minute, without building or writing anything; run it
  before a release if the package's settings have changed.
- The tags `v0.1.0`, `v0.2.0`, `v0.2.1`, `v0.2.2`, `v0.2.3`, `v0.2.5`,
  `v0.2.6`, `v0.2.7` and `v0.3.0` were deleted on 2026-11-17 at the owner's
  request; none had a release in this repository. The remaining tags were
  `v0.3.1`, `v0.3.2` and `v0.3.3`; `v0.4.0` followed on 2026-12-14. Commands in the dated evidence below that
  name the deleted tags no longer resolve.
- The 27 container image versions published before v0.3.3 (the v0.2.0,
  v0.2.1, v0.2.2, v0.2.6 and v0.2.7 indexes, their per-architecture images
  and signatures) were deleted from the registry on 2026-11-17 at the owner's
  request. The five versions that make up v0.3.3 remain, and its image still
  pulled by digest afterwards. Image digests in the dated evidence below no
  longer resolve.
- The repository holds no Actions secrets or variables, so no minisign key
  and no native signing credentials.
- On 2026-11-17 pushes did not start workflows and every run was started by
  hand. On 2026-12-14 they did: pushing the `v0.4.0` tag started its release
  run. Check `gh run list --workflow release.yml` after pushing a tag, and only
  if no run appears start it with
  `gh workflow run release.yml --ref <tag> -f dry_run=false`.

## Observed release state

- [The repository](https://github.com/HenryCooper86/oxAudit) is public
  (API `visibility: public`, default branch `main`).
- Tags: `v0.1.0`, `v0.2.0`, `v0.2.1`, `v0.2.2`, `v0.2.3`, `v0.2.5`, `v0.2.6`,
  `v0.2.7`.
  There is no `v0.2.4` tag: commit `7b5e1b8` ("prepare 0.2.4") moved the
  version declarations to 0.2.4 but was never tagged; `v0.2.5` followed it.

| Tag | Commit | Release workflow | GitHub release |
| --- | --- | --- | --- |
| `v0.4.0` | `48369c3` | first attempt: GitHub had no free macOS runner, so the macOS desktop job was dropped before its first step and nothing was published; re-running the failed job on the same run succeeded in full | Published 2026-12-14 14:06 UTC, 19 uploaded assets: the 16 of v0.3.3 plus the macOS `.dmg` and the Windows `-setup.exe` and `.msi`, all unsigned. No minisign signatures. The release notes say both |
| `v0.3.3` | `7aad536` | first run: publish job succeeded but both container jobs failed, and its image-less draft was deleted unpublished; second run on the same tag succeeded in full | Published 2026-11-17 15:07 UTC, 16 uploaded assets: the 15 of v0.3.2 plus `oxaudit-container.txt`. No minisign signatures; the release notes say so |
| `v0.3.2` | `30035a5` | publish job succeeded; both container jobs failed (registry refused the push, though the package was linked to the repository by then) | Published 2026-11-17 12:21 UTC, 15 uploaded assets with the same names as v0.3.1. Linux binaries built on Ubuntu 22.04. No container image and no minisign signatures; the release notes state both |
| `v0.3.1` | `8c53da8` | publish job succeeded; both container jobs failed (registry refused the push) | Published 2026-11-17 08:29 UTC, 15 uploaded assets: four CLIs with a Sigstore bundle each, three Linux desktop packages, two SBOMs, `SHA256SUMS.txt` and its bundle. No container image and no minisign signatures; the release notes state both |
| `v0.3.0` | `a1a648e` | failed three times: the container push was refused and, at that tag, a failed container job blocked publication | None. The tag was deleted on 2026-11-17; v0.3.1 is the same code with the workflow fixed |
| `v0.2.7` | `063b07e` | succeeded | Published 2026-10-29 08:43:55 UTC (release ID `427621649`, 25 uploaded assets); GitHub's latest-release response on 2026-11-02 |
| `v0.2.6` | `c9f0568` | succeeded | Published 2026-10-26 08:58:36 UTC (release ID `423719831`, 25 uploaded assets) |
| `v0.2.5` | `b9a1012` | cancelled | None. Its SBOM selection bug was fixed in v0.2.6 (see [the v0.2.6 notes](releases/v0.2.6.md)); the tag is preserved |
| `v0.2.3` | `27cd5e8` | cancelled | None |
| `v0.2.2` | `460808b` | succeeded | **Draft only** (release ID `423497431`, 25 assets), never published |
| `v0.2.1` | `d45386d` | succeeded | Published 2026-10-25 12:08:19 UTC (release ID `423376730`, 25 assets) |
| `v0.2.0` | `8b07a29` | succeeded after four failed runs | Published 2026-10-25 11:26:30 UTC (release ID `423353387`, 25 assets) |
| `v0.1.0` | `e6614a3` | succeeded | Published 2026-09-26 05:26:54 UTC (release ID `397101533`, 20 assets), plus a duplicate draft (below) |

**Owner review remains** for two drafts. Do not delete either as part of
documentation work, and do not publish either without reviewing its origin
and artifacts:

- The v0.2.2 draft (release ID `423497431`) was created by a successful
  release run on 2026-10-25 but never published;
  v0.2.3, v0.2.5 and v0.2.6 followed. The registry still carries `v0.2.2`
  container tags pushed by that run.
- A separate draft named oxAudit v0.1.0 (release ID `397102898`) also
  references tag `v0.1.0`. Confirmed on 2026-10-20: nine core assets (three
  CLIs, three Linux desktop packages, two SBOMs, `SHA256SUMS.txt`) and no
  cosign bundle or minisign attachments, unchanged since 2026-09-26 05:24:34
  UTC; on 2026-10-29 the release API still lists it with nine assets. It is
  not evidence that the published v0.1.0 release is incomplete.

The published v0.2.7 release, like v0.2.6, carries **twenty-five uploaded assets**: four
CLIs with three signature sidecars each, three Linux desktop packages, two
SBOMs, `oxaudit-container.txt`, and `SHA256SUMS.txt` with its minisign and
Sigstore signatures. The release page's larger count includes GitHub's two
auto-generated source archives (zip/tarball), which are not uploads and are
not covered by `SHA256SUMS.txt`. The canonical per-platform artifact
inventory — exact file names, the container reference, and which verification applies
to which file — is the single matrix in
[Getting started: platform availability and verification](getting-started.md#platform-availability-and-verification).
Update that matrix instead of copying inventories here.

### Exercised verification

#### 2026-12-14, v0.4.0, macOS arm64 and Linux containers

- `SHA256SUMS.txt` lists 13 files, and each digest equals the one GitHub
  reports for the asset. `shasum -a 256 -c` passed for the downloaded macOS
  `.dmg`, Windows `-setup.exe`, macOS CLI and `oxaudit-container.txt`.
- `gh attestation verify` with `--source-ref refs/tags/v0.4.0` and
  `--source-digest 48369c329c15614c55978c7be1f32b9cfd9f03b6` exited 0 for
  those four files, `SHA256SUMS.txt` and `oxaudit-cli-linux-x86_64`.
- The app in the `.dmg` passed `codesign --verify --deep --strict` (ad-hoc
  signature), holds x86_64 and arm64 code, reports version 0.4.0, and stayed
  running when started on arm64.
- `scripts/install.sh` without a version installed a binary that printed
  `oxaudit 0.4.0`.
- The x86_64 and aarch64 CLIs (digests equal to the release's) printed
  `oxaudit 0.4.0` in Debian 12 linux/amd64 and linux/arm64 containers, and each
  found the five planted findings in `benchmarks/ground-truth/source-smoke`.
- The image
  `ghcr.io/henrycooper86/oxaudit@sha256:ab621b2054711c4d11327a8eaa3a2b505c04984d993fc2eeae82e534eab654b7`
  was pulled without credentials, printed `oxaudit 0.4.0` and found the five
  planted findings in `benchmarks/ground-truth/source-smoke`. Its server
  started on a fresh named volume, served the GUI (HTTP 200), and refused
  `/api` without a token (401).

Not exercised for v0.4.0: installing or running anything on Windows, the macOS
app on an Intel Mac or through the Gatekeeper prompt, the Linux desktop
packages, `cosign verify-blob` and `cosign verify` (cosign was not installed),
and the CI templates on their systems.

#### 2026-11-17, v0.3.3, macOS arm64 and Linux containers

- `shasum -a 256 -c` over the release `SHA256SUMS.txt` passed for the
  downloaded `oxaudit-cli-linux-x86_64`, `oxaudit-cli-macos-universal` and
  `oxaudit-container.txt`; the macOS binary printed `oxaudit 0.3.3`.
- `gh attestation verify` with `--cert-identity` set to the
  `refs/tags/v0.3.3` release workflow, `--source-ref refs/tags/v0.3.3` and
  `--source-digest 7aad53677fc08adf0d3d7645f26ed22f092b0978` exited 0 for
  both CLIs, `SHA256SUMS.txt` and `oxaudit-container.txt`.
- The x86_64 CLI printed `oxaudit 0.3.3` in a `debian:12-slim` linux/amd64
  container.
- `docker buildx imagetools inspect` of
  `ghcr.io/henrycooper86/oxaudit@sha256:1825a8b82c7369ff98786e286e6910a7303eb02274cbffb149ed0ae13b0ffb54`
  (the reference in `oxaudit-container.txt`) resolved linux/amd64 and
  linux/arm64 manifests. The image, pulled by that digest on arm64, printed
  `oxaudit 0.3.3`; started with `--entrypoint oxaudit-server` on a fresh
  container it served the GUI (HTTP 200), answered a request for the main
  script with `Content-Encoding: gzip`, and refused `/api` without a token
  (401).

Not exercised for v0.3.3: the installer script, `cosign verify-blob` and
`cosign verify` (cosign was not installed), the Linux aarch64 and Windows
CLIs, the desktop packages, the amd64 image, and the CI templates on their
systems.

#### 2026-11-17, v0.3.2, macOS arm64 and Linux containers

- `shasum -a 256 -c` over the release `SHA256SUMS.txt` passed for the
  downloaded `oxaudit-cli-linux-x86_64` and `oxaudit-cli-macos-universal`;
  the macOS binary printed `oxaudit 0.3.2`.
- `gh attestation verify` with `--cert-identity` set to the
  `refs/tags/v0.3.2` release workflow, `--source-ref refs/tags/v0.3.2` and
  `--source-digest 30035a526239cc4b0f62a14a931a20f8ccc61aa8` exited 0 for
  both CLIs and for `SHA256SUMS.txt`.
- Both Linux CLIs import no glibc symbol newer than `GLIBC_2.34`. The x86_64
  CLI printed `oxaudit 0.3.2` in `debian:12-slim`, `ubuntu:22.04` and
  `rockylinux:9-minimal` linux/amd64 containers, and the aarch64 CLI in a
  `debian:12-slim` linux/arm64 container.

Not exercised for v0.3.2: the installer script, `cosign verify-blob`, the
Windows CLI, the desktop packages, and the CI templates on their systems.

#### 2026-11-17, v0.3.1, macOS arm64 and a Linux x86_64 container

- `OXAUDIT_VERSION=v0.3.1 sh scripts/install.sh` with a temporary
  `OXAUDIT_INSTALL_DIR` printed `oxaudit-cli-macos-universal: OK` and
  installed a binary that printed `oxaudit 0.3.1`.
- `shasum -a 256 -c` over the release `SHA256SUMS.txt` passed for the
  downloaded `oxaudit-cli-linux-x86_64` and `oxaudit-cli-macos-universal`.
- `gh attestation verify` with `--cert-identity` set to the
  `refs/tags/v0.3.1` release workflow, `--source-ref refs/tags/v0.3.1` and
  `--source-digest 8c53da85a5e6c864dfa0ff683765428d1038281a` exited 0 for
  both CLIs and for `SHA256SUMS.txt`; the Linux CLI checked against
  `--source-ref refs/tags/v0.3.0` exited 1.
- In an `ubuntu:24.04` linux/amd64 container, the steps of
  `examples/ci/gitlab-ci.yml` ran against the published binary: the
  digest-pinned install, a source scan that exited 1 at `--fail-on high`, an
  `sca` run that exited 1 on a policy violation, the offline re-renders, and
  a CycloneDX export, leaving every report file.
- In a `debian:12-slim` container the same binary failed to start
  (`GLIBC_2.38`/`GLIBC_2.39` not found): the Linux CLIs need glibc 2.39.

Not exercised on 2026-11-17: `cosign verify-blob` (cosign was not
installed), the Linux aarch64 and Windows CLIs, the desktop packages, the
composite Action or the consumer CI example in a real GitHub repository, and
the Jenkins, Azure, Bitbucket and CircleCI templates on those systems.

#### 2026-11-02, v0.2.7, macOS arm64

Observed on one macOS arm64 machine, isolated to temporary directories (no
system PATH or user-directory changes):

- `OXAUDIT_VERSION=v0.2.7 sh scripts/install.sh` with a temporary
  `OXAUDIT_INSTALL_DIR` installed a binary that printed `oxaudit 0.2.7`.
- `shasum -a 256 -c` over the release `SHA256SUMS.txt` passed for the
  downloaded `oxaudit-cli-linux-x86_64` and `oxaudit-cli-macos-universal`;
  the downloaded macOS binary printed `oxaudit 0.2.7`.
- `minisign -Vm` against the committed `minisign.pub` verified
  `SHA256SUMS.txt`, `oxaudit-cli-linux-x86_64` and
  `oxaudit-cli-macos-universal`.
- `gh attestation verify oxaudit-cli-linux-x86_64 --repo HenryCooper86/oxAudit`
  with `--cert-identity` set to the `refs/tags/v0.2.7` release workflow,
  `--source-ref refs/tags/v0.2.7` and `--source-digest
  063b07e220b65310d84d317e15ee4ad2021709dc` exited 0, as did the same
  check (without `--cert-identity`) on `oxaudit-cli-macos-universal`; that
  binary checked against `--source-ref refs/tags/v0.2.6` exited 1.
- `docker buildx imagetools inspect` of
  `ghcr.io/henrycooper86/oxaudit@sha256:c078067e3dcfc2055c3475462d7d80d10bd50874a2429741bf02b9c1e99e518c`
  (the reference in `oxaudit-container.txt`) resolved an OCI image index with
  linux/amd64 and linux/arm64 manifests.

Not exercised on 2026-11-02: pulling or running the v0.2.7 image (so its
`/data` ownership fix is not yet observed), `cosign verify-blob` and `cosign
verify` (cosign was not installed), Linux or Windows execution of any asset,
the composite Action or the consumer CI example in a real GitHub repository,
and native codesigning or notarization state.

#### 2026-10-29, v0.2.6, macOS arm64

Observed on one macOS arm64 machine, isolated to temporary directories (no
system PATH or user-directory changes):

- `OXAUDIT_VERSION=v0.2.6 sh scripts/install.sh` with a temporary
  `OXAUDIT_INSTALL_DIR` downloaded `oxaudit-cli-macos-universal`, printed
  `oxaudit-cli-macos-universal: OK`, and installed a binary that printed
  `oxaudit 0.2.6`. The same run with `shasum` absent from `PATH` verified
  through `sha256sum`; with neither present the installer exited 2 and
  installed nothing.
- `shasum -a 256 -c` over the release `SHA256SUMS.txt` passed for the
  downloaded `oxaudit-cli-linux-x86_64`, `oxaudit-cli-macos-universal`, and
  `oxaudit-container.txt`.
- `minisign -Vm` against the committed `minisign.pub` verified
  `SHA256SUMS.txt`, `oxaudit-cli-linux-x86_64`, and
  `oxaudit-cli-macos-universal` (and the latter under another file name with
  `-x`).
- `gh attestation verify oxaudit-cli-linux-x86_64 --repo HenryCooper86/oxAudit`
  with `--cert-identity` set to the `refs/tags/v0.2.6` release workflow,
  `--source-ref refs/tags/v0.2.6`, and `--source-digest
  c9f0568dc3ac890fcd9122e08f58cf92c9141b47` exited 0; the same check with a
  wrong `--source-digest` exited 1.
- With an empty Docker configuration (no credentials),
  `docker pull ghcr.io/henrycooper86/oxaudit@sha256:173ebb003c1e9855d3e07ff7140b7f6b827e52f088ce954af98bec9e44ceb4cf`
  succeeded; the index lists linux/amd64 and linux/arm64, and the arm64 image
  printed `oxaudit 0.2.6`. Its headless server started and served the GUI
  (HTTP 200, `/api` without a token 401) only after the `/data` volume was
  made writable by the image's `scanner` user; with a fresh named volume it
  exits with "cannot prepare the data directory". The
  [server guide](headless-server.md#container) documents the workaround.

Not exercised on 2026-10-29: `cosign verify-blob` and `cosign verify`
(cosign was not installed), Linux or Windows execution of any asset, the
composite Action or the consumer CI example in a real GitHub repository, and
native codesigning or notarization state.

#### 2026-10-20, v0.1.0, macOS arm64

- `OXAUDIT_VERSION=v0.1.0 sh scripts/install.sh` with a temporary
  `OXAUDIT_INSTALL_DIR` downloaded `oxaudit-cli-macos-universal`, printed
  `oxaudit-cli-macos-universal: OK` against the release `SHA256SUMS.txt`,
  and installed the binary.
- `gh attestation verify <installed oxaudit-cli> --repo HenryCooper86/oxAudit`
  exited 0. A second verification also required the exact certificate identity
  `https://github.com/HenryCooper86/oxAudit/.github/workflows/release.yml@refs/tags/v0.1.0`
  and `--source-ref refs/tags/v0.1.0`; it exited 0. The exercised provenance
  therefore passed both repository-scoped and tagged release-workflow checks.
- The installed binary printed `oxaudit 0.1.0`; its SHA-256 matches the
  GitHub asset digest `2b60f9180484465155c6e2ff600cd4c29a378c177177cafd682ba04b60d8f133`
  from the release API; `lipo` reports x86_64 + arm64 (execution observed on
  arm64 only).
- Scanning one copied inert `handler.js` with
  `--format json --output <file> --fail-on high` (child `HOME` in temp, and
  a loopback HTTP(S) proxy that refuses connections) exited 1 with
  `filesScanned: 1`, rule `js-eval`, and one refused optional enrichment
  request — the published binary behaves like the pilot CLI under the same
  refusal harness.

Not exercised then: Linux or Windows execution of any asset, `minisign -Vm`
and `cosign verify-blob` verification commands, native codesigning or
notarization state, and container pulls. The 2026-10-10 review likewise did
not download assets; its inventory check was availability-only.

## What the current workflow is configured to build

The [release workflow](../.github/workflows/release.yml) verifies versions,
frontend and Rust checks before building. A real tag release is configured
to produce desktop installers for macOS (universal), Windows x86_64 and Linux
x86_64; Linux x86_64/aarch64, macOS
universal, and Windows x86_64 CLIs; both SBOMs; one merged checksum list;
build-provenance attestations; keyless cosign bundles and minisign
signatures for the CLI binaries and the checksum list; and — on real tag
runs only — native linux/amd64 and linux/arm64 container images merged into
one cosign-signed index, staged as `oxaudit-container.txt` (and listed in
`SHA256SUMS.txt`). It creates a
draft release for human review, then uploads the signature sidecars.

### Signing posture

[`tools/require-release-signing.mjs`](../tools/require-release-signing.mjs)
decides per platform: **none needed for Linux**, six `APPLE_*` secrets for
macOS, two `WINDOWS_CERTIFICATE*` secrets for Windows.

| Credentials for the platform | Installer |
| --- | --- |
| All present | Signed, and notarized on macOS |
| None | Unsigned while the workflow's `UNSIGNED_DESKTOP` is `--allow-unsigned`; otherwise the build fails |
| Some | The build fails |

Owner decision 2026-12-14: ship the macOS and Windows installers unsigned until
the developer accounts exist. This replaces the decision of 2026-09-26 not to
ship them, and the `DESKTOP_BUNDLES` repository variable is gone. An unsigned
macOS app still carries an ad-hoc signature; without one macOS calls a
downloaded app damaged and offers no way to open it. The release notes state
which case a release is and how to open an unsigned installer.

When the Apple account exists, add the six secrets, run a dry run, and confirm
the app is notarized. Once both platforms are signed, set `UNSIGNED_DESKTOP` to
an empty string so that losing a secret fails the release.

The committed `minisign.pub` is the offline verification key, and CI reads
`MINISIGN_PRIVATE_KEY` from repository secrets. Keep the private key out of
the repository; if it is exposed, rotate the keypair and document the new
verification key before the next release.

### Container availability

The workflow builds and pushes the multi-architecture image to
`ghcr.io/henrycooper86/oxaudit`, cosign-signs its index, and stages the
digest-pinned reference as the release asset `oxaudit-container.txt`. On
2026-10-20, before any v0.2.x release, an anonymous manifest request was
refused (**403**). The completed v0.2.0, v0.2.1, v0.2.2 and v0.2.6 runs
pushed images (the registry lists their tags), and on 2026-10-29 the package
was publicly pullable: an anonymous `docker pull` of
the v0.2.6 digest
`sha256:173ebb003c1e9855d3e07ff7140b7f6b827e52f088ce954af98bec9e44ceb4cf`
succeeded (see [exercised verification](#exercised-verification)). Package
visibility is a registry setting, separate from repository visibility, so
re-confirm an anonymous pull by the new digest for each release. Advertise the
digest from `oxaudit-container.txt`, not a tag: `latest` and `v<version>` tags
are mutable, and the registry also holds tags for the unpublished v0.2.2
draft.

With the v0.2.6 image, the documented `docker run … -v oxaudit-data:/data
--entrypoint oxaudit-server` command fails with a fresh named volume, because
`/data` is not created owned by the image's unprivileged `scanner` user. The
[server guide](headless-server.md#container) gives the one-time ownership
step. The `Dockerfile` on `main` now creates `/data` owned by `scanner`, so
the next published image should start on a fresh volume; confirm that as
part of the next release's container check.

## Next release procedure

1. Choose a new, unpublished version. Update `src-tauri/Cargo.toml` and
   `package.json` together and run `node tools/check-versions.mjs`.
   **Do not recreate or move any existing tag**, published or not
   (`v0.2.5` stays, for example, although its run was cancelled).
2. Run the checks required by the release workflow and review a manual
   `dry_run=true` build. Confirm platform coverage and expected file names
   against the [matrix](getting-started.md#platform-availability-and-verification),
   including the application SBOM's name, version and dependencies (the
   v0.2.5 failure). A dry run skips container publishing; verify that
   reference after the real tag run.
3. Confirm the intended desktop signing posture and secret configuration
   ([signing posture](#signing-posture)).
4. Tag the reviewed commit with the new `v<version>` tag and push that tag.
   Wait for all required build, signing, attestation, and container jobs.
5. Review the resulting draft by release ID: CLI/Linux/SBOM inventory,
   checksum coverage, cosign/minisign attachments, provenance, container
   digest, and accurate platform notes. Publish only the reviewed new
   release. Review the leftover v0.1.0 and v0.2.2 drafts separately.
6. Exercise the pinned release from a clean machine: the composite Action
   against a sample repository, the installer, `minisign -Vm`,
   `cosign verify-blob` with the expected workflow identity/issuer, and
   `gh attestation verify` on a downloaded binary — the 2026-10-29 pass
   covered the installer, minisign, one tag- and commit-bound attestation,
   and the container pull on macOS arm64 only; cosign, Linux and Windows
   execution, and the Action are still unexercised. Confirm a container pull
   by the released digest without credentials.
7. Record the tested version, platform, checks, and remaining limitations.
   Once the release is verified, add it to the changelog preamble's
   "Published releases are …" sentence and move every pointer to it.
   `tools/check-versions.mjs` (run by CI) fails while one of these still
   names another release: the README's latest-release link, Action example
   and consumer-workflow summary; the installation guide's latest-release
   link and platform-matrix check; and `OXAUDIT_TOOL_VERSION` in
   [the consumer CI example](../examples/ci/oxaudit.yml). The script does not
   check commits, checksums or digests, so update these by hand from the
   release itself: the CI example's `OXAUDIT_TOOL_COMMIT` and
   `OXAUDIT_TOOL_SHA256`, the installation guide's tagged commit and image
   digest, and the [server guide](headless-server.md#container)'s image
   digest. Switch the CI example from its `jq` SARIF prefix step to
   `--sarif-uri-prefix` once the published CLI has that flag. The pointers
   also include the default `version` of [`action/action.yml`](../action/action.yml)
   and the examples in [`action/README.md`](../action/README.md).
8. Publishing the release starts the [Distribute](../.github/workflows/distribute.yml)
   workflow. It checks the release's `SHA256SUMS.txt` attestation, writes the
   Homebrew formula with `tools/homebrew-formula.mjs` and the Marketplace copy
   of the action with `tools/prepare-action-mirror.mjs`, and, when the
   repository secret `DISTRIBUTION_TOKEN` is set (a fine-grained token with
   Contents read and write on `HenryCooper86/homebrew-oxaudit` and
   `HenryCooper86/oxaudit-action` only), pushes the formula to the tap and the
   action to the mirror with a tag named like the release. Without the secret
   it keeps both as an artifact and says so in its summary. Then create a
   release for that tag in `HenryCooper86/oxaudit-action` with *Publish this
   Action to the GitHub Marketplace* ticked: Marketplace lists a version only
   from a release made there. Re-run the workflow by hand with
   `gh workflow run distribute.yml -f tag=v<version>` if it failed; it never
   moves a tag the mirror already has.

## Current distribution limits

[`action/action.yml`](../action/action.yml) selects Linux x64/ARM64, macOS
x64/ARM64, and Windows x64 binaries and verifies their release checksums and
build-provenance attestations. The [Action](../.github/workflows/action-test.yml)
workflow runs it on all four hosted runner types against the release its
`version` input names whenever `action/` changes; its upload to code scanning is
not exercised there, so test findings stay out of this repository's Security tab.
The Homebrew formula installs only the command line: the desktop app is not a
cask while its macOS build is unsigned.
[`scripts/install.sh`](../scripts/install.sh) selects Linux
x86_64/aarch64 and macOS x86_64/ARM64, verifies the release checksum (with
`shasum` or `sha256sum`) before installing, and is POSIX `sh` (not
PowerShell). Releases from v0.2.0 on publish `oxaudit-cli-linux-aarch64`;
v0.1.0 does not, so its aarch64 path fails. Only the macOS arm64 installer
path has been exercised (2026-10-20 for v0.1.0, 2026-10-29 for v0.2.6).
