<div align="center">

<a href="https://oxaudit.bionicloud.net"><img src="design/logo/ox-icon.svg" alt="oxAudit" width="96" height="96"></a>

# oxAudit

### Find vulnerabilities and leaked credentials in source, dependencies and binaries, without sending your code anywhere.

A local-first security scanner with a desktop workbench, a command line and a headless server over one
Rust engine, so a finding in CI and a finding on a workstation are the same finding.

[![CI](https://github.com/HenryCooper86/oxAudit/actions/workflows/ci.yml/badge.svg)](https://github.com/HenryCooper86/oxAudit/actions/workflows/ci.yml)
[![Security](https://github.com/HenryCooper86/oxAudit/actions/workflows/security.yml/badge.svg)](https://github.com/HenryCooper86/oxAudit/actions/workflows/security.yml)
[![Release](https://img.shields.io/github/v/release/HenryCooper86/oxAudit?color=c8b560&label=release)](https://github.com/HenryCooper86/oxAudit/releases/latest)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-555.svg)](docs/getting-started.md#platform-availability-and-verification)
[![Rust 1.97](https://img.shields.io/badge/Rust-1.97-dea584.svg)](rust-toolchain.toml)
[![Tauri 2](https://img.shields.io/badge/Tauri-2-24c8db.svg)](https://v2.tauri.app)

[**Website**](https://oxaudit.bionicloud.net) &middot;
[**Download**](https://github.com/HenryCooper86/oxAudit/releases/latest) &middot;
[**Quick start**](#quick-start) &middot;
[**Features**](docs/features.md) &middot;
[**Documentation**](#documentation) &middot;
[**Changelog**](CHANGELOG.md)

</div>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/source-scan-dark.png">
  <img src="docs/images/source-scan-light.png" width="900" alt="oxAudit Source Scan: fourteen findings from a small sample project on the left, with a Java SQL injection finding open on the right showing its CWE, the matched call, the surrounding code and review actions">
</picture>

<p align="center"><sub>Source Scan on a small sample project written for this capture, from the current <code>main</code> build.</sub></p>

## Why oxAudit

- **Your code stays on your machine.** Detection runs locally and works offline. oxAudit contacts
  advisory services (NVD, OSV, CISA KEV, EPSS, Exploit-DB) only for the features that need them, and
  there is no telemetry to opt out of.
- **It publishes how accurate it is.** Precision and recall are measured against a committed corpus
  and the independent [OWASP Benchmark](#detection-quality), including the numbers that are not
  flattering. CI fails if they regress.
- **Findings are ranked by exploitability in context.** Known exploitation (CISA KEV), predicted
  exploitation (EPSS), public exploit code (Exploit-DB) and whether *your* code references the
  vulnerable package are kept as separate signals.
- **Absence is never proof.** Skipped files, cancelled runs and missing coverage are reported as
  "not evaluated", never as clean.
- **Dismissals are decisions, not deletions.** A suppression is committed to the repository with a
  reason and an expiry, and the finding stays in the report.
- **No account, no cloud, no AI required.** The optional AI assistant is advisory, asks before every
  network action it chooses, and cannot change a review decision.

## What it scans

| | |
|---|---|
| **Source code** | 105 dangerous-code rules across JavaScript/TypeScript, Python, Java, Go, C/C++, C#, Kotlin, Swift, PHP, Ruby and Rust, each mapped to a CWE with remediation guidance. Where a grammar is compiled in, a parse confirms the match sits in code rather than a comment |
| **Infrastructure as code** | 14 misconfiguration rules for Dockerfiles, Terraform, Kubernetes manifests and GitHub Actions workflows |
| **Secrets** | 40+ provider-specific rules with entropy filtering, a pre-commit gate over staged content, and [Git history scanning](docs/git-history-scanning.md) for credentials committed long ago |
| **Dependencies** | 20+ lockfile and manifest formats checked against OSV, or a [local advisory database](docs/advisory-database.md) with no network at all. Dependency paths, fixed-version proofs and upgrade decisions |
| **Composition policy** | License classification, release health and advisory rules from a committed [component policy](docs/composition-analysis.md), with attribution notices and a cross-project portfolio view |
| **Containers and binaries** | Saved images or registry pulls, firmware, archives and compiled binaries, including distro package databases, Go build info and embedded Maven coordinates. No external tool required |
| **YARA and Nuclei** | Your own [YARA rules](docs/yara.md) on the embedded YARA-X engine, and [Nuclei templates](docs/template-scanning.md) against local paths or live targets you are authorized to test |
| **Reports and standards** | SARIF 2.1.0, CycloneDX 1.6, SPDX 2.3, OpenVEX, JUnit, GitLab reports, and [compliance-readiness](docs/compliance-and-reporting.md) evidence for the EU Cyber Resilience Act, OWASP Top 10 (2025 and 2021), PCI DSS, NIST SSDF, ISO/IEC 27001, SOC 2, ISO/SAE 21434, ISO 26262, UNECE R155/R156 and privacy frameworks |

Every capability and screen is described in **[Features](docs/features.md)**.

## Install

- **Published release.** The [latest release](https://github.com/HenryCooper86/oxAudit/releases/latest)
  — [v0.4.0](https://github.com/HenryCooper86/oxAudit/releases/tag/v0.4.0)
  (2026-12-14) ships the desktop app for macOS, Windows and Linux (x86_64), `oxaudit-cli` for
  Linux (x86_64, aarch64), macOS (universal) and Windows (x86_64), and a multi-arch container image
  with the CLI and the headless server, pinned by digest. On macOS and Linux, install the CLI with
  Homebrew, or with the script, which verifies the release checksum first:

  ```bash
  brew install henrycooper86/oxaudit/oxaudit
  # or
  curl -fsSL https://raw.githubusercontent.com/HenryCooper86/oxAudit/main/scripts/install.sh | sh
  ```

  On Windows, download `oxaudit-cli-windows-x86_64.exe` from the release page.
- **Desktop app.** Download the `.dmg` (macOS), `-setup.exe` or `.msi` (Windows), or a Linux package
  from the release page. The macOS and Windows installers are not signed yet, so the system warns
  about an unknown publisher:
  [how to open them](docs/getting-started.md#opening-an-unsigned-installer).
- **Build from source** for anything newer than the latest release. You need Node 22.22.2 and the Rust
  toolchain pinned in `rust-toolchain.toml`:

  ```bash
  npm ci
  npm run tauri dev        # the desktop workbench
  cargo build --locked --manifest-path src-tauri/Cargo.toml --bin oxaudit-cli
  ```

[Getting started](docs/getting-started.md) has platform prerequisites, desktop bundles, and the
[verification matrix](docs/getting-started.md#platform-availability-and-verification) that names every
published artifact and how to check it. To use the workbench from a browser, run the
[headless server](docs/headless-server.md).

## Quick start

```bash
# What is in this project?
oxaudit-cli scan .

# Lockfiles against OSV, and the project's component policy
oxaudit-cli deps .
oxaudit-cli sca .

# Was a credential ever committed, even in files deleted long ago?
oxaudit-cli history .

# What is inside this container image?
oxaudit-cli image registry-1.docker.io/library/nginx:1.25

# Gate a pull request only on what it introduced
oxaudit-cli scan . --format json --output baseline.json        # once, on main
oxaudit-cli scan . --baseline baseline.json --fail-on-new high # on every pull request

# Block commits that stage a secret
oxaudit-cli hook install
```

In the desktop app, choose a folder and select **Check project**: it runs the source scan, finds the
lockfiles and checks dependencies, and keeps every run so you can compare, review and recheck. See
[Using the desktop workbench](docs/desktop-workbench.md) and
[Command-line workflows](docs/cli-workflows.md).

## In CI

One step in any workflow, with the [oxAudit GitHub Action](https://github.com/HenryCooper86/oxaudit-action):

```yaml
- uses: actions/checkout@v7
- uses: HenryCooper86/oxaudit-action@v0.4.0
  with:
    fail-on: high            # fail on high and critical findings
    upload-sarif: true       # and show them in the Security tab (needs security-events: write)
```

The action installs `oxaudit-cli` for Linux, macOS or Windows runners and checks its checksum and
build provenance before running it. [Its README](action/README.md) lists every input. The
[complete consumer workflow](examples/ci/oxaudit.yml) is a stricter pull-request gate.
It installs the published v0.4.0 Linux CLI, checks it against a pinned SHA-256 and its
build-provenance attestation, gates only on findings a change introduces, and needs no repository secret.

Under GitHub Actions, findings are annotated on the pull request's files and summarised in the job
summary automatically. GitLab CI, Jenkins, Azure Pipelines, Bitbucket and CircleCI have
[templates](examples/ci/README.md), and a [VS Code extension](editors/vscode) shows the same findings
in the editor. [CI and editor integration](docs/ci-integration.md) covers pinning, forks and
baselines.

## Screens

<table>
  <tr>
    <td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/project-home-dark.png"><img src="docs/images/project-home-light.png" alt="Dashboard for the sample project: open findings by severity, the five things to fix first, and the actions to check the project, open results or create a report"></picture></td>
    <td width="50%"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/quality-lab-dark.png"><img src="docs/images/quality-lab-light.png" alt="Quality Lab scoring the pinned OWASP Benchmark for Java: precision, recall, false-positive rate and Youden index over covered categories, with a per-category table"></picture></td>
  </tr>
  <tr>
    <td><sub><b>Dashboard</b>: what is open in a project and what to fix first.</sub></td>
    <td><sub><b>Quality Lab</b>: the scanner scored against the OWASP Benchmark, in the app.</sub></td>
  </tr>
</table>

The workbench also has screens for dependencies, binaries, inventory, YARA and template scans, rule
packs, exports, verification, compliance, reports and CVE research:
[all screens](docs/features.md#workbench-screens).

## Detection quality

Measured, not asserted. The [OWASP Benchmark](https://owasp.org/www-project-benchmark/) is ground
truth nobody here wrote: thousands of generated test cases, each labelled vulnerable or safe by the
project that generated them. Results over covered categories at pinned commits, 2026-12-14:

| Suite | Precision | Recall | False positive rate | Youden index |
|---|---|---|---|---|
| Java, current `main` | **92.1%** | **95.8%** | **8.8%** | **0.871** |
| Python, current `main` | 68.4% | 85.8% | 23.0% | 0.628 |

Python does not yet follow calls between files the way Java does, so it flags more safe code. The
committed regression corpus (299 authored fixtures) is held at 100% precision and recall by CI, which proves the rules still
do what was intended, not that they are good. [Detection quality](docs/detection-quality.md) has the
method, the history and the known limitations.

## Documentation

| Using oxAudit | How it works | Contributing |
|---|---|---|
| [Getting started](docs/getting-started.md) | [Detection quality](docs/detection-quality.md) | [Contributing guide](CONTRIBUTING.md) |
| [Features](docs/features.md) | [Security model](docs/security-model.md) | [Architecture](docs/architecture/README.md) |
| [Desktop workbench](docs/desktop-workbench.md) | [Git history scanning](docs/git-history-scanning.md) | [Design system](docs/design-system.md) |
| [Command-line workflows](docs/cli-workflows.md) | [Dependency scanning reliability](docs/dependency-scanning-reliability.md) | [Release checklist](docs/release-checklist.md) |
| [CLI reference](docs/cli.md) | [Binary signatures](docs/binary-signatures.md) | [Changelog](CHANGELOG.md) |
| [CI and editor integration](docs/ci-integration.md) | [Reachability scoping](docs/reachability-scoping.md) | [Security policy](SECURITY.md) |
| [Project config and suppressions](docs/configuration.md) | [Composition analysis](docs/composition-analysis.md) | |
| [Headless server](docs/headless-server.md) | [YARA](docs/yara.md) and [template scanning](docs/template-scanning.md) | |

The [documentation index](docs/README.md) lists every guide, and the
[website](https://oxaudit.bionicloud.net) has an overview.

## Security

Report a vulnerability in oxAudit privately through
[GitHub Security Advisories](https://github.com/HenryCooper86/oxAudit/security/advisories/new); the
[security policy](SECURITY.md) has response targets. What oxAudit contacts, stores and refuses to do is
in the [security model](docs/security-model.md).

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) covers the toolchain, the
test suites CI runs, and the architecture rules a change has to respect.

## Licence

oxAudit is licensed under the **[Apache License 2.0](LICENSE)**. See
[`NOTICE`](NOTICE) for attribution, which the licence requires derivative works
to carry forward.

Two things the notice records, because they are easy to get wrong:

- **The external scanners are not distributed with oxAudit.** Binary scanning
  can execute a copy of [cve-bin-tool](https://github.com/ossf/cve-bin-tool)
  (GPL-3.0-or-later) or [grype](https://github.com/anchore/grype) (Apache-2.0)
  that *you* installed. Invoking a program at arm's length carries no licensing
  obligation; bundling one would. `docker/cve-bin-tool/Dockerfile` is a recipe
  built on your machine, not an image we publish.
- **The detection signatures are original work.** They were derived from
  binaries whose versions were known independently — see
  [`docs/binary-signatures.md`](docs/binary-signatures.md) — and deliberately
  not transcribed from cve-bin-tool's GPL checkers.

Methodology studied and reimplemented from
[VulnHunter](https://github.com/capitalone/VulnHunter),
[VulHunt](https://github.com/vulhunt-re/vulhunt) and
[y-agent](https://github.com/gorgiaxx/y-agent) is credited in `NOTICE`. No source
was copied from any of them.

<div align="center">
<sub><a href="https://oxaudit.bionicloud.net">oxaudit.bionicloud.net</a></sub>
</div>
