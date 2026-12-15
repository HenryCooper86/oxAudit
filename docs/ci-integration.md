# CI and editor integration

Running oxAudit on every pull request, in any CI system, and in the editor.

## Getting started in CI

For GitLab CI, Jenkins, Azure Pipelines, Bitbucket and CircleCI there is a
[template for each](../examples/ci/README.md). For GitHub Actions use the
[complete pinned example](../examples/ci/oxaudit.yml)
and its [access/baseline instructions](getting-started.md#complete-consumer-ci-example).
It builds a trusted CLI, checks PR code as data, preserves reports on findings,
and fails on missing baselines or incomplete scans.

Adopting a scanner on an existing codebase means meeting a backlog. Gate on what
the change introduced and leave the rest visible:

```bash
# On main, once: capture where you are today.
oxaudit-cli scan . --format json --output baseline.json

# On every pull request: fail only on what this change added.
oxaudit-cli scan . --baseline baseline.json --fail-on-new high
```

## In GitHub Actions

For a complete pull-request gate, use the [complete consumer workflow](../examples/ci/oxaudit.yml).
It installs the published v0.4.0 Linux CLI, checks it against a pinned SHA-256
and its build-provenance attestation, and needs no repository secret. The
[installation guide](getting-started.md#complete-consumer-ci-example) explains
the tool pin, fork pull requests, main baseline authority, canonical single-run
JSON/SARIF export, and report retention.

For a plain scan step, use the action. It is listed on GitHub Marketplace from
[HenryCooper86/oxaudit-action](https://github.com/HenryCooper86/oxaudit-action),
a copy of this repository's [`action/`](../action/README.md) folder made at each
release, because Marketplace refuses a repository that has workflows. It
downloads the release CLI for the runner (Linux x64/ARM64, macOS x64/ARM64,
Windows x64), verifies it against the release's `SHA256SUMS.txt` and its
build-provenance attestation, and runs `oxaudit-cli scan`:

```yaml
permissions:
  contents: read
  security-events: write     # only for upload-sarif
steps:
  - uses: actions/checkout@<full-commit-sha>
  - uses: HenryCooper86/oxaudit-action@<full-commit-sha>   # the commit of a reviewed tag
    with:
      fail-on: high
      upload-sarif: true
```

`command` selects what runs: `scan` (the default), `deps`, `sca`, `image`, or
`install` to only put `oxaudit-cli` on `PATH` for your own steps; `target` is
what that command scans. `fail-on` sets the threshold, `sarif` writes a SARIF
report to a path, and `upload-sarif: true` sends it to code scanning. The upload
runs before the threshold is applied, so findings that fail the step still reach
the Security tab. Code scanning is available to public repositories; private ones
need GitHub Code Security. `args` are extra flags, split on whitespace with no
shell evaluation, so quotes, globs and `$()` stay literal. `version` defaults to
the release the copy was published with; `latest` follows the newest release.
Outputs are `cli`, `version`, `exit-code` and `sarif`; every input is listed in
the [action's README](../action/README.md).

The same action is usable from this repository as
`HenryCooper86/oxAudit/action@<full-commit-sha>`. Copies before this one took
only `command`, `target`, `version`, `args` and `repo`, did not check provenance,
and defaulted to `latest`; those five inputs behave as before. Do not pin a
commit before the v0.3.1 tag's (`8c53da8`): the oldest copies substituted
`target` and `args` into their shell script. oxAudit's own
[self-scan](../.github/workflows/self-scan.yml) retains downloadable SARIF on
every completed scan.

When `oxaudit-cli scan` runs under GitHub Actions it also annotates findings
directly on the pull request's files (`::error`/`::warning`/`::notice` workflow
commands on stderr, so stdout stays a clean report) and appends a markdown
severity table plus per-file finding list to the job summary. Both are automatic
whenever `GITHUB_ACTIONS` is set — the [composite action](../action/action.yml)
needs no extra inputs — and annotation paths are rewritten relative to the
repository root, so scanning a subdirectory still lands annotations on the right
files.

## In GitLab CI, Jenkins, Azure Pipelines, Bitbucket and CircleCI

[`examples/ci/`](../examples/ci/README.md) has a template for each. They install a
digest-pinned CLI, scan source, run `sca` once against the component policy, and
publish the result in the form each system renders: GitLab's Code Quality and
Dependency Scanning reports, or JUnit XML everywhere else (`--format junit`,
`gitlab-code-quality`, `gitlab-dependency-scanning`). Under Azure Pipelines `scan`
also emits `##vso[task.logissue]` lines, so findings link to their files.

## In the editor

A VS Code extension ships in [`editors/vscode/`](../editors/vscode). It shells out to
the installed `oxaudit-cli scan <workspace> --format json` — the published,
versioned, offline seam — and turns findings into native diagnostics with the
same severities the GUI uses, plus a status-bar scan control and optional
scan-on-open. Diagnostics link findings to their rule ids, so the editor, the
desktop app, and CI report the same finding three ways.
