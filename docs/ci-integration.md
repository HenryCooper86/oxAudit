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
It installs the published v0.3.3 Linux CLI, checks it against a pinned SHA-256
and its build-provenance attestation, and needs no repository secret. The
[installation guide](getting-started.md#complete-consumer-ci-example) explains
the tool pin, fork pull requests, main baseline authority, canonical single-run
JSON/SARIF export, and report retention.

For a plain scan step, the [composite action](../action/action.yml) downloads a
release CLI for the runner (Linux x64/ARM64, macOS x64/ARM64, Windows x64),
verifies it against the release's `SHA256SUMS.txt`, and runs
`oxaudit-cli scan`:

```yaml
- uses: actions/checkout@<full-commit-sha>
- uses: HenryCooper86/oxAudit/action@<full-commit-sha>   # a reviewed oxAudit commit
  with:
    version: v0.3.3          # release tag of the CLI; default `latest`
    target: .                # source path to scan; default `.`
    args: --fail-on high --format sarif -o oxaudit.sarif
```

`command` selects what runs: `scan` (the default), `deps`, `sca` or `image`;
`target` is what that command scans. `sca` needs CLI v0.3.1 or later. `args` are
extra flags for the chosen command, split on
whitespace with no shell evaluation, so quotes, globs and `$()` stay literal.
`repo` (default `HenryCooper86/oxAudit`) names the repository hosting the
releases. Pin the action to a full commit you have reviewed, not a branch:
the v0.3.1 tag's commit (`8c53da8`) is the first release whose copy takes
`command`. Earlier copies run `scan` only, and the oldest substituted `target`
and `args` into their shell script, so do not pin a commit before that one.
Setting the repository variable `OXAUDIT_CODE_SCANNING=true` additionally
uploads the SARIF to code
scanning, so findings appear inline in pull requests and in the Security tab —
opt-in because repositories without that capability would fail the step. oxAudit's
own [self-scan](../.github/workflows/self-scan.yml) retains downloadable SARIF on
every completed scan; its publication uses the same variable.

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
