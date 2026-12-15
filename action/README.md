# oxAudit Security Scan

Find vulnerabilities and leaked credentials in your source, dependencies and binaries, on the
runner itself. [oxAudit](https://github.com/HenryCooper86/oxAudit) is a local-first scanner: the
code never leaves the machine, and it needs no account, API key or AI service.

```yaml
name: oxAudit
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: HenryCooper86/oxaudit-action@v0.4.0
        with:
          fail-on: high
```

That is the whole setup. Findings are annotated on the pull request's files, a severity table is
added to the job summary, and the step fails when a finding at `high` or above is reported.

## What it checks

- **Source code:** 105 rules for dangerous code in JavaScript/TypeScript, Python, Java, Go, C/C++,
  C#, Kotlin, Swift, PHP, Ruby and Rust, each mapped to a CWE, plus 14 for Dockerfiles, Terraform,
  Kubernetes and GitHub Actions workflows.
- **Secrets:** 40+ provider-specific credential rules.
- **Dependencies** (`command: deps`): 20+ lockfile and manifest formats against OSV.
- **Component policy** (`command: sca`): licences, release health and advisories judged against
  `.oxaudit/component-policy.json`.
- **Containers and binaries** (`command: image`): saved images, registry references, firmware,
  archives and compiled binaries.

Accuracy is measured against the OWASP Benchmark and published in the
[oxAudit README](https://github.com/HenryCooper86/oxAudit#detection-quality).

## Results in the Security tab

```yaml
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
      - uses: HenryCooper86/oxaudit-action@v0.4.0
        with:
          fail-on: high
          upload-sarif: true
```

The SARIF report is uploaded even when the step then fails on findings. Code scanning is available
to public repositories; private ones need GitHub Code Security.

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `command` | `scan` | `scan` (source and secrets), `deps`, `sca`, `image`, or `install` to only put `oxaudit-cli` on `PATH` |
| `target` | `.` | Directory to scan; for `image` a path or registry reference |
| `fail-on` | the project's config, else `none` | Fail on findings at this severity or higher: `none`, `info`, `low`, `medium`, `high`, `critical` |
| `sarif` | none | Also write a SARIF 2.1.0 report to this path (`scan`, `deps`, `image`) |
| `upload-sarif` | `false` | Upload the SARIF report to code scanning |
| `category` | `oxaudit-<command>` | Code-scanning category, when several oxAudit steps upload |
| `args` | none | Extra CLI flags, split on whitespace with no shell evaluation, for example `--ignore-dir vendor` |
| `version` | the release this action was published with | `oxaudit-cli` release to install; `latest` follows the newest |
| `verify-provenance` | `true` | Check the binary's build-provenance attestation with `gh` |
| `token` | `github.token` | Token for the provenance check and the upload |

Outputs: `cli` (path of the installed binary), `version`, `exit-code` and `sarif`.

Every flag is documented in the [CLI reference](https://github.com/HenryCooper86/oxAudit/blob/main/docs/cli.md).
A scan reads `.oxaudit/config.toml` and the reviewed suppressions in `.oxaudit/policy.json` from the
scanned directory.

## Only new findings on pull requests

Gate a pull request on what it introduced, and leave the existing backlog visible:

```yaml
      - uses: HenryCooper86/oxaudit-action@v0.4.0
        with:
          args: --baseline baseline.json --fail-on-new high
```

`baseline.json` is a report from your main branch (`args: --format json -o baseline.json`). The
[complete consumer workflow](https://github.com/HenryCooper86/oxAudit/blob/main/examples/ci/oxaudit.yml)
keeps that baseline as an artifact and checks its provenance.

## What the action trusts

The action downloads the `oxaudit-cli` release for the runner (Linux x64 and ARM64, macOS, Windows
x64), checks it against the release's `SHA256SUMS.txt`, and checks with `gh attestation verify` that
the release workflow of `HenryCooper86/oxAudit` built it at that release's tag. Inputs reach its
scripts only through environment variables. For the strongest guarantee, pin the action to a full
commit SHA you have reviewed rather than a tag.

An `exit-code` of `3` means the scan failed or some files were not evaluated: oxAudit never reports
an incomplete scan as clean, so the step fails.

## Licence

Apache-2.0. Source, issues and releases live in
[HenryCooper86/oxAudit](https://github.com/HenryCooper86/oxAudit); this repository is copied from its
[`action/`](https://github.com/HenryCooper86/oxAudit/tree/main/action) folder at each release.
