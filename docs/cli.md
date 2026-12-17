# oxaudit-cli reference

Every subcommand and option of `oxaudit-cli`, taken from its `--help` output
(`oxaudit 0.4.0`). `oxaudit-cli <command> --help` prints the same text for
the binary you have installed, and is authoritative if the two ever differ.
[Command-line workflows](cli-workflows.md) shows the common workflows; this page
is the complete list.

```text
oxaudit-cli [OPTIONS] <COMMAND>
```

`-q`/`--quiet` is accepted by every command and suppresses progress output on
stderr; report output on stdout is unaffected. `-h`/`--help` and
`-V`/`--version` behave as usual.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Ran to completion; nothing at or above the failure threshold |
| `1` | Findings at or above `--fail-on` (or `--fail-on-new`, `--min-*` thresholds); this takes precedence over incomplete-coverage exit 3, except for `scan --staged`, where incomplete coverage exits 3 whatever the findings |
| `2` | Usage error: bad path, flag or format |
| `3` | The scan or command itself failed, or ended incomplete because some selected files were not evaluated |

## Shared values

**Output formats** (`--format` on `scan`, `history`, `deps`, `image` and
`monitor`; default `text`. [`yara`](#yara) and [`template`](#template) accept
only `text`, `json`, `sarif` and `oxaudit-json`):

| Value | Output |
| --- | --- |
| `text` | Human-readable summary, grouped by file |
| `json` | oxAudit's own finding list |
| `sarif` | SARIF 2.1.0, for GitHub code scanning and most CI viewers |
| `oxaudit-json` | The full canonical run graph |
| `cyclonedx` | CycloneDX 1.6 inventory |
| `spdx` | SPDX 2.3 inventory |
| `openvex` | OpenVEX assertions |
| `cyclonedx-vex` | CycloneDX VEX assertions |
| `github-issues-csv` | GitHub Issues import CSV (`title,description,labels`), one row per finding; completed runs only |
| `jira-csv` | Jira import CSV (`Summary,Issue Type,Description,Priority,Labels`), one row per finding; completed runs only |
| `junit` | JUnit XML, one test case per finding. A finding at or above the gate is a failure; one reported without failing is skipped, with the reason. `scan` and `deps` only |
| `gitlab-code-quality` | GitLab Code Quality report. `scan` and `deps` only |
| `gitlab-dependency-scanning` | GitLab Dependency Scanning report (schema 15). `deps` only |

The three CI formats render from the scan's own result and need no `--db`.
Their paths are relative to the CI checkout when `GITHUB_WORKSPACE`,
`CI_PROJECT_DIR`, `BUILD_SOURCESDIRECTORY`, `BITBUCKET_CLONE_DIR` or
`WORKSPACE` names a directory containing the scan root. A command that does
not produce a format refuses it with exit 2. [`sca`](#sca) has its own
format list.

`scan --format json` includes the run's `persistence` receipt. If a scan
completes but its results cannot be saved, the report is still written and
the unsaved outcome is printed on stderr even under `--quiet`; the command
exits 3, or retains exit 1 when a findings gate also tripped.

**Severities** (`--fail-on`, `--fail-on-new`): `none`, `info`, `low`,
`medium`, `high`, `critical`. `none` never fails on findings and is the
default everywhere except `scan --staged`: reporting does not break a build
until someone asks it to.

### Project config

`scan` (including `scan --staged`) and `deps` read `.oxaudit/config.toml` from
the directory they scan — for `--staged`, the repository root — so CI, the
pre-commit hook, the GitHub Action and the VS Code extension share one set of
settings without repeating flags:

```toml
version = 1

[scan]
ignore_dirs = ["node_modules", "target", "dist"]  # added to any --ignore-dir
fail_on = "high"            # applies to --staged too
fail_on_new = "medium"      # used only with --baseline
max_file_size_kb = 2048
secrets = true              # false acts like --no-secrets
patterns = true             # false acts like --no-patterns
rule_pack_files = ["security/team-rules.toml"]  # inside the project only

[deps]
ignore_dirs = ["examples"]
fail_on = "critical"
fail_on_new = "high"
```

- **A flag wins over the file, and the file over the default.** Ignore lists
  are the exception: the file's and the flags' are combined. `--no-config`
  ignores the file.
- **The file is strict.** `version = 1` is required, and an unknown table or
  key (a misspelt `fail_onn`) is a usage error, exit 2 — a typo must not
  silently loosen a gate. It is read like `.oxaudit/policy.json`: no
  symlinks, at most 256 KiB. `rule_pack_files` must be relative paths that
  stay inside the project.
- **Everything the file changes is printed**, even with `--quiet` —
  `Settings from .oxaudit/config.toml: --fail-on high; ignore_dirs vendor;
  secrets off` on stderr, and in the GitHub step summary for `scan` — so a
  change that loosens or narrows the scan shows up in CI logs and in the
  pre-commit hook. Review changes to `.oxaudit/config.toml` as changes to
  your security gate; a CI job that must not be loosened by the repository it
  scans can pass explicit flags (a flag wins) or `--no-config`.
- **`fail_on_new` applies only with `--baseline`.** Without a baseline there
  is nothing to be new against, so the key is left out rather than turning a
  push build, the editor or a local run into an error.
- **`scan --staged` takes only `fail_on`** from `[scan]`, and announces it
  only when it differs from the hook's own default of `high`; the other keys
  do not apply to the staged index.
- Only the directory being scanned is consulted, not its parents: `scan
  services/api` reads `services/api/.oxaudit/config.toml`.
- Machine-specific settings (`--db`, `--advisory-db`, `--offline`, output
  paths) stay on the command line. `image` and the desktop app do not read
  the file.

## Commands

| Command | Purpose |
| --- | --- |
| [`scan`](#scan) | Scan source files for dangerous patterns and leaked secrets |
| [`history`](#history) | Scan Git history for secrets committed at any point, including in files deleted long ago |
| [`deps`](#deps) | Resolve lockfiles and check every pinned package against OSV |
| [`image`](#image) | Scan a container image, firmware archive or binary tree with the native scanner, including its OS package database |
| [`yara`](#yara) | Scan files and folders with YARA rules you supply, through the embedded YARA-X engine |
| [`template`](#template) | Run Nuclei templates you supply against a local path, or against live targets you are authorized to test |
| [`signature-pack`](#signature-pack) | Import, list, enable, disable or remove YARA rule packs and Nuclei template packs |
| [`export`](#export) | Re-export a stored run in a standards format |
| [`runs`](#runs) | List stored runs |
| [`benchmark`](#benchmark) | Measure the scanners against the committed ground-truth corpus |
| [`rule-pack`](#rule-pack) | Install, list, enable, disable, remove or update rule packs in a pack store |
| [`import`](#import) | Import a report's external claims (SARIF, CycloneDX VEX, OpenVEX) into a findings database |
| [`vex`](#vex) | Trust imported VEX documents and turn their claims into triage suggestions |
| [`advisory-db`](#advisory-db) | Build, inspect or refresh the local advisory database |
| [`languages`](#languages) | List the language grammars compiled into this binary |
| [`hook`](#hook) | Install, remove or inspect the pre-commit secrets hook |
| [`external-benchmark`](#external-benchmark) | Score against the OWASP Benchmark (Java or Python) |
| [`monitor`](#monitor) | Re-match stored dependency inventories against a local advisory database and report the delta |
| [`compliance`](#compliance) | Assess project evidence against built-in readiness profiles, record reviewer decisions and compile PDF, HTML, Markdown, CSV or JSON reports |
| [`report`](#report) | Write a readable report of a project's current findings from its stored scans |
| [`sca`](#sca) | Run a dependency scan and judge its components against the project's component policy: licenses, release health, advisories, named approvals |
| [`portfolio`](#portfolio) | Compare stored dependency runs across projects: policy state, shared components, where a component is used |

## scan

```text
oxaudit-cli scan [OPTIONS] [PATH]
```

`PATH` is the directory to scan. With `--staged` it only locates the
repository and defaults to the current directory.

| Option | Default | Meaning |
| --- | --- | --- |
| `--staged` | off | Scan the staged Git index — what a commit would record — for secrets instead of the working tree. In memory only, so `--format` is limited to `text` and `json`, and `--fail-on` defaults to `high`. The rule-pack flags are refused (exit 2), an explicit `--max-file-size` raises the blob cap, an explicit `--ignore-dir` leaves those paths out of the index and counts them as skipped, and a scan that could not evaluate the whole stage exits 3. Intended for pre-commit hooks; see [`hook`](#hook) |
| `--format <FORMAT>` | `text` | Output format |
| `--show-dismissed` | off | Text output only: also list findings dismissed by a review or by project policy, each with its state, expiry and reason. Without it they are counted on one line and left out of the totals. JSON and SARIF always carry them |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--sarif-uri-prefix <PREFIX>` | scan root inside `GITHUB_WORKSPACE` under GitHub Actions, else none | Prefix SARIF result paths so code scanning resolves them from the repository root when `PATH` is a subdirectory. `""` turns it off. Every relative path is prefixed once; absolute URIs are left alone. Do not prefix the report again afterwards |
| `--fail-on <SEVERITY>` | `none` (`high` with `--staged`) | Exit 1 when a finding at this severity or higher is reported |
| `--baseline <FILE>` | — | A previous `--format json` report; findings present in it are pre-existing, the rest are new |
| `--fail-on-new <SEVERITY>` | `none` | Exit 1 only for findings this change introduced, at this severity or higher. Requires `--baseline` |
| `--db <DB>` | in memory | Keep the run in this database so the desktop app can open it. The CISA KEV catalog, when a scan fetches it, is kept beside the database as `kev-catalog.json` for an hour. Without `--db` the scan leaves nothing behind |
| `--cache-dir <DIR>` | the directory holding `--db`, else none | Keep the CISA KEV catalog here as `kev-catalog.json` for an hour, so repeat scans skip the download. Created owner-only if missing. Only that public catalog is stored, never anything about the scanned project |
| `--no-secrets` | off | Skip secret detection |
| `--no-patterns` | off | Skip dangerous-pattern detection |
| `--include-git` | off | Scan inside `.git` as well |
| `--follow-symlinks` | off | Follow symbolic links only when their canonical targets remain in the project |
| `--max-file-size <KB>` | `1024` | Skip files larger than this many kilobytes (see below) |
| `--ignore-dir <NAME>` | — | Directory name to ignore. Repeatable |
| `--ignore-invalid-policy` | off | Run even when the project's policy file is invalid |
| `--no-config` | off | Ignore the scan root's [project config](#project-config) |
| `--rule-pack-file <FILE>` | — | Validate and apply this rule-pack file for this run only, never installing it. Repeatable; fixtures resolve beside the file |
| `--rule-pack <ID>` | — | Apply these pack ids from the store named by `--rule-pack-db`. Explicit selection applies the pack as stored, enabled or not |
| `--rule-pack-db <FILE>` | — | Rule-pack store holding the packs `--rule-pack` selects |

A text file larger than `--max-file-size` is not read at all: it produces no
findings and claims no rule coverage, and the JSON summary counts it in
`filesSkipped` rather than `filesScanned`. A clean result therefore says
nothing about such files; raise the limit to include them. Such a skip also
marks the run incomplete and exits 3 (or 1 when a findings gate fires first),
and the text report names the file as not evaluated. A binary file is skipped
at any size and is not reported as not evaluated: no cap would have read it.
A value of `0` is treated as `1`, so the option cannot silently skip every
file.

Files already tracked in Git's index are scanned even when a repository
ignore file matches them; oxAudit's configured ignore directories
(`--ignore-dir` and `ignore_dirs`) still exclude them.

## history

```text
oxaudit-cli history [OPTIONS] <PATH>
```

`PATH` is a Git repository, or any directory inside one, whose history to scan.

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <DB>` | — | Save the historical Git-object run for reload and standards exports |
| `--format <FORMAT>` | `text` | Output format |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--fail-on <SEVERITY>` | `none` | Exit 1 when a finding at this severity or higher is reported |
| `--baseline <FILE>` | — | A previous `history --format json` report to compare against |
| `--fail-on-new <SEVERITY>` | `none` | Exit 1 only for findings this run added over `--baseline` |
| `--validate-secrets` | off | Send each found credential to its own provider (fixed endpoints, TLS) and record whether it was accepted. Opt-in: a default run never puts a credential on the wire |
| `--max-file-size <KB>` | `1024` | Read text blobs of up to this size. Larger text blobs are not evaluated |

Text blobs over `--max-file-size` (256 MiB at most) and blobs whose names are
not plain UTF-8 text (invalid bytes or a control character) make coverage
incomplete and are reported even under `--quiet`; the command exits 3 unless a
findings gate returns 1. A binary blob is skipped at any size. A blob the
repository does not contain (a partial clone that has not fetched it) is
reported the same way; nothing is downloaded to read it. Any other name,
non-ASCII included, is carried exactly and scanned.

## deps

```text
oxaudit-cli deps [OPTIONS] <PATH>
```

`PATH` is the directory to search for lockfiles.

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <DB>` | — | Persist this run and complete advisory receipts in a shared database |
| `--advisory-db <FILE>` | — | Answer advisories from this local advisory database (built with `advisory-db update`) instead of the OSV API. Works offline |
| `--offline` | off | Reuse a validated receipt from `--db`; never contact providers |
| `--baseline <FILE>` | — | Previous complete dependency JSON report |
| `--fail-on-new <SEVERITY>` | `none` | Gate only advisory/package/version identities absent from `--baseline` |
| `--format <FORMAT>` | `text` | Output format, including canonical standards exports |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--sarif-uri-prefix <PREFIX>` | scan root inside `GITHUB_WORKSPACE` under GitHub Actions, else none | Prefix SARIF result paths so code scanning resolves them from the repository root when `PATH` is a subdirectory. `""` turns it off. Every relative path is prefixed once; absolute URIs are left alone. Do not prefix the report again afterwards |
| `--fail-on <SEVERITY>` | `none` | Exit 1 when a vulnerability at this severity or higher is reported |
| `--ignore-dir <NAME>` | — | Directory name to ignore. Repeatable |
| `--advisory-policy <FILE>` | `.oxaudit/advisory-policy.json` | Dismiss advisories by this policy file instead of the project's. Dismissed advisories are still reported but never gate; see [Suppressing a finding](configuration.md#dependency-and-image-advisories) |
| `--ignore-invalid-policy` | off | Run even when the advisory policy file is invalid |
| `--no-config` | off | Ignore the scan root's [project config](#project-config) |

## report

```text
oxaudit-cli report [OPTIONS] --db <FILE> --output <FILE> <PATH>
```

A report for someone who does not use oxAudit: what is open in the project,
what to fix first, what was dismissed and why, and which scans it rests on.
It reads the latest completed scan of each kind stored for `PATH`, with the
reviews and project policy in force now. It scans nothing itself.

```bash
oxaudit-cli scan . --db ~/.oxaudit/findings.sqlite3
oxaudit-cli deps . --db ~/.oxaudit/findings.sqlite3
oxaudit-cli report . --db ~/.oxaudit/findings.sqlite3 --format pdf -o findings.pdf \
  --organization "Example Corp" --prepared-by "Dana Reviewer"
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--format <FORMAT>` | `html` | `pdf`, `html`, `markdown`, `csv` or `json`. PDF, HTML and Markdown describe the 500 most severe findings and say so when there are more. CSV and JSON hold all of them |
| `-o`, `--output <FILE>` | required | File to write. Its directory must exist; a file already there is replaced |
| `--title <TEXT>` | `Security findings: <project>` | Report title |
| `--organization`, `--prepared-by`, `--classification` | left out | Cover details |
| `--note <TEXT>` | left out | Your own text, printed under the generated summary |
| `--no-evidence` | off | Leave the matched source text out. Credentials are redacted either way |
| `--no-dismissed` | off | Leave dismissed findings out. The report still says how many there are |
| `--json` | off | Print the result (path, SHA-256, open count, warnings) as JSON |

Exits 2 when the database holds no completed scan of `PATH`, because an empty
report would look like a clean result. Open findings do not change the exit
code; gate with `scan --fail-on`.

## sca

```text
oxaudit-cli sca [OPTIONS] <PATH>
```

`PATH` is the directory to search for lockfiles. `sca` runs the same
dependency scan as `deps`, then classifies every component's license,
collects release facts and judges the result against
`.oxaudit/component-policy.json`. The policy format, the license categories
and the stated limits are in
[Software composition analysis](composition-analysis.md). `sca` reads
`[deps]` from the [project config](#project-config).

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <DB>` | in memory | Persist the dependency run, its advisory receipt and the release facts. [`portfolio`](#portfolio) reads it; SBOM and VEX exports of the run come from [`export`](#export) |
| `--policy <FILE>` | `.oxaudit/component-policy.json` | Judge against this component policy instead of the project's. A named file that is missing is an error |
| `--report-only` | off | List violations without failing on them. `--fail-on` still applies |
| `--no-release-facts` | off | Do not ask the package index for release facts. Operational rules are then not evaluated, and the report says so |
| `--release-index <URL>` | `https://api.deps.dev` | Package index to ask for release facts (a mirror) |
| `--notices <FILE>` | — | Also write a Markdown notices file listing every registry component by declared license |
| `--format <FORMAT>` | `text` | `text`, `json`, `junit`, `gitlab-code-quality` or `gitlab-dependency-scanning` |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--fail-on <SEVERITY>` | `none` | Exit 1 when an open advisory at this severity or higher is reported, as in `deps` |
| `--advisory-db <FILE>` | — | Answer advisories from this local advisory database instead of the OSV API |
| `--offline` | off | Never contact providers: advisories come from a receipt in `--db` or from `--advisory-db`, release facts from the newest stored receipt covering the inventory |
| `--ignore-dir <NAME>` | — | Directory name to ignore. Repeatable |
| `--advisory-policy <FILE>` | `.oxaudit/advisory-policy.json` | Dismiss advisories by this policy file instead of the project's |
| `--ignore-invalid-policy` | off | Run even when the advisory policy or the component policy is invalid; an invalid policy is not applied |
| `--no-config` | off | Ignore the scan root's [project config](#project-config) |

Exit 1 means a `deny` violation nobody waived, or an advisory at or above
`--fail-on`. An invalid component policy exits 2 before any lookup. Under
GitHub Actions `sca` appends a summary to the job summary.

## portfolio

Rebuilds the composition report of the latest completed dependency run of
each scanned directory in a database, so projects can be compared. Stored
runs are never modified. See
[Software composition analysis](composition-analysis.md#portfolio) for what
the portfolio does and does not cover.

| Subcommand | Usage | Meaning |
| --- | --- | --- |
| `summary` | `portfolio summary --db <DB> [--fail-on-deny]` | One row per project, failing projects first. `--fail-on-deny` exits 1 when any project has a `deny` violation, and exits 3 when a project's committed policy was invalid (so that project was not judged) or when there are no completed dependency runs to evaluate |
| `components` | `portfolio components --db <DB> [--limit <N>]` | Every package across the projects, most widely used first, with the versions each project pins. `--limit` (default 50) bounds the table, never the JSON |
| `where-used` | `portfolio where-used --db <DB> [--ecosystem <NAME>] [--version <VERSION>] <NAME>` | Which projects use a package, at which version, and whether directly |
| `history` | `portfolio history --db <DB> --target <DIR>` | One project's stored runs, newest first, judged by the policy in force now. Reads the newest 100 dependency runs in the database |

Every subcommand also takes:

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <DB>` | required | Findings database holding the stored dependency runs |
| `--policy <FILE>` | each project's own | Judge every project against this one component policy. Without it, each project's committed policy is read from its directory when that exists on this machine |
| `--json` | off | Emit JSON instead of a table |
| `-o`, `--output <FILE>` | stdout | Write the report here |

## image

```text
oxaudit-cli image [OPTIONS] <PATH>
```

`PATH` is a saved docker/OCI image tar, an OCI layout directory, a firmware
archive, any binary file or tree — or a registry reference
(`registry.example.com/ns/repo:tag`), whose manifest and layers are pulled
directly.

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <DB>` | — | Save the scan receipt to this database for later reload/export |
| `--format <FORMAT>` | `text` | Output format; standards exports use the saved canonical graph |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--fail-on <SEVERITY>` | `none` | Exit 1 when a vulnerability at this severity or higher is reported |
| `--platform <OS/ARCH>` | host / `linux/amd64` | Registry pulls: select a specific manifest platform from multi-arch image indexes (for example `linux/arm64` or `linux/amd64`) |
| `--advisory-db <FILE>` | — | Answer distribution-package advisories from this local advisory database, with no network |
| `--offline` | off | Never contact advisory providers: advisories come only from `--advisory-db`. A registry reference still downloads the image; this flag governs advisory lookups |
| `--advisory-policy <FILE>` | — | Dismiss advisories by this policy file (the `.oxaudit/advisory-policy.json` format). Entries match the CVE id and component name. Dismissed advisories are still reported but never gate |
| `--ignore-invalid-policy` | off | Run even when the advisory policy file is invalid |

An `incomplete` image run writes its partial results and coverage notes even
under `--quiet` and exits 3, unless a findings gate also tripped, in which
case exit 1 takes precedence.

## yara

```text
oxaudit-cli yara [OPTIONS] <PATH>
```

`PATH` is a file or folder. Every file is read, ignore files are not applied
and symbolic links are not followed. Rules come from `--rules` and/or from a
signature-pack store; oxAudit ships none. See [YARA scanning](yara.md) for
importing rules, results, run states and limits.

| Option | Default | Meaning |
| --- | --- | --- |
| `--rules <FILE\|DIR>` | — | A YARA rule file or folder of `.yar`/`.yara` files for this scan only, never installed. Repeatable |
| `--pack <ID>` | every enabled YARA pack in `--pack-db` | Apply this installed pack. Repeatable. Needs `--pack-db` |
| `--pack-db <FILE>` | — | The signature-pack store database. Without it installed packs are not consulted, and at least one `--rules` is required |
| `--db <DB>` | in memory | Save the run for later reload, `export` and `runs` |
| `--max-file-size-mb <MB>` | `64` | Files larger than this are listed as skipped. 1 to 1,024 |
| `--format <FORMAT>` | `text` | `text`, `json`, `sarif` or `oxaudit-json`. These four are the only values `--help` lists; any other value is rejected as a usage error (exit `2`) |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--fail-on <SEVERITY>` | `none` | Exit 1 when a match at this severity or higher is reported. A rule's severity comes from its `severity` or `score` metadata, else `medium` |
| `--strict` | off | Exit `3` after printing the report when any rule file that was given (`--rules` or an installed pack) could not be compiled and was not applied. Without it such files are reported in the output but do not change the exit code |

Exit `0`, `1` and `2` are as above. Exit `3` is a failed scan, and also a scan
that ended `incomplete` (a pack failed verification, a file timed out, a cap was
hit): the report is printed, the reasons go to stderr, and a pipeline does not
read partial coverage as a pass. Zero matches exits `0` and prints "No rule
matched", which is not a statement about the content. A scan with no compiled
rules does not run and exits `3`, and says whether no pack is installed, every
pack failed verification, or every rule file failed to compile.

## template

```text
oxaudit-cli template [OPTIONS] (--path <DIR> | --target <TARGET>... | --target-file <FILE>)
```

Runs Nuclei templates you supply. `--path` runs `file`-protocol templates
against local files and sends nothing. `--target` and `--target-file` run
`http`, `dns`, `tcp` and `ssl` templates against live targets, send network
traffic, and require `--i-am-authorized`. Give one of the two modes. Read
[Template scanning](template-scanning.md), including its "Before you scan"
section, before a live scan.

| Option | Default | Meaning |
| --- | --- | --- |
| `--path <DIR>` | — | Scan this file or folder with the templates' `file` protocol |
| `--target <TARGET>` | — | A live target: URL, host, `host:port`, IP or CIDR (up to 256 addresses in all). Repeatable. At most 1,000 targets across `--target` and `--target-file` |
| `--target-file <FILE>` | — | Live targets, one per line; blank lines and `#` comments ignored; at most 1 MiB |
| `--i-am-authorized` | off | Confirm you are authorized to test the live targets. Required with `--target` and `--target-file`, recorded with the run, never remembered |
| `--templates <FILE\|DIR>` | — | A template file or folder for this scan only, never installed. Repeatable |
| `--pack <ID>` | every enabled Nuclei pack in `--pack-db` | Apply this installed pack. Repeatable. Needs `--pack-db` |
| `--pack-db <FILE>` | — | The signature-pack store database. Without it, at least one `--templates` is required |
| `--db <DB>` | in memory | Save the run for later reload, `export` and `runs` |
| `--tags <TAGS>` | all | Run only templates with any of these tags (comma separated) |
| `--exclude-tags <TAGS>` | — | Never run templates with any of these tags |
| `--severity <SEVERITIES>` | all | Run only these severities: `info`, `low`, `medium`, `high`, `critical` |
| `--id <IDS>` | all | Run only templates with these ids |
| `--include-intrusive` | off | Also run templates tagged `intrusive` or `fuzz`. Templates tagged `dos` never run |
| `--rate-limit <N>` | `50` | Live scans: requests per second overall, 1 to 1,000 |
| `--concurrency <N>` | `10` | Live scans: requests in flight to one host, 1 to 100 |
| `--timeout <SECONDS>` | `10` | Live scans: connect and overall timeout of one request, 1 to 120 |
| `--max-requests <N>` | `100000` | Live scans: requests per run. Reaching it stops the scan, which is then incomplete |
| `--proxy <URL>` | none | Live scans: send HTTP template requests through this `http://` or `https://` proxy. Proxy environment variables are never read; DNS, TCP and SSL connect directly |
| `--soft-404-calibration` | off | Live scans: lazily probe a random nonexistent path or subdomain when a match occurs to suppress catch-all SPA soft-404 and wildcard DNS false positives |
| `--header <NAME: VALUE>` | — | Live scans: extra HTTP header added to every HTTP template request unless the template sets that header itself. Repeatable |
| `--max-file-size-mb <MB>` | `64` | Files larger than this are listed as skipped. 1 to 1,024 |
| `--format <FORMAT>` | `text` | `text`, `json`, `sarif` or `oxaudit-json`. These four are the only values `--help` lists; any other value is rejected as a usage error (exit `2`) |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--fail-on <SEVERITY>` | `none` | Exit 1 when a match at this severity or higher is reported |
| `--strict` | off | Exit `3` after printing the report when any template file that was given (`--templates` or an installed pack) could not be loaded (invalid YAML, no `id`, unreadable, or a repeated id). Templates that are "not evaluated" because they use unsupported features or need the other scan mode are expected in any real pack and never count. Without it such files are reported in the output but do not change the exit code |

The CLI reads no settings file; the live-scan limits are the defaults above,
replaced by the flags. A limit flag out of range, a limit flag without a live
target, `--path` together with a target, or a live target without
`--i-am-authorized` is a usage error (exit `2`). So is an invalid target (a
wildcard, a CIDR of more than 256 addresses, a URL with credentials, an
unsupported scheme, more than 1,000 targets): it is rejected before anything
is sent. Exit `3` is a scan that failed while running, or one that ended
`incomplete`; a template that was not evaluated is counted in the report but
does not by itself make a scan incomplete. A scan in which no template can run
fails (exit `3`) and says why: the pack failed verification, your filters left
nothing, the templates are tagged `dos`, none applies to this mode, or none
loaded.

## signature-pack

Every `signature-pack` subcommand takes `--db <FILE>`, the signature-pack
store database (the rule-pack database; required). Pack files are kept in a
`sigpacks` folder beside it.

| Subcommand | Usage | Meaning |
| --- | --- | --- |
| `install` | `signature-pack install --db <FILE> --kind <yara\|nuclei> --name <NAME> --license <LICENSE> [--version <V>] [--source <TEXT>] [--authors <TEXT>] <PATH>` | Import a rule or template file, folder or `.zip`. The name and the licence are required (an empty or blank value is a usage error, exit `2`) and the licence is stored with the pack and every run that used it; a licence file in the pack that looks different from the one you recorded is noted on stderr. Prints the pack id, file and rule counts, and every file or rule that was not applied |
| `list` | `signature-pack list --db <FILE> [--json]` | List the packs: id, kind, rule count, enabled state, licence. `--json` emits JSON instead of a table |
| `enable` | `signature-pack enable --db <FILE> <ID>` | Apply the pack to scans that do not name packs |
| `disable` | `signature-pack disable --db <FILE> <ID>` | Leave the pack out by default; `--pack` still selects it |
| `remove` | `signature-pack remove --db <FILE> <ID>` | Delete the pack and its files. Past runs keep what they recorded |

A pack is verified against its hash manifest before every scan that uses it.
Limits and what import refuses are in
[YARA scanning](yara.md#import-rules-as-a-signature-pack).

## export

```text
oxaudit-cli export [OPTIONS] --db <DB> --run <RUN>
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <DB>` | required | Database holding the run |
| `--run <RUN>` | required | Run to export |
| `--format <FORMAT>` | `sarif` | One of `sarif`, `oxaudit-json`, `cyclonedx`, `spdx`, `openvex`, `cyclonedx-vex`, `github-issues-csv`, `jira-csv`. A [`yara`](#yara) or [`template`](#template) run exports only `sarif` and `oxaudit-json`; the others are refused with exit `3`, like every other export that cannot be rendered |
| `-o`, `--output <FILE>` | stdout | Write here |
| `--sarif-uri-prefix <PREFIX>` | none | Prefix SARIF result paths with the scanned directory's path inside the repository. There is no automatic default: a stored run does not record where its scan root sits in a checkout |

## runs

```text
oxaudit-cli runs [OPTIONS] --db <DB>
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <DB>` | required | Database to list runs from |
| `--kind <KIND>` | — | Explicit canonical run listing: `source`, `dependencies`, `binary`, `image`, `history`, `yara`, `template` or `all`. Omit it to keep the source project summary format |
| `--limit <LIMIT>` | `20` | Most runs to list |
| `--json` | off | Emit JSON instead of a table |

## benchmark

```text
oxaudit-cli benchmark [OPTIONS]
```

| Option | Default | Meaning |
| --- | --- | --- |
| `--corpus <DIR>` | `benchmarks/corpus` | Corpus directory holding `suite.json` and the fixtures |
| `--json` | off | Emit the full report as JSON instead of a table |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--min-precision <PERCENT>` | — | Exit 1 if precision falls below this percentage (finite, from 0 through 100) |
| `--min-recall <PERCENT>` | — | Exit 1 if recall falls below this percentage (finite, from 0 through 100) |

## rule-pack

Every `rule-pack` subcommand takes `--db <FILE>`, the rule-pack store
database (required).

| Subcommand | Usage | Meaning |
| --- | --- | --- |
| `install` | `rule-pack install --db <FILE> <PATH>` | Validate a pack TOML file and install (or replace) it in the store. Fixtures must sit beside the file |
| `list` | `rule-pack list --db <FILE> [--json]` | List the packs in a store; `--json` emits JSON instead of a table |
| `enable` | `rule-pack enable --db <FILE> <ID>` | Enable a pack for default application (desktop scans) |
| `disable` | `rule-pack disable --db <FILE> <ID>` | Disable a pack for default application (desktop scans) |
| `remove` | `rule-pack remove --db <FILE> <ID>` | Remove a pack from the store |
| `update` | `rule-pack update --db <FILE> --feed <URL> [--only <ID>]… [--json]` | Install or update packs from a feed: an index URL listing packs, each a digest-verified zip of `pack.toml` and its fixtures. `--only <ID>` restricts the update to that pack id and is repeatable; `--json` emits the outcome as JSON |

Enabled and disabled state governs default application in desktop scans;
`scan --rule-pack <ID>` applies a selected pack regardless of that state.

## import

```text
oxaudit-cli import [OPTIONS] --db <FILE> <PATH>
```

Imports a report's external claims into a findings database. `PATH` is a
SARIF 2.1.0, OpenVEX or CycloneDX VEX file. Inventory-only SBOM import stays
in the desktop Export Center.

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <FILE>` | required | Findings database holding the imported claims run |
| `--json` | off | Emit JSON (run id, format, content hash, claim counts) instead of text |

## vex

Turns trusted imported VEX documents into triage suggestions. Suggestions
never change reviews automatically ([ADR 0003](architecture/adr/0003-trusted-external-vex-claims.md)).

| Subcommand | Usage | Meaning |
| --- | --- | --- |
| `claims` | `vex claims --db <FILE> [--json]` | List imported claim documents and their trust state |
| `trust` | `vex trust --db <FILE> --sha <SHA256> --by <NAME> [--note <TEXT>]` | Grant trust to one imported document by its content hash, as shown by `vex claims`. `--by` records who granted it and `--note` why |
| `revoke` | `vex revoke --db <FILE> --sha <SHA256>` | Revoke a document's trust grant; its suggestions stop appearing |
| `suggest` | `vex suggest --db <FILE> --run <ID> [--json]` | Map trusted claims against the advisories of a stored dependency run |

`--db` is the findings database holding the imported runs.

## advisory-db

See [the advisory database guide](advisory-database.md) for coverage and
matching rules.

| Subcommand | Usage | Meaning |
| --- | --- | --- |
| `update` | `advisory-db update --db <FILE> [--ecosystem <NAME>]… [--source <URL>] [--json]` | Download OSV's ecosystem dumps and build or refresh the database. Parent directories are created owner-only. `--ecosystem` adds an ecosystem to the defaults and is repeatable (for example `--ecosystem Debian:12 --ecosystem 'Alpine:v3.20'`); `--source` replaces OSV's published bucket with a mirror; `--json` emits the build report as JSON |
| `status` | `advisory-db status --db <FILE> [--json]` | Show what the database covers and how fresh it is |

## languages

```text
oxaudit-cli languages
```

Lists the language grammars compiled into this binary. A language without
one is scanned on text alone. A grammar-eligible language missing from this
build is named in the run's coverage warnings, and its external-origin
findings are reported with an unknown analysis tier rather than suppressed.

## hook

| Subcommand | Meaning |
| --- | --- |
| `hook install` | Write, or idempotently refresh, the oxAudit block in `.git/hooks/pre-commit`, preserving any hook already there. The block goes after the shebang and any plain environment setup (`export`, assignments, `set`), before the first command or sourced file, so a hook that ends in `exec` cannot skip it |
| `hook uninstall` | Remove the oxAudit block from the pre-commit hook, leaving the rest of the hook — and the file, when anything else remains — untouched |
| `hook status` | Report whether the hook is installed and the exact command it runs, or that it is not active because `core.hooksPath` is set |

The hook runs `scan --staged --quiet` and stops the commit with that
command's exit code, including exit 3 when the scan was incomplete (reported
on stderr even under `--quiet`).

When `core.hooksPath` is set (in the repository, globally, system-wide or
through `git -c`/`GIT_CONFIG_*`; hook managers
such as husky set it), git never runs `.git/hooks/pre-commit`, so `hook
install` refuses and says what to add to the configured directory's
`pre-commit` hook instead. A `core.hooksPath` that names `.git/hooks` itself
is not refused. For the [pre-commit](https://pre-commit.com) framework, the
repository root's `.pre-commit-hooks.yaml` defines the hook `oxaudit-secrets`,
which runs the `oxaudit-cli` on `PATH`.

## external-benchmark

```text
oxaudit-cli external-benchmark [OPTIONS]
```

Scores against the OWASP Benchmark: ground truth oxAudit did not write. The
Java suite (`expectedresults-1.2.csv`) and the Python suite
(`expectedresults-0.1.csv`) are recognised from the checkout. Fetch either with
`node tools/fetch-external-benchmark.mjs [--suite java|python]`; the Python
suite lands in `benchmarks/external/owasp-benchmark-python`.

| Option | Default | Meaning |
| --- | --- | --- |
| `--path <PATH>` | `benchmarks/external/owasp-benchmark` | Directory holding a fetched OWASP Benchmark checkout, Java or Python |
| `--json` | off | Emit the full report as JSON instead of a table |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--min-score <INDEX>` | — | Exit 1 if the Youden index over covered categories falls below this (finite, from -1 through 1) |

## monitor

```text
oxaudit-cli monitor [OPTIONS] --db <DB> --advisory-db <DB>
```

Re-matches stored dependency inventories against a local advisory database
and reports advisories the stored runs did not report. The stored runs are
never modified. No completed dependency runs is an unevaluated monitor, so
it exits 3 rather than reading as "no advisories".

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <DB>` | required | Findings database holding the stored dependency runs to monitor |
| `--advisory-db <DB>` | required | Local advisory database to re-match against |
| `--update` | off | Refresh the advisory database first, for exactly the ecosystems the monitored inventories use |
| `--source <URL>` | OSV bucket | Dump base for `--update` (a mirror, or a local test server). Ignored without `--update` |
| `--run <ID>` | latest completed dependency run per target | Monitor these run ids instead. Every id must name a completed dependencies run |
| `--format <FORMAT>` | `text` | Output format |
| `-o`, `--output <FILE>` | stdout | Write the report here |
| `--fail-on <SEVERITY>` | `none` | Exit 1 when newly matching advisories reach this severity |
| `--webhook <URL>` | — | POST a Slack-compatible `{"text": …}` digest of the delta. A delivery failure fails the command |

## compliance

The desktop Compliance Center and Report Studio from the command line,
through the same engine functions: bounded evidence collection, immutable
assessments, the append-only review log, the same report generator for every
format (PDF included), atomic report writes and report receipts. Evidence
readiness only: not certification, legal advice or a conformity
determination. Every text result ends with that claim boundary, and every
report format carries it. See
[Compliance readiness and professional reporting](compliance-and-reporting.md).

| Subcommand | Usage | Meaning |
| --- | --- | --- |
| `profiles` | `compliance profiles [--json]` | List the built-in readiness profiles (frameworks) and their controls; `--json` emits the full profiles, controls and disclaimers included |
| `assess` | `compliance assess --db <FILE> --profile <ID>… --organization <TEXT> --assessor <NAME> [--title <TEXT>] [--scope <TEXT>] [--json] <PATH>` | Collect bounded evidence from a project directory and assess it against one or more profiles. Each profile becomes a separate, immutable assessment saved in `--db` |
| `list` | `compliance list --db <FILE> [--limit <LIMIT>] [--json]` | List stored assessments, newest first |
| `show` | `compliance show --db <FILE> (--assessment <ID> \| --latest [--profile <ID>]) [--json]` | Show one assessment: coverage summary, control matrix, matched evidence and recorded reviewer decisions |
| `review` | `compliance review --db <FILE> --assessment <ID> --control <ID> --status <STATUS> --note <TEXT> --by <NAME> [--json]` | Record a reviewer decision on one control. Reviews are append-only and never change the automated status |
| `report` | `compliance report --db <FILE> (--assessment <ID> \| --latest [--profile <ID>]) -o <FILE> [OPTIONS]` | Compile one assessment into a report, written atomically, with a receipt recorded in `--db` |

`--db` is the findings database. For `assess`, completed runs of the same
project stored in it count as evidence: run `deps <PATH> --db <FILE>` (or
another stored scan) first, then assess with the same `--db`.

**`assess` options**

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <FILE>` | required | Findings database. Completed runs of this project stored in it count as evidence, and the assessments are saved to it |
| `--profile <ID>` | required | Profile to assess against, as listed by `compliance profiles`. Repeatable; each profile at most once |
| `--organization <TEXT>` | required | Organization or program the assessment is for |
| `--assessor <NAME>` | required | Responsible reviewer |
| `--title <TEXT>` | `Compliance evidence readiness assessment` | Assessment title |
| `--scope <TEXT>` | `Product software, supporting development lifecycle, and available project evidence.` | Scope and boundaries of the assessment |
| `--json` | off | Emit the new assessments as JSON instead of a summary |

Every profile is resolved before anything is saved, so an unknown id exits 2
without storing assessments for the valid ones.

**`list` and `show` options**

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <FILE>` | required | Findings database holding the assessments |
| `--limit <LIMIT>` | `50` | `list` only: most assessments to list, 1 to 100 |
| `--assessment <ID>` | — | `show` only: assessment id, as listed by `compliance list` |
| `--latest` | off | `show` only: use the newest stored assessment instead of naming one |
| `--profile <ID>` | — | `show` only, with `--latest`: the newest assessment of this profile |
| `--json` | off | Emit JSON instead of text |

**`review` options**

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <FILE>` | required | Findings database holding the assessment |
| `--assessment <ID>` | required | Assessment holding the control |
| `--control <ID>` | required | Control id, as shown by `compliance show` |
| `--status <STATUS>` | required | `supported` (supported by review), `partial` (partially supported), `gap` (gap confirmed), `manual-review` (manual review needed) or `not-applicable` |
| `--note <TEXT>` | required | Why: explain the decision and point to authoritative evidence (4 characters or more) |
| `--by <NAME>` | required | Who decided, recorded for audit (2 characters or more) |
| `--json` | off | Emit the recorded review as JSON instead of text |

**`report` options**

| Option | Default | Meaning |
| --- | --- | --- |
| `--db <FILE>` | required | Findings database holding the assessment. The report receipt is recorded here |
| `--assessment <ID>` | — | Assessment id, as listed by `compliance list`. One of `--assessment` and `--latest` is required |
| `--latest` | off | Use the newest stored assessment instead of naming one |
| `--profile <ID>` | — | With `--latest`: the newest assessment of this profile |
| `--format <FORMAT>` | `pdf` | `pdf` (paginated executive report), `html` (self-contained, print-ready), `markdown` (alias `md`), `csv` (control matrix) or `json` (canonical machine-readable report) |
| `-o`, `--output <FILE>` | required | File to write. Its directory must exist; the file is written to a temporary file beside it, synced, then renamed into place, replacing any file already there |
| `--title <TEXT>` | `<profile name> readiness report` | Report title |
| `--organization <TEXT>` | the assessment's | Organization |
| `--assessor <NAME>` | the assessment's | Assessor |
| `--classification <TEXT>` | `Confidential` | Document classification |
| `--executive-summary <TEXT>` | Report Studio's standard summary | Executive summary. The default states that the report is not a certification |
| `--no-evidence` | off | Leave evidence references out of the report |
| `--no-reviews` | off | Leave reviewer decisions, names and notes out of the report |
| `--no-references` | off | Leave official source references out of the report |
| `--json` | off | Emit the report receipt (id, path, SHA-256 of the written bytes, metadata) as JSON instead of text |

The report defaults match Report Studio's. A report always goes to a file,
never stdout, so every report has a receipt. When no reviewer decision is
recorded, `report` warns on stderr (silenced by `--quiet`) that automated
evidence coverage is not a conformity decision.

An unknown profile or assessment id, `--latest` with no matching assessment,
a missing target or output directory, a control outside the assessment, a
review note shorter than 4 characters or out-of-bounds report metadata exits
`2`. Nothing is written in those cases.
