# Command-line workflows

Common `oxaudit-cli` workflows, with the behaviour behind them. The
[CLI reference](cli.md) lists every subcommand and option.

`oxaudit-cli` runs the same scanners, rules, and policy evaluation as the desktop
app — it is a second adapter over the same core, not a second engine, so a
finding reported in CI and a finding reported in the window are the same finding.
The [CLI reference](cli.md) lists every subcommand and option with its
default; the examples below are the common paths.

```bash
# Human-readable, grouped by file
oxaudit-cli scan .

# SARIF for GitHub code scanning and most CI viewers
oxaudit-cli scan . --format sarif --output oxaudit.sarif

# JUnit XML for Jenkins, Azure Pipelines, Bitbucket and CircleCI; a finding at
# or above the gate is a failed test, the rest are skipped with a reason
oxaudit-cli scan . --fail-on high --format junit --output oxaudit-junit.xml

# GitLab's Code Quality report, shown in merge requests on every tier
oxaudit-cli scan . --format gitlab-code-quality --output gl-code-quality.json

# Software composition analysis: the dependency scan, judged against the
# committed component policy. Exits 1 on a deny violation; --report-only
# lists them without failing. See docs/composition-analysis.md.
oxaudit-cli sca . --db ~/.oxaudit/findings.db --notices THIRD-PARTY-NOTICES.md

# The same stored run in another format, with no second advisory lookup
oxaudit-cli sca . --db ~/.oxaudit/findings.db --offline --report-only \
  --format gitlab-dependency-scanning --output gl-dependency-scanning-report.json

# Across every project in that database: who is failing policy, and where is
# this package used?
oxaudit-cli portfolio summary --db ~/.oxaudit/findings.db
oxaudit-cli portfolio where-used --db ~/.oxaudit/findings.db lodash

# Skip the CISA KEV catalog download on repeat scans without a database
oxaudit-cli scan . --cache-dir ~/.cache/oxaudit

# Gate a build. Opt-in: --fail-on defaults to `none`
oxaudit-cli scan . --fail-on high

# Fail only on what this change introduced, not the existing backlog
oxaudit-cli scan . --baseline baseline.json --fail-on-new high

# Lockfiles against OSV
oxaudit-cli deps . --format json

# Was this credential ever committed — including in files deleted long ago?
oxaudit-cli history .

# Gate incident response: report every historical leak at high or above
oxaudit-cli history . --fail-on high --format json --output history.json

# After a purge, prove the history is clean against the pre-purge report
oxaudit-cli history . --baseline history.json --fail-on-new high

# Complete dependency baseline and a new-only CI gate
oxaudit-cli deps . --db ~/.oxaudit/findings.sqlite3 --format json --output deps-baseline.json
oxaudit-cli deps . --db ~/.oxaudit/findings.sqlite3 --baseline deps-baseline.json --fail-on-new high

# Overnight watch: refresh the advisory database, re-match every stored
# dependency inventory, and report what the stored runs did not report.
# One line in cron is the whole loop — deltas stay honest, runs stay untouched.
oxaudit-cli monitor --db ~/.oxaudit/findings.sqlite3 --advisory-db ~/.oxaudit/advisories.sqlite3 --update

# Same loop, gated for CI: fail only when something new reaches high
oxaudit-cli monitor --db ~/.oxaudit/findings.sqlite3 --advisory-db ~/.oxaudit/advisories.sqlite3 --fail-on high

# And post the morning digest to Slack (any {"text": …} webhook works)
oxaudit-cli monitor --db ~/.oxaudit/findings.sqlite3 --advisory-db ~/.oxaudit/advisories.sqlite3 --update --webhook "$SLACK_WEBHOOK_URL"

# Offline dependency scan from a complete receipt in the same database
oxaudit-cli deps . --db ~/.oxaudit/findings.sqlite3 --offline --format cyclonedx

# Or build a real advisory database once and match without the network at all
oxaudit-cli advisory-db update --db ~/.oxaudit/advisories.sqlite3
oxaudit-cli deps . --advisory-db ~/.oxaudit/advisories.sqlite3 --offline --format json

# What is inside this container image? Distro packages included, fully offline
oxaudit-cli advisory-db update --db ~/.oxaudit/advisories.sqlite3 --ecosystem Debian:12
oxaudit-cli image saved-image.tar --advisory-db ~/.oxaudit/advisories.sqlite3 --offline --fail-on high

# Or pull it straight from the registry — no docker save step. Layers are
# digest-verified; auth is the registry's token flow plus docker login's
# config.json. Findings name the reference and layer they came from.
oxaudit-cli image registry-1.docker.io/library/nginx:1.25 --advisory-db ~/.oxaudit/advisories.sqlite3

# List actual canonical dependency runs; use each returned id with export
oxaudit-cli runs --db ~/.oxaudit/findings.sqlite3 --kind dependencies --json

# Keep the run so the desktop app can open it
oxaudit-cli scan . --db ~/.oxaudit/findings.sqlite3
oxaudit-cli export --db ~/.oxaudit/findings.sqlite3 --run <id> --format cyclonedx

# Trust an imported VEX document and let its not_affected claims surface as
# triage suggestions against a stored dependency run. A suggestion is a
# suggestion: reviews still need a person (ADR 0003). The whole loop runs
# from the command line:
oxaudit-cli import --db ~/.oxaudit/findings.sqlite3 vendor.openvex.json
oxaudit-cli vex claims --db ~/.oxaudit/findings.sqlite3
oxaudit-cli vex trust --db ~/.oxaudit/findings.sqlite3 --sha <sha256> --by henry --note "team-reviewed"
oxaudit-cli vex suggest --db ~/.oxaudit/findings.sqlite3 --run <run-id>

# Compliance evidence as a CI artifact: assess the project (stored runs of it
# count as evidence), then compile the latest assessment into a PDF. Evidence
# readiness only, not certification; every format carries that boundary.
oxaudit-cli compliance profiles
oxaudit-cli compliance assess . --db ~/.oxaudit/findings.sqlite3 --profile soc-2-tsc --organization "Example Corp" --assessor "Dana Reviewer"
oxaudit-cli compliance report --db ~/.oxaudit/findings.sqlite3 --latest --profile soc-2-tsc --format pdf --output soc2-readiness.pdf

# Apply a rule pack committed to the repo, validated and compiled for this
# run only — the CI-native form, nothing installed
oxaudit-cli scan . --rule-pack-file .oxaudit/rules.toml

# Or manage packs in an explicit store and select them by id; explicit
# selection applies the pack as stored, enabled or not
oxaudit-cli rule-pack install --db packs.sqlite3 .oxaudit/rules.toml
oxaudit-cli rule-pack list --db packs.sqlite3 --json
oxaudit-cli scan . --rule-pack rulepack.e2e --rule-pack-db packs.sqlite3

# Or subscribe to a feed: an index URL listing packs as digest-verified zips
# of pack.toml + fixtures. Same validation as a hand install; disabled packs
# stay disabled across updates.
oxaudit-cli rule-pack update --db packs.sqlite3 --feed https://example.com/oxaudit/feed/index.json

# Pre-commit push protection: scan what is actually staged (index content,
# not the working tree) and block the commit on secrets. Unlike plain scans,
# --staged fails on high-or-above findings by default.
oxaudit-cli scan --staged

# Install the pre-commit hook that runs exactly that. Idempotent; the block
# goes first in an existing hook, so it runs even when that hook ends in
# `exec`, and uninstall removes only oxAudit's marked block. With a hook
# manager that sets core.hooksPath (husky), install refuses and names the
# line to add to that manager's pre-commit hook instead; the pre-commit
# framework can use this repository's .pre-commit-hooks.yaml (id
# oxaudit-secrets).
oxaudit-cli hook install
oxaudit-cli hook status
oxaudit-cli hook uninstall
```

Rule packs resolve before any scanning starts: an invalid pack file is a
usage error (exit 2), and a selected pack that cannot be applied fails the
run loudly (exit 3) — a pipeline never reports clean with rules silently
missing. Pack findings carry `pack/rule` ids, run under the same budgets,
span gates, and redaction as built-in rules, and only the text engines
(`source_regex`, `secret_regex`) apply today.

Progress goes to stderr and the report to stdout, so `oxaudit-cli scan . --format
sarif > out.sarif` needs no extra flags.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran to completion; nothing at or above `--fail-on` |
| `1` | Ran to completion; findings at or above `--fail-on` |
| `2` | The command was not usable — bad path, bad flag, bad format |
| `3` | The scan itself failed |

## Dependency coverage

`oxaudit-cli deps` reports advisory results only after every discovered lockfile
parses successfully. A malformed lockfile, incomplete offline OSV snapshot, or
incomplete OSV response exits with code `3` and names the coverage problem;
oxAudit does not describe that run as having no known vulnerabilities. The
desktop keeps the last completed dependency result visible when a new run fails.

Desktop and CLI dependency scans share the same durable workflow. `--db` writes
canonical dependency runs and validated full-detail advisory receipts to the
selected database. Its directory must be private to your user; a missing directory
is created privately. Without `--db`, storage and optional enrichment caches are
temporary. Offline scans contact no providers and require a complete receipt that
covers every selected query; an empty inventory needs no cached receipt. Cached
records are checked for integrity and filtered to the selected inventory.

Dependency JSON reports use `schemaVersion: 1`, `kind: "dependencies"`, and
`summary`, `dependencies`, and `vulnerabilities`. The summary includes `runId`,
complete advisory coverage, distinct query and occurrence counts, advisory receipt
freshness, and optional enrichment status/warnings. Unavailable exploitation
signals remain unknown even when legacy boolean fields are false. Every parsed
lockfile occurrence remains in the inventory; provider queries alone are deduplicated.

`deps --baseline FILE --fail-on-new high` compares advisory ID plus ecosystem,
package name, and installed version. Another lockfile occurrence of an existing
identity does not trip a new-only gate; a newly affected package or version does.
Baselines must be complete versioned dependency reports with valid inventory and
advisory identities. Invalid, missing, incompatible, or incomplete baselines exit
`2` before output or database writes. A dependency report is read before an output
path can overwrite it. `--fail-on` still gates all current advisories independently.

`runs --kind dependencies --json` returns canonical run objects with `id`, `kind`,
`state`, and `targetLabel`; `--kind all` includes every stored run kind. Omitting
`--kind` preserves the existing source-project summary format, whose
`lastCompletedRunId` refers to source history. Use a canonical `id` with `export`.
Dependency scans also accept the same standards output names as `scan`.

## Monitoring stored inventories

`oxaudit-cli monitor` answers the overnight question — *a new advisory was
published; which of my stored inventories does it now affect?* — without
re-scanning a single project. It selects the latest completed dependency run
per target in `--db` (or exactly the runs named with `--run`), reloads each
run's stored components, re-matches them against `--advisory-db` through the
same local matcher as `deps --advisory-db`, and reports every advisory the
stored run did not report. Stored runs are read-only: monitoring never
rewrites evidence. `--update` refreshes the advisory database first, for
exactly the ecosystems the monitored inventories use.

A delta row means **the stored run did not report this advisory for this
component** — the honest wording, because the cause may be a newly published
advisory, updated range data, or the local comparator keeping an advisory it
cannot order (counted in the run's notes). Aliases collapse: an advisory the
stored run reported under any of its ids is not new. Only components that
carried a purl were registry-queryable at scan time, so only those are
re-matched; both counts are printed per run.

Exit codes follow the rest of the CLI: `0` nothing new at or above
`--fail-on`, `1` findings, `2` usage (an unknown or non-dependency `--run`
id), `3` failure — including incomplete advisory coverage, which names the
missing ecosystems, and a webhook that did not accept the digest. The report
is written before any gate, so `--format json --output` always captures the
full delta; `--webhook` posts a bounded Slack-compatible `{"text": …}` digest.

## Dependency paths and upgrade decisions

The desktop groups related advisories by package installation, lockfile, workspace,
and direct manifest update entry point. Select a group to inspect its declaration
chains or open the original advisory. **Recheck dependencies** uses the same shared
scan workflow and ownership controls as the main scan button.

For npm package-lock v2/v3, inventory identity and relationships come from the same
bounded JSON read. The `packages` map is authoritative; legacy `dependencies` is
compatibility data. Nested, scoped, alias and hoisted installations retain their
actual package identity and installation path. Root and linked workspace declarations
retain runtime/dev/optional/peer types when supplied. A versionless named workspace
is inventory metadata only when its local link target and root workspace declaration
agree; it is not queried as an unknown registry version. Invalid or escaping links
fail inventory coverage. Missing declaration targets, cycles and truncated traversal
remain explicit relationship unknowns. `Cargo.lock`, `pnpm-lock.yaml`, `uv.lock`,
`Gemfile.lock`/`gems.locked` and NuGet `packages.lock.json` carry the same evidence,
built from the edges and direct declarations the lockfile itself records, under the
same bounds. npm v1 and the remaining inventory formats retain lockfile locations
with relationship evidence unavailable: their lockfiles do not record which packages
the project declares directly, and no sibling manifest is read to guess
([the full table](composition-analysis.md#direct-and-transitive-components)).
Copyable upgrade commands remain npm-only.

Relationship traversal is bounded to 20,000 visits/edges, depth 64, 32 chains per
occurrence and 4 MiB of chain evidence per lockfile. Workspace matching supports
literal directories and a single `*` path segment; unsupported versionless workspace
patterns require a supported lockfile before advisory coverage can be complete.
All inspection reads metadata; oxAudit never runs npm install/explain or repository
scripts during a scan.

Dependency JSON retains `occurrence` on each inventory/advisory record
(`installPath`, `localWorkspace`, `status`, `paths`, `warnings`) and
`affectedEvidence` on advisories. Matching OSV affected records preserve all range
events and explicit affected versions. CLI and stored projections carry this evidence;
the desktop derives the explanatory groups from it. Existing baseline identity and
schema 1 envelope stay unchanged. Older projections default relationships/range
proof to unknown and require a manual decision.

A combined candidate must be an advisory-reported fixed version that clears every
supplied supported range and explicit affected-version list. Comparison follows
each ecosystem's own ordering — npm/crates.io/Go/Hex-style `SEMVER`, Pub's
`pub_semver` build-metadata order, PyPI's PEP 440, Maven qualifiers, RubyGems
segments, NuGet revisions, Debian policy epoch/upstream/revision, apk-tools
ordering for Alpine and the apk-based distributions, and rpm's `rpmvercmp` for
the RPM-based ones — ported from the same comparator the advisory database
uses. Ecosystems whose ranges or versions cannot be compared with certainty stay
manual, as do ambiguous versions and historical flattened strings. A candidate is
the lowest advisory-reported fixed version strictly above the installed one.
Patch/minor/major labels classify only the version change; neither a fixed string
nor this proof establishes that a release exists or is compatible. A
last-affected/limit boundary alone does not supply a fixed-release candidate.

Copyable npm commands are limited to precisely identified direct runtime/dev/optional
declarations with supported numeric specs and complete relationship evidence. They
include `--ignore-scripts`, preserve the dependency type/workspace and are displayed
for review and manual use from the lockfile directory. Transitive packages, aliases,
peers and unknown declarations receive a remediation checklist. No command is executed
and no manifests are changed. The UI shows advisory source/time, optional enrichment
availability and warnings beside these decisions; absent optional signals in partial,
offline or historical data are unknown.

Parser and range semantics follow the [npm lockfile documentation](https://github.com/npm/cli/blob/latest/docs/lib/content/configuring-npm/package-lock-json.md),
[npm workspaces documentation](https://docs.npmjs.com/cli/using-npm/workspaces/), and
[OSV evaluation schema](https://ossf.github.io/osv-schema/#evaluation).
