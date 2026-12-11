# oxAudit documentation

Start with [Install and run oxAudit](getting-started.md). The
[project README](../README.md) and the [website](https://oxaudit.bionicloud.net)
give the overview, [Features](features.md) lists every capability, and the
[changelog](../CHANGELOG.md) lists what changed in each release.

## User guides

How to install, run and rely on oxAudit today.

- [Install and run oxAudit](getting-started.md): published releases, platform
  matrix, verification, source builds, and the consumer CI workflow.
- [Features](features.md): every capability and workbench screen.
- [Using the desktop workbench](desktop-workbench.md): project home, reviewing
  changes between runs, opening code in the editor, and rechecking a fix.
- [Command-line workflows](cli-workflows.md): common `oxaudit-cli` tasks, exit
  codes, dependency coverage, inventory monitoring and upgrade decisions.
- [oxaudit-cli reference](cli.md): every subcommand and option.
- [CI and editor integration](ci-integration.md): baselines, the GitHub Action,
  other CI systems and the VS Code extension.
- [Project config and suppressions](configuration.md): `.oxaudit/config.toml`,
  `policy.json` and `advisory-policy.json`.
- [Git history secret scanning](git-history-scanning.md): leaked credentials in
  any commit, budgets, and opt-in live validation.
- [The headless server](headless-server.md): the workbench in a browser,
  from the container image or a source build.
- [The local advisory database](advisory-database.md): offline dependency
  matching, coverage and comparison rules.
- [Software composition analysis](composition-analysis.md): license
  classification, the component policy, release health, the portfolio view,
  and the [CI templates](../examples/ci/README.md).
- [YARA scanning](yara.md): importing rules, running scans, reading results,
  run states, modules and limits.
- [Template scanning](template-scanning.md): Nuclei template packs, local-path
  and live-target scans, scope, limits and the compatibility matrix.
- [Scan reliability and recovery](project-reliability.md): scan ownership,
  saved evidence and recovery.
- [Compliance readiness and professional reporting](compliance-and-reporting.md).
- [Configuring the AI assistant](ai-assistant.md) and
  [external binary scanners](external-binary-scanners.md) (cve-bin-tool, grype),
  both optional.
- [Local pilot protocol](pilot-validation.md), the
  [one-week daily workbench pilot](daily-workbench-pilot.md) and its
  [blank scorecard](daily-workbench-scorecard.template.md).

## How the scanners work

Method, evidence and stated limits for specific engines.

- [Detection quality](detection-quality.md): the corpus, the OWASP Benchmark
  results, scope, dataflow and known limitations.
- [Security model](security-model.md): what oxAudit contacts, stores and
  refuses to do, and the budgets on untrusted input.

- [Binary component signatures](binary-signatures.md) and
  [native binary extraction](binary-extraction-reliability.md).
- [Dependency scanning reliability](dependency-scanning-reliability.md).
- [Durable Git-history evidence](history-validation.md).
- [Local image content identity](local-image-identity.md).
- [Function-level reachability scoping](reachability-scoping.md).
- [Regression corpus](corpus.md) and
  [quality and performance validation](quality-performance-validation.md).

## Maintainer documents

- [Contributing](../CONTRIBUTING.md) and the [architecture overview](architecture/README.md).

- [Release checklist](release-checklist.md) and [release notes](releases/).
- [Dependency maintenance](dependency-maintenance.md).
- [Design system](design-system.md).
- [Architecture decision records](architecture/adr/).

## Internal studies, plans and records

Dated working material: research, design plans, QA logs and validation
records. Useful for history and rationale; not instructions for using the
current release, and parts may describe superseded states.

- Studies: [binary-scanning runtime evaluation](binary-scanning-runtime.md),
  [VulHunt](vulhunt-study.md), [VulnHunter](vulnhunter-study.md),
  [y-agent adoption](y-agent-adoption.md),
  [y-agent adoption report](y-agent-adoption-report.md),
  [y-agent port candidates](y-agent-port-candidates.md).
- Architecture studies and status: [architecture/](architecture/).
- Plans, specs and their acceptance records: [superpowers/](superpowers/).
- QA logs and pilot evidence: [qa/](qa/).
- Dated validation records:
  [alert evidence, 2026-10-09](alert-evidence-validation-2026-10-09.md),
  [reliability, 2026-10-09](project-reliability-validation.md), and the
  JSON measurement files in this directory.
