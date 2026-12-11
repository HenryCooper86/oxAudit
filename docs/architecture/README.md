# Architecture

oxAudit is one Rust engine with three front ends: the Tauri desktop workbench,
the `oxaudit-cli` binary and the headless HTTP server. They call the same
functions, so a finding reported in CI, in a browser and on a workstation is the
same finding.

## Principles

- **Ports and adapters, enforced by the compiler.** The domain and application
  cores are separate Cargo packages with no I/O; scanners, storage, providers
  and transports are adapters around them
  ([ADR 0001](adr/0001-gui-first-ports-and-adapters.md)).
- **One evidence graph for every scan family.** Source, dependency, binary,
  image and imported SBOM runs all produce the same
  Artifact → Component → Observation → Evidence → Finding records.
- **One engine, several transports.** Desktop commands and the server's
  `POST /api/invoke/{cmd}` route to the same engine functions; events use the
  same names on both ([ADR 0004](adr/0004-headless-server.md)).
- **Durable state is authoritative.** Events are a projection for the UI,
  never the source of truth. A cancelled, failed or unsaved run is never
  presented as a clean one.

## Decision records

| ADR | Decision |
|---|---|
| [0001](adr/0001-gui-first-ports-and-adapters.md) | GUI-first ports and adapters |
| [0002](adr/0002-bounded-semantic-binary-analysis.md) | Bounded semantic object analysis |
| [0003](adr/0003-trusted-external-vex-claims.md) | Trusted external VEX claims inform; humans decide |
| [0004](adr/0004-headless-server.md) | Headless server |

## Source layout

```
src/                  React + TypeScript + Tailwind v4 frontend
  pages/              one file per screen
  features/           domain-focused GUI workflows and pure view models
  components/         shared workbench UI (findings, badges, progress…)
  lib/                typed invoke() wrappers, zustand stores, formatting
src-tauri/            Rust backend (Tauri v2)
  crates/             compiler-enforced domain, application, scanner, and benchmark cores
    oxaudit-domain/       stable records, identities, evidence and state invariants
    oxaudit-application/  ports, run coordinator, manifests and sequenced events
    oxaudit-scanners/     bounded declarative rules and optional object analysis
    oxaudit-benchmark/    resumable ground-truth contracts and metrics
    oxaudit-compliance/   declarative readiness profiles and evidence evaluation
    oxaudit-sca/          license classification, component policy, composition report, portfolio
    oxaudit-parsers/      fuzzed lockfile, report-import, ELF note and package-database parsers
  src/adapters/       SQLite, scanner mapping, providers and standards reporting
  src/presentation/   canonical Tauri event projection
  src/models.rs       shared serde models (camelCase ⇄ TypeScript types)
  src/scanners/       secrets.rs (rules + entropy engine), patterns.rs (source rules)
  src/deps/           dependency scan service, osv.rs (OSV client + CVSS math)
  src/sca/            component policy loading, release facts, portfolio over stored runs
  src/cli/            oxaudit-cli commands and CI report formats
  src/server/         headless HTTP + SSE server over the same commands
  src/binscan/        native binary scanner plus optional external-tool adapters
  src/findings/       durable runs, evidence, review, policy, diff and SQLite storage
  src/triage/         scope, falsification gates and silent-drop manifest
  src/agent/          bounded read-only tool loop and permission guardrails
  src/cve.rs          NVD client with rate limiting + caching, OSV enrichment
  src/ai/             OpenAI-compatible chat client + prompt builders
  src/commands.rs     Tauri presentation commands
```

## Studies and status

The application now has a compiler-enforced domain/application core and one durable
run/evidence pipeline for source, dependency, binary, and inventory-import workflows.
The full
[upstream architecture study](2026-08-21-upstream-architecture-study.md),
[GUI-first target architecture](2026-08-21-gui-first-target-architecture.md),
the [implementation plan](../superpowers/plans/2026-08-21-oxaudit-architecture-strengthening.md),
and the [implementation status](2026-08-21-implementation-status.md)
record what is being adopted from cve-bin-tool, VulHunt, and VulnHunter, what is
deliberately rejected, and how licence-safe provenance is preserved.

The [compliance and reporting architecture](../compliance-and-reporting.md)
documents profile licensing boundaries, status semantics, bounded evidence collection,
append-only review history, and the shared professional report model.
