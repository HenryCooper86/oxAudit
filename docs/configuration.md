# Project config and suppressions

What a repository commits under `.oxaudit/` to configure scans and record reviewed decisions.

## Project config

Commit `.oxaudit/config.toml` to give `scan` and `deps` their settings —
ignored directories, `fail_on` gates, file-size limits, rule-pack files — so
CI, the pre-commit hook, the GitHub Action and the VS Code extension behave
the same without repeating flags:

```toml
version = 1

[scan]
ignore_dirs = ["node_modules", "target", "dist"]
fail_on = "high"

[deps]
fail_on = "critical"
```

A flag on the command line wins over the file; unknown keys are an error, and
every setting the file changes is printed, even with `--quiet`. See
[docs/cli.md](cli.md#project-config) for every key.

## Suppressing a finding

A finding that has been reviewed and dismissed should not be raised again on
every push. `.oxaudit/policy.json` records that decision **in the repository**,
so it arrives through a pull request, is reviewed like any other change, and is
attributed to the project rather than to whoever last ran a scan.

```json
{
  "version": 1,
  "entries": [
    {
      "kind": "suppression",
      "ruleId": "generic-password",
      "pathPattern": "tests/**",
      "state": "suppressed",
      "reason": "Synthetic credential fixtures; see tests/README.md.",
      "expiresAt": "2027-01-01T00:00:00Z"
    },
    {
      "kind": "finding",
      "fingerprintVersion": 1,
      "fingerprint": "…",
      "category": "vulnerability",
      "state": "falsePositive",
      "reason": "The affected branch is excluded from production builds.",
      "gates": [
        {
          "gate": "reachable",
          "verdict": "eliminates",
          "evidence": "The production feature manifest excludes this branch."
        }
      ],
      "decidingGate": "reachable"
    }
  ]
}
```

A `suppression` entry dismisses a rule across a path pattern. A `finding` entry
dismisses one specific finding by fingerprint, and for a vulnerability it must
name the gate that eliminates it and show the evidence — asserting "false
positive" is not the same as arguing it.

Four properties this has, and why:

- **A reason is required.** A dismissal with no justification looks reviewed
  without being reviewed.
- **`expiresAt` is honoured.** An expired decision returns the finding to the
  queue, so a temporary exception cannot quietly become permanent.
- **A dismissed finding still appears in reports**, marked with its state and
  `"origin": "projectPolicy"`. Suppression changes whether something gates the
  build, not whether it happened — the decision has to stay auditable.
- **A malformed policy stops the scan.** Ignoring an unparseable file would
  silently un-suppress everything the team agreed to, and the run would not mean
  what it appears to mean. Pass `--ignore-invalid-policy` to scan anyway.

### Dependency and image advisories

Dependency and container-image advisories have no source fingerprint, so they
are dismissed from their own committed file, `.oxaudit/advisory-policy.json`:

```json
{
  "version": 1,
  "entries": [
    {
      "advisory": "GHSA-29mw-wpgm-hmr9",
      "package": "lodash",
      "ecosystem": "npm",
      "version": "4.17.20",
      "state": "acceptedRisk",
      "reason": "Build-time only; never shipped to users",
      "expiresAt": "2027-01-31T00:00:00Z"
    }
  ]
}
```

- **`advisory`** matches the advisory id or any of its aliases, ignoring case
  — a GHSA entry covers its CVE and the other way round. For images it
  matches the CVE id.
- **`package`, `ecosystem` and `version`** are optional and narrow the entry;
  each one given must match. `package` compares the way the registry does
  (PEP 503 for PyPI, case-folded for npm); for images it is the component
  name. Image components carry no ecosystem, so an entry with `ecosystem`
  never matches an image.
- **`state`** is `falsePositive`, `acceptedRisk` or `suppressed`; `reason` is
  required; `expiresAt` works as above. The last matching unexpired entry
  wins.
- `oxaudit-cli deps` reads the file from the project root.
  `--advisory-policy <FILE>` points `deps` at another file and gives `image`
  one (an image has no project root, so it reads none by default). The
  desktop app's dependency scans honour the project file too.
- **Dismissed advisories are still reported** — marked in text output, with
  `review` in JSON, as SARIF `suppressions`, and with a "Dismissed by policy"
  badge in the app — but never count toward `--fail-on` or `--fail-on-new`.
- **An invalid file stops the scan**, as `policy.json` does; pass
  `--ignore-invalid-policy` to scan anyway, with a note saying it was ignored.

- **Scope with care.** An entry with only `advisory` dismisses that advisory
  in every package and version, including ones added later; narrow it with
  `package` (and `version`) unless that is what you mean. "The project root"
  is the directory passed to `deps`: `deps services/api` reads
  `services/api/.oxaudit/advisory-policy.json`. `monitor` does not apply the
  policy.
- **Treat the file as part of your gate.** A pull request can add its own
  dismissal, so protect `.oxaudit/` with CODEOWNERS, or have CI pass
  `--advisory-policy` pointing at a file the pull request cannot change.

It is a separate file rather than a new entry kind in `policy.json` because
`policy.json`'s schema is closed: an older oxAudit refuses to run source
scans when the file holds an entry kind it does not know, which would break a
CLI version pinned in CI.
