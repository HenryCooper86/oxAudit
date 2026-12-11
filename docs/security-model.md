# Security model

What oxAudit contacts, what it refuses to do, and the budgets that bound work on untrusted
input. To report a vulnerability in oxAudit itself, see the [security policy](../SECURITY.md).

## Network access

All *oxAudit* scanning is local. oxAudit itself contacts only NVD, OSV, CISA KEV,
FIRST.org EPSS, Exploit-DB, package registries for declared licenses during an
online dependency scan (PyPI, crates.io, RubyGems, Packagist, Maven Central),
deps.dev for release facts when you run `sca`, the AI endpoint you configure, and —
when you deliberately run `advisory-db update` — OSV's published dump bucket — all
free and key-less except the optional NVD API key. The Exploit-DB index is cached locally
and refreshed weekly, so the public-exploit signal keeps working offline. A template
scan against live targets is the one feature that contacts hosts you choose: it sends
requests only to the targets you name (HTTP through the proxy you configure, if any),
only when you start such a scan and acknowledge that you are authorized to test them;
redirects and template-supplied hosts outside those targets are refused. DNS questions
about those names go to your system resolver, which may contact other DNS servers to
answer them; [Template scanning](template-scanning.md#what-can-still-reach-beyond-the-listed-hosts)
lists what scope does and does not cover.

The default **native binary scanner is local and needs no external tool or advisory
database bootstrap**. If you explicitly select cve-bin-tool, that separate program
makes its own network calls—to its mirror at `cveb.in` and the advisory feeds it
aggregates—unless you tick **Offline**. The optional external adapter is inert until
you install cve-bin-tool; the native scanner is not.

## Security notes

- Model-selected NVD search, OSV queries, dependency scans, general web fetches,
  and external binary-scanner runs always enter the approval queue before they
  can use the network. Local source/secret scans remain automatic. The approved
  fetch-host list in Settings extends the built-in advisory/reference hosts; it
  never overrides the block on private, loopback, link-local, or otherwise
  non-routable addresses. Redirects are checked and DNS-pinned again at every hop.
- Symbolic links are ignored by default. When **Follow in-project symlinks** (or
  `--follow-symlinks`) is enabled, a link is followed only if its canonical target
  remains inside the selected project. A link cannot widen the scan boundary.
- API keys are stored by the operating system credential manager, never in ordinary
  settings or the scanned project. Public settings are committed atomically and use
  owner-only Unix permissions. Upgrades checkpoint a safe, idempotent migration from
  `com.vulncompanion.app` to `com.oxaudit.desktop`, retain a sanitized legacy backup,
  and fail closed on symlinks or conflicting destination files.
- The secret scanner is heuristic: always confirm a finding is a real credential
  before rotating anything, and beware false positives from test fixtures.
- Binary scanning shells out to cve-bin-tool with arguments passed directly — never
  through a shell — and the target is canonicalized to an absolute path first. Note that
  cve-bin-tool extracts archives (ZIP/RPM/DEB/CAB/APK) to inspect them, so pointing it at
  untrusted firmware runs third-party extraction code on attacker-supplied input.
- A working-tree scan never sends a credential anywhere to check it; treat its
  findings as candidates. `oxaudit-cli history --validate-secrets` (and the
  matching switch on the History Scan page) is the one opt-in exception: it
  checks each credential against its own provider's fixed endpoint
  ([rules](git-history-scanning.md#live-validation-opt-in)).

## Safety budgets

Untrusted repositories are bounded deliberately. A source run stops at 100,000
eligible files or 20 GiB of eligible file metadata, 5,000 findings in one file,
or 100,000 findings in the run. Dependency discovery stops at 256 lockfiles;
each lockfile is capped at 16 MiB and the combined inventory at 100,000 package
occurrences. Only provider queries deduplicate ecosystem/name/version identities.

Native binary discovery stops at 100,000 files or 20 GiB, uses at most four
dedicated workers, and examines at most the first 128 MiB of any one binary.
External scanner stdout and report files are capped at 64 MiB. Assistant file
reads reject inputs over 2 MiB, and general web fetches retain at most 256 KiB.

Crossing a scan budget is an incomplete run, never a clean result: oxAudit stops,
names the exceeded ceiling, and does not persist the run as completed. Scan a
smaller subdirectory or exclude generated/vendor paths with the ignored-directory
setting or repeated CLI `--ignore-dir` flags.
