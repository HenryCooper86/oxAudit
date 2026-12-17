# Changelog

Notable changes to oxAudit, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Published releases are v0.3.1, v0.3.2, v0.3.3 and v0.4.0. Versions before 0.3.1 were
released from an earlier copy of this repository. It was re-created on
2026-11-07 without those releases, and their tags and container images were
removed on 2026-11-17;
their entries below remain as history. Of those, 0.1.0, 0.2.0, 0.2.1, 0.2.6
and 0.2.7 were published, 0.2.2 existed only as a draft, the 0.2.3 and 0.2.5
release workflows were cancelled, and 0.2.4 was prepared but never tagged.
0.3.0 was tagged, but its release workflow failed before publication.
A user moving between
published releases receives every intermediate entry below. The
[release checklist](docs/release-checklist.md) records the verified
publication state, and the
[platform matrix](docs/getting-started.md#platform-availability-and-verification)
lists what each release ships.

## [Unreleased]

### Added

- `brew install henrycooper86/oxaudit/oxaudit` installs the command line on macOS
  and Linux from the
  [HenryCooper86/homebrew-oxaudit](https://github.com/HenryCooper86/homebrew-oxaudit)
  tap. The formula is written from each release's `SHA256SUMS.txt` after
  publication.
- The GitHub Action is published as `HenryCooper86/oxaudit-action` for GitHub
  Marketplace, copied from `action/` at each release. New inputs: `fail-on`,
  `sarif`, `upload-sarif` (findings in the Security tab, uploaded even when the
  step then fails), `category`, `token`, `verify-provenance`, and
  `command: install` to only put `oxaudit-cli` on `PATH`. New outputs: `cli`,
  `version`, `exit-code` and `sarif`. An incomplete scan (exit 3) now fails the
  step with its own message.

### Changed

- The action checks the downloaded binary's build-provenance attestation, not
  only its checksum, and defaults `version` to the release it was published with
  instead of `latest`. Set `verify-provenance: false` on runners without the
  GitHub CLI, and `version: latest` to keep following the newest release.

### Fixed

- One credential is one finding. A value that several secret rules match
  (`token = "ghp_…"` is both a GitHub token and a generic password) is reported
  once, by the rule that names it, at the highest severity of the rules it
  matched; it used to appear once per rule, at the severity of whichever came
  first. `aws_secret_access_key`, the spelling of `~/.aws/credentials`, is now
  found by the AWS secret key rule, and `sk-ant-…` is reported as an Anthropic
  key rather than an OpenAI one.
- A live template scan whose answer was cut off by the response size limit
  says so. Matchers saw only the start of the answer, and a scan that matched
  nothing there reported the check as clean.
- The Assistant's web-fetch address filter also refuses site-local,
  discard-only, benchmarking and the newer documentation IPv6 ranges, and
  judges NAT64 and 6to4 addresses by the IPv4 address they carry, so
  `64:ff9b::a9fe:a9fe` can no longer reach the cloud metadata service.
- Retrying a finding verification after an attempt that failed no longer fails
  on the run it left in Verifying; it resumes and completes.
- A container image scan that could not examine everything is published as
  incomplete, not completed, and its paged lists show that outcome: they kept
  the one saved before the failure or cancellation.
- The Assistant's `read_file` reports how many lines it returned and that more
  remain when its output is cut at the size limit, instead of a shorter text
  with the full count; `web_fetch` reports a page cut at the text limit as
  truncated; `grep_project` keeps at most five lines of context, as its schema
  says.
- Assistant token usage is not reset by a provider that streams
  `"usage": null`, and counts no longer wrap around when they overflow. A tool
  call indexed past what one turn can hold is ignored instead of allocating
  every slot below it.
- An Assistant turn that lost its final event when the connection dropped no
  longer waits forever: once the connection is back, the app asks whether the
  turn is still running and settles the answer it has.
- A message to the Assistant is sent only once it is saved to the
  conversation. Before, the reply could be saved ahead of the question, and a
  turn that could not be saved was still sent and lost on reload.
- A permission decision the Assistant could not deliver keeps the approval
  dialog open and says why, instead of closing as if the tool had been
  approved or denied.
- Deleting a conversation while another one is opened no longer closes the one
  that was just opened.
- Resetting a review, or recording a decision for many findings, and then
  failing to reload the run is reported as a reload failure with its own
  Retry. It was reported as a failed reset or review, and the bulk path left
  no way to retry the reload.
- Cancelling a scan whose request the backend could not take is reported, with
  the scan still running; the Dependencies and Binary pages stayed silent.
- The headless server honours `gzip;q=0` when `*` is also listed in
  `Accept-Encoding`.
- `tools/check-action-pins.mjs` also checks workflows named `.yaml` and an
  action manifest named `action.yaml`.
- An advisory download replaces what came before it. An advisory the new
  download no longer lists, or a package it no longer lists, used to stay in
  the local database and keep matching until the whole database was rebuilt; it
  leaves with the rows it replaced. An update that fails part-way leaves the
  database as it was, and each ecosystem keeps its own build time, so updating
  one download no longer makes the others look fresh: the database reports the
  oldest.
- A Git history scan of a partial clone counts the blobs the clone never
  fetched, names them in its coverage note and reports the scan as cut short.
  They used to be dropped without a word, so a secret held only by an
  unfetched blob was not looked for. The scan does not download them.
- A SARIF export gives a result the severity and the review state the
  workbench shows for its finding. It used to take the rule's default
  severity, and missed suppressions recorded against the finding.
- In templates, `generate_jwt` sets `exp` to the issue time plus the token's
  lifetime; it set the lifetime alone, a date in the past. `concat` and `join`
  refuse a result over the size limit before building it, and an extractor
  value cut at its limit is cut at a character boundary and no longer past it.
- A binary scan counts an RPM whose payload cannot be opened as not read, and
  reports one whose payload ends before its archive trailer as cut short. The
  dependency report lists a component's lockfiles in a fixed order.
- A binary scan names a package database it could not read, could read only up
  to the file cap, or that hit its package limit, and counts the inventory as
  partial. An unreadable database used to pass for a system without packages
  and the scan for complete. A database that meets several of these limits
  counts once.
- Package records without a usable name or version (a dpkg stanza, an APK
  block, an RPM manifest line, a cargo-auditable entry) are counted in the
  coverage note instead of being dropped, and a cargo-auditable payload over
  its cap is an error rather than a shorter list. An RPM manifest's
  `.nosrc.rpm` source packages are read like `.src.rpm` ones.
- An archive layer with a cycle in its CramFS directory graph is walked once;
  it used to be walked again until the extraction budget was spent. An OCI
  manifest entry without a usable digest is reported instead of skipped.
  gzip and RPM payloads are checked against their size budget before they are
  allocated.
- A YARA scan reports an archive whose extraction failed or stopped at a
  budget as incomplete, names the archives with unscanned content and keeps
  the matches found in the file's raw bytes. It reported the scan complete.
- A live template scan treats a connection reset during a TCP probe as a
  failed session, not as an evaluated empty answer. A request whose match was
  withheld as a soft 404 no longer withholds the requests after it. Credential
  headers given at the scan level are dropped on a redirect to another origin,
  as request-level ones were, and a scan-level `host` that disagrees with the
  URL is dropped when a proxy is set.
- Without `--allow-live-targets`, the headless server also refuses an image
  scan that would pull from a registry and an advisory update that names a
  source: each sends traffic to a destination the token holder names. Its
  report writers refuse to write into the server's own directories.
- A source scan reads request input from the syntax tree. Bracket access
  (`req['query']['name']`, and `req.query[key]`) is judged like dotted access,
  and a parenthesised or awaited request object is still the request's. Only
  the request's own parsed object (`req.body`, `req.query`, `ctx.request.body`)
  is kept out of page-text sinks; `req.query.body` and `req.body[key]` are
  single values and are reported, and a member reached through a cast
  (`(req.query as any).name`) is judged like the dotted access. In PHP, a
  closure's parameter no longer shadows an outer binding, so a parameter that
  reaches a shell sink is reported.
- With secret scanning off, a file holding more credentials than the budget
  keeps its vulnerability findings. The warning that evidence may hold a
  credential is given only when the file has values the bounded read did not
  reach, and it says how many were redacted.
- `oxaudit-cli scan --staged` honours `--ignore-dir`: the ignored paths are
  left out of the index and counted as skipped.
- A local advisory lookup decides each record of an advisory once, however
  many release rows and dumps carry it, and a matching release row is no
  longer shadowed by a bare one that says otherwise.
- Retention removes a pruned run's whole canonical graph and the verification
  records of its findings; it left both behind, and the records went on
  answering for findings that no longer existed.
- Scheduled scans: a start recorded ahead of the clock counts as due once the
  clock is corrected, instead of keeping the schedule silent for as long as it
  had been ahead. Opening the schedule store waits for a concurrent holder
  instead of failing as locked. A start the launch could not record is
  reported with the completed scan and written when the scan finishes. The
  Portfolio says a due schedule runs on the next scheduler tick instead of
  showing a time in the past.
- The composition-analysis report reads a stored release-fact receipt as the
  lookup that wrote it: a partial lookup stays partial, with its notes. Every
  stored receipt used to be reported as a whole lookup.
- A message to the Assistant that could not be synced to the conversation, or
  whose index entry could not be saved, is taken back out of the transcript
  and that is made durable, so the next message is recorded as the first one
  and takes the title. A line that could not be taken back either, or that a
  crash left half-written, is removed before the next message is recorded, so
  it cannot take that message with it; a line that cannot be taken back is
  reported as such.
- Semantic analysis of a binary keeps its time budget while it enumerates
  symbols, not only while it reads relocations.
- In the workbench, a run history cut at the widest window is shown as
  truncated rather than empty (Dependencies), a saved binary result that
  cannot be loaded is reported instead of reading as none, a VEX trust run
  list that cannot be read is named with a retry instead of disabling
  Suggest without a word, and a scheduled scan's maintenance warning (such as
  a start that could not be recorded) is shown as an error that stays until
  dismissed.

## [0.4.0] - 2026-12-14

### Added

- macOS and Windows desktop installers on the release page: a universal `.dmg`,
  a setup program and an `.msi`. They are not signed yet, so both systems warn
  about an unknown publisher; the release notes say how to open them. Earlier
  releases had to be built from source on both.
- 23 source rules for JavaScript/TypeScript and Python, bringing the total to 105:
  reflected XSS, open redirects, template injection, file paths taken from the
  request, SQL assembled in a template literal or a variable, MongoDB `$where` and
  whole-request filters, JWTs accepted unsigned, disabled TLS checks in Node,
  predictable session values, shells started through an argument list, Flask's
  debugger, session keys chosen by the request, `lxml` entity resolution,
  compiled XPath and `ldap3` filters. The rules for calls every application
  makes (`res.send`, `redirect`, `open`, `execute`) report only what the analysis
  proves.
- The Dashboard shows the open findings of every scan kind by severity and the
  five things to fix first, names the kinds of scan that never ran, and links to
  Report Studio.
- Four compliance profiles: OWASP Top 10:2025, the EU Cyber Resilience Act,
  PCI DSS 4.0.1 (software and vulnerability requirements) and the NIST Secure
  Software Development Framework 1.1. OWASP Top 10:2021 stays available.
- Assessments say how many open findings no control of the framework covers. The
  Compliance Center and the HTML, PDF and Markdown reports show this and the
  other limits of the evidence, which only the CLI and JSON did before.
- A security findings report for people who do not use oxAudit. Report Studio
  and `oxaudit-cli report` turn a project's saved scans into PDF, HTML, Markdown,
  CSV or JSON: open findings by severity, what to fix first, the decisions and
  reasons behind dismissed findings, the scans it rests on, and the kinds of scan
  that never ran. Advisories that one upgrade settles are one line. Before, only
  compliance assessments could be reported.
- Reports and Export Center exports can be downloaded in the browser build. They
  could only be saved to a path on the server.
- Android packages are read natively: the binary manifest, DEX strings, the
  resource table, library versions and the v1, v2 and v3 signatures. Security
  issues in them are saved as findings.
- More package evidence from images and binaries: RPM's NDB database, Azure
  Linux's `container-manifest-2`, Rust `cargo-auditable` data, Windows version
  resources and macOS library identities. `image --platform OS/ARCH` picks one
  platform from a multi-architecture registry image.
- Python rules for LDAP and XPath injection and for insecure cookies, and a real
  TypeScript grammar for `.ts` and `.tsx` files.
- `template --header "Name: value"` adds a header to every live request, and
  `--soft-404-calibration` drops matches on sites that answer every path or
  subdomain. YARA scans look inside archives.
- The OWASP Benchmark for Python as a second external quality benchmark:
  1,230 Flask handlers labelled by the OWASP project. `oxaudit-cli
  external-benchmark` and the Quality Lab recognise a Java or Python checkout
  from its ground-truth file, and reports name the language whose rules
  answered. `tools/fetch-external-benchmark.mjs` and
  `tools/record-quality-benchmark.mjs` take `--suite java|python`, and the
  scheduled benchmark workflow gates Python against its own baseline. All
  fourteen categories have a rule, with a Youden index of 0.628. See
  [quality and performance validation](docs/quality-performance-validation.md#python-suite).
- Assistant answers and the CVE briefing render tables, strikethrough and task
  lists (GitHub-flavoured markdown). Wide tables scroll inside the answer; raw
  HTML stays off and links still open only http, https and mailto addresses.
- YARA scanning. `oxaudit-cli yara <PATH>` and the YARA Scan page apply YARA
  rules you import to every file under a path, through the embedded YARA-X
  engine: no external binary and no network. Matches carry byte offsets and
  64-byte excerpts, severity comes from a rule's `severity` or `score`
  metadata, and SARIF export maps string matches to byte regions. A scan ends
  incomplete, not completed, when a pack fails its integrity check, a file
  times out, or a cap is hit, and the CLI then exits 3. A rule file that does
  not compile, a file that was not read and a module oxAudit does not provide
  (`cuckoo`, `vt`, `magic`) are listed, never silently dropped. `include` and
  compiled `.yarc` rules are not supported. See
  [YARA scanning](docs/yara.md).
- Template scanning. `oxaudit-cli template` and the Template Scan page run
  Nuclei templates you import: `file` templates against a local path, and
  `http`, `dns`, `tcp` and `ssl` templates against live targets you name. A
  live scan needs a per-run authorization (`--i-am-authorized`, recorded with
  the run and never remembered), refuses every request, redirect hop and DNS
  question outside the listed targets, pins each host's addresses for the run,
  refuses cloud metadata endpoints unless typed, and applies rate, concurrency,
  timeout, response and request limits (Settings, Live scanning; flags on the
  CLI). Templates that use features oxAudit does not implement are listed as not
  evaluated, never as clean. Credential values and headers are redacted in
  stored evidence. See [Template scanning](docs/template-scanning.md), which
  includes the compatibility matrix and what scope does not cover.
- Signature packs. `oxaudit-cli signature-pack install|list|enable|disable|
  remove` and Rule Library's **Import signature rules** import YARA rules and
  Nuclei templates from a file, folder or `.zip`. A licence is required and is
  recorded with every run that used the pack; files are copied with a hash
  manifest that is verified before every scan. oxAudit bundles no rules or
  templates.
- `oxaudit-server --allow-live-targets` (`OXAUDIT_SERVER_ALLOW_LIVE_TARGETS=1`).
  Without it the server refuses live-target template scans, because they send
  traffic from the server's network position. Local-path template scans work
  either way.
- `yara` and `templates` Cargo features, on by default. A build without one
  reports that scan as unavailable rather than returning an empty result.

### Changed

- Findings come first on the Source and Dependencies pages. Trends, run history
  and the evidence summary follow them, except when a scan recorded limits: those
  stay above the findings they limit. Review changes is a compact row, with the
  Git base and run details folded away.
- The Dashboard names the open project once. The folder field moves below the
  results while a project is open.
- PDF reports are about 70 KB instead of 6 MB or more. Only the characters a
  report uses are embedded, not the whole Chinese-capable font.
- Compliance Center starts with the frameworks of the latest run selected, or
  only OWASP Top 10:2025 the first time, instead of every framework.
- Report Studio and Compliance Center remember the organization and author last
  used, on this device only.
- The desktop workbench adopts oxFuzz's floating window shell. The sidebar,
  top bar and status bar float as inset, rounded panels, so their borders no
  longer meet in T-junctions, and the page scrolls between the bars. Page
  toggles and the theme switch sit in one toolbar group. On macOS the window
  buttons sit inside the floating sidebar, level with the top bar's controls.
- No vertical scrollbar is drawn; every area still scrolls. Horizontal
  scrollbars stay as a thin bar so wide tables and code still show that they
  continue.
- Status-bar labels stay neutral and the dot alone carries the state: hollow
  when off or absent, a pulsing accent while working.
- Recent projects that share a name show their parent folder after it, dimmed.
- The Dashboard's tool tiles wrap without leaving an empty cell.
- The README is a short overview that links to the website
  (oxaudit.bionicloud.net). Its detail moved unchanged into focused guides:
  Features, the desktop workbench, command-line workflows, CI and editor
  integration, project config and suppressions, Git history scanning,
  detection quality, the security model and an architecture overview.
  CONTRIBUTING.md and issue and pull request templates are new.
- Java source scans follow calls into the project's other files. A scan indexes
  every Java file it collects: types, methods, supertypes, and where lambdas
  appear. A call to a static method of a project class, to a receiver
  constructed as a project class, or to a variable declared as a project
  interface or class is read in the file that declares the target. Its
  `return`s are classified with its parameters bound to what the caller passed,
  and every implementation in the project is folded together. Same-file helpers
  now bind their arguments the same way. On the pinned OWASP Benchmark, covered
  false positives fell from 267 to 116 with no true positive lost. SQL injection
  fell from 59 to 11, cross-site scripting from 39 to 12, path traversal from
  37 to 12, LDAP injection from 10 to 4, and command injection from 116 to 74.
  This assumes that only the project implements a type the project declares, and
  it declines when it cannot. It does not follow an interface nobody in the
  project implements, a method a library supertype may supply, or an
  overloaded, varargs or default method. It also declines an interface a lambda
  could implement when a lambda in an undetermined place could be one, a project
  that builds dynamic proxies, and an index that hit its budget or met a file
  that did not parse. A declined call stays unknown and its finding is reported.
- Java source scans report fewer findings that cannot be reached. On the pinned
  OWASP Benchmark 1.2, false positives in the covered categories fell from 709
  (689 in the committed baseline) to 267 with no true positive lost (1,356 found, 59 missed, as before). SQL
  injection fell from 212 to 59, cross-site scripting from 179 to 39, path
  traversal from 132 to 37 (undoing a regression from the committed baseline's
  112), LDAP injection from 31 to 10, XPath injection
  from 16 to 2 and trust boundary from 14 to 4. The local value proof now
  follows `switch` statements on a known selector (with fallthrough and
  `break`), branches that `return` or `throw`, `try (resources)` blocks, `List`
  and `Map` locals read by literal index or key (including after `remove`),
  string `charAt`, and private, static or `new X()` helpers declared in the
  same file, evaluated with the caller's arguments. A same-file helper whose
  every `return` is constant, or encoded for the sink in question, clears the
  call. `new File(...)`, `Paths.get`, `String.valueOf` and text methods such as
  `replace` are constant when every input is, and `toCharArray`/`toString`
  keep an encoded value encoded. Anything the proof cannot settle (a helper in
  another file, an overridable or overloaded method, a loop, an exhausted
  budget) is still reported as before. Command injection improves only
  slightly (125 to 116): most of its remaining cases build the command in a
  helper class in another file, which this intraprocedural analysis does not
  follow.
- Dropdowns share the field styling (a chevron instead of the system arrow, the
  same border and hover as text fields), the Assistant composer shows focus with
  an accent border instead of a ring, and "Open Settings" from the Assistant,
  Template Scan and Binary Scan opens the section that holds the setting.
- The desktop workbench now follows oxFuzz's visual structure, so the two
  products read as one family. The sidebar carries the brand, an **Open
  project** action, your five most recent projects, the tools regrouped as
  Workspace, Scanning, Results, Intelligence and Quality, and a footer with
  Settings, a **Press ⌘K to search** button and the version. It is either
  shown or hidden from a button at the left of the header; the 52px icon rail
  and the Assistant's automatic narrowing are gone, and an earlier rail choice
  no longer applies. The header shows the current page's icon and title, the
  status bar gains a clock, and pages, results, dialogs and toasts use 12px
  cards with a hairline border. The Dashboard opens with a bar naming the
  selected project. On macOS the window uses the overlay title bar, with the
  window controls above the brand. See [Design system](docs/design-system.md).
- Settings is organised as oxFuzz organises it. Choosing it replaces the
  sidebar's tools with a settings sub-navigation (General, AI, Scan defaults,
  Live scanning, Data sources, Binary scanner, Diagnostics, About) and a
  **Back** row that returns to the page you came from. The header shows the
  section's title, with **Reset** and **Save** on its right, and each section is
  a scrolling pane of labelled groups of 44px rows. Drafts carry across
  sections; leaving Settings still discards unsaved edits. "Configure AI" and
  the readiness wizard open the AI section, and the scan-settings recovery
  button opens Scan defaults. Nothing was removed: every setting, hint and
  validation message is unchanged.
- The AI Assistant follows oxFuzz's assistant. The conversation is one
  full-width column with the composer docked beneath it; the permanent
  conversation list and activity rail are now **Conversations** and
  **Activity** panels that open on the right from header buttons (one at a
  time, closed by default, remembered, and a drawer below 1100px), beside a
  **Search conversation** button. An empty conversation shows a welcome with a
  project selector (recent projects, or Browse on the desktop and a typed
  server path in server mode) and starter prompts that fill the composer
  without sending. Your messages are right-aligned bubbles, answers sit in a
  bordered card beside the oxAudit mark, and tool calls, attached source
  context and compaction notices keep their own shapes so they cannot be read
  as the model's prose. The composer gains an **Auto / Plan & act** mode:
  Plan & act asks the model to outline a numbered plan before acting by
  prefixing the copy of your message sent to the model; the transcript, saved
  conversation, rewind, steering and attached context keep exactly what you
  typed, and it is not a read-only mode. The composer also grows with its
  text, can be expanded, shows the conversation's project as a chip, and sends
  or stops from one round button. Readiness and project problems are notices
  above the composer, and the approval, question, rewind and context-review
  dialogs use the shared dialog style with their behaviour unchanged.
- Every other page follows the same page anatomy: shared inputs, selects and
  checkboxes (28/32px, 8px radius, one focus ring) replace the native-looking
  controls on Source Scan, Template Scan, CVE Research, Verification, VEX Trust
  and others; scan summaries on Source Scan, Dependencies and Quality Lab are
  metric tiles in an auto-fit grid; result tabs use the tab-card style; and
  panels, notices and code boxes share the 8px radius and the 10.5px section
  label.

### Fixed

- The Dependencies table no longer offers a downgrade as the fix. It showed the
  first version an advisory lists, so `minimist` 1.2.0 was "fixed" in 0.2.4. It
  now shows the version that fixes the installed release line.
- NVD lookups no longer lose results when an answer spans several pages, and
  cached answers and retries help when NVD is busy or limits requests.
- Values built up in steps keep their taint in every language. `cmd = "ping ";
  cmd += host` was read as a constant, so the command injection was cleared. In
  JavaScript and Python this also covers list and dictionary contents, template
  literals, f-strings, destructuring and route parameters. On the OWASP Benchmark
  for Python, 388 of 452 real issues are now found instead of 188, with 179 false
  alarms instead of 159. Java results are unchanged.
- A variable named `query`, `params` or `body` is no longer treated as request
  data when the function assigns it something else.
- `py-xxe` no longer flags every `ElementTree.parse()`. Python's standard parsers
  do not resolve external entities unless the code turns that on.
- `exec("ping " + host)` in JavaScript is no longer also reported as SQL injection.
- `--db scans.db` works. A file name without a directory failed with "Scan results
  could not be saved". When the directory is refused because other accounts can
  read it, the message now says so and names a path that works.
- Compliance evidence no longer matches unrelated files by accident. A pattern
  could match letters in the middle of a word or across directories, so a
  "penetration test" control was supported by `dependency-refresh/rust/tests.log`,
  and source files and test fixtures passed as policies. Words must now start a
  word in the path, and only documents count unless a control asks for tests.
  Assessments may show less coverage than before.
- A compliance control is no longer "supported" while the project's own scans
  contradict it. A completed scan counted as evidence whatever it found, so a
  project with open injection findings and a critical advisory passed OWASP A03
  and A06. Open critical and high findings now make the control a gap, lesser
  ones make it partial, and the assessment, its reports and the Compliance
  Center name them. Dismissed findings stop counting and are stated. Files under
  64 bytes are no longer evidence.
- `scan` text output, the CI job summary and JUnit reports no longer count
  dismissed findings as open. Totals cover open findings, a separate line counts
  the dismissed ones, and `--show-dismissed` lists them with their reasons. JSON
  and SARIF are unchanged.
- Portfolio shows each project's open dependency advisories beside its source
  findings. It used to show source findings only, so a project with a critical
  advisory could read "0 critical". A project without a current dependency scan
  says so.
- A tainted variable is no longer treated as safe because one branch assigns it
  a constant. The overwrite rule added on 2026-12-13 recognised branches from a
  list that lacked Java's `switch` and try-with-resources, so the last `case`
  erased the taint of the others. Java recall on the OWASP Benchmark fell from
  95.8% to 89.8% (36 SQL injections and 31 cross-site scripting cases missed)
  and is back at 95.8% with no added false positives. An overwrite now counts
  only in straight-line code, and syntax the rule does not know keeps the
  finding. No release contained the regression.
- `row = query(row)` no longer loses the taint of `row`. The assignment was read
  as replacing the value its own right-hand side was still using.
- The quality benchmark workflow runs on pull requests that change detection.
  It ran weekly, so the regression above merged before it was measured.
- The bearer-token rule no longer reads a TypeScript field declaration such as
  `authorization: TemplateAuthorizationRecord | null` as a token. A value made
  only of capitalised words is a type name; tokens with digits or symbols, or
  capitals that do not open a lowercase run, are still reported.
- JavaScript path traversal is no longer reported for a path that is only
  compared, as in Node's main-module test
  `path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)`. A path
  passed to a filesystem call, stored, or used any other way is still reported.
- `tools/cli-performance.mjs` and `tools/record-quality-benchmark.mjs` hash the
  CLI before measuring it and refuse to write a receipt if the binary changed
  during the run. They hashed it only afterwards, so a rebuild mid-run produced
  a receipt naming a binary that was never measured (CodeQL
  `js/file-system-race`).
- Two test fixtures that GitHub secret scanning reported (a sample Google API
  key and a sample Telegram bot token) are assembled from pieces, so no
  credential-shaped literal remains in the source. The self-scan's remaining
  test and fixture credentials have reviewed, expiring suppressions in
  `.oxaudit/policy.json`, and the self-scan reports no active findings.
- Monospace fields (paths, hosts, ignored folders, live-scan targets) no longer
  let the macOS webview turn typed straight quotes into curly ones, or
  autocorrect and capitalize what is typed.
- Java character literals such as `'/'` were read as unknown values, so
  `path.replace('\\', '/')` kept a constant path from being proven constant.
- The last navigation items no longer sit hidden behind the pinned Settings
  row on short windows: the tool list scrolls as one region above the footer.
- The YARA-X dependency turns on insertion-ordered JSON maps for the whole
  build. Parsers, receipt digests and JSON outputs that depended on key order
  were made order-independent, so results and digests are the same as in a
  build without it.

## [0.3.3] - 2026-11-17

### Changed

- No code changes. A rebuild after the container registry's access for this
  repository was corrected, so that a release can carry the container image
  again; v0.3.1 and v0.3.2 shipped without one. v0.3.3 has the image.
- The release workflow holds the Linux binaries to glibc 2.34, the version
  the documentation promises, instead of 2.35.

## [0.3.2] - 2026-11-17

### Changed

- The Linux CLIs and desktop packages are built on Ubuntu 22.04 and need
  glibc 2.34, so they run on Ubuntu 22.04, Debian 12 and RHEL 9. v0.3.1's
  were built on Ubuntu 24.04 and needed glibc 2.39. The release workflow
  now fails if a Linux binary needs a newer glibc than that.

## [0.3.1] - 2026-11-17

The first release of the 0.3 line. v0.3.0 was tagged but never published:
its release workflow could not push the container image, and a failed
container push blocked the whole release. The changes under 0.3.0 below ship
in this release.

### Changed

- A container image that cannot be pushed no longer blocks a release. The
  binaries, checksums, SBOMs, attestations and signatures are published, and
  the release notes state that the release has no image.

## 0.3.0 - 2026-11-17

Tagged, not published; see 0.3.1.

### Added

- Software composition analysis. `oxaudit-cli sca <PATH>` runs the dependency
  scan and judges its components against a committed
  `.oxaudit/component-policy.json`: license rules by SPDX id or risk category,
  release-health rules (deprecated, age, major versions behind, stale package),
  advisory severity rules, and named component approvals and rejections with
  reasons and expiry. A `deny` violation exits 1; `--report-only` lists without
  failing. Declared licenses are parsed as SPDX expressions (`OR` is the
  licensee's choice, `AND` binds to both, a recognised linking exception
  relaxes strong copyleft); text that cannot be resolved is `unknown`, never
  assumed permissive. Without a policy file the report classifies and judges
  nothing, and says so. `--notices FILE` writes an attribution inventory
  grouped by declared license. See
  [Software composition analysis](docs/composition-analysis.md).
- Release facts for `sca`, from the deps.dev package index: publication dates,
  the default release, and deprecation, for npm, PyPI, Maven, crates.io, Go,
  NuGet and RubyGems, up to 500 packages per run. Only package names are sent.
  `--no-release-facts` skips the lookup, `--release-index` names a mirror, and
  with `--db` the answer is stored as a hash-checked receipt that `--offline`
  and the portfolio reuse. A rule fires only on a stated fact.
- `oxaudit-cli portfolio` (`summary`, `components`, `where-used`, `history`)
  compares the latest stored dependency run of every project in a database:
  policy state per project, shared packages and their pinned versions, and
  which projects use a named package. Stored runs are not modified.
- Dependency chains for `Cargo.lock`, `pnpm-lock.yaml`, `uv.lock`,
  `Gemfile.lock`/`gems.locked` and NuGet `packages.lock.json`, from the edges
  and direct declarations each lockfile records, under the npm traversal
  bounds. Lockfiles that do not record direct declarations stay "relationship
  evidence unavailable". Copyable upgrade commands remain npm-only.
- CI report formats: `--format junit` and `--format gitlab-code-quality` on
  `scan`, `deps` and `sca`, and `--format gitlab-dependency-scanning` on `deps`
  and `sca`. Under Azure Pipelines `scan` emits `##vso[task.logissue]` lines.
- CI templates for GitLab CI, Jenkins, Azure Pipelines, Bitbucket Pipelines
  and CircleCI in [`examples/ci/`](examples/ci/README.md), with an install
  script that refuses a CLI asset whose SHA-256 does not match the pin.
- The GitHub composite action takes `command` (`scan`, `deps`, `sca` or
  `image`); it previously ran `scan` only.

- Go standard-library and toolchain advisories. Compiled Go binaries (ELF,
  Mach-O, PE) in images and directories report the exact Go version they
  were built with as a `go-stdlib` component (OSV's `stdlib` package; an
  image advisory-policy entry may use either name), plus every linked module, read
  from the binary's build information (pre-1.18 binaries are named in a
  note). A `go.mod` with a `toolchain` directive adds `stdlib` and
  `toolchain` at that version; the `go` line alone adds a note instead,
  since it is only a minimum. Go version spellings (`go1.22rc1`, `1.21`) are
  normalized to OSV's form, which otherwise matches every advisory, including
  GOEXPERIMENT builds (`go1.25.3 X:boringcrypto`). A program's own module is
  reported when its build recorded a release. OSV's Go records carry no
  severity, so standard-library findings are `unknown` and do not trip
  `--fail-on`.
- Dependency scans read `npm-shrinkwrap.json`, `gems.locked`, `pdm.lock`,
  `deno.lock` (npm packages; JSR and remote modules are counted in a note)
  and .NET project files (`*.csproj`, `*.fsproj`, `*.vbproj`) with what
  MSBuild brings in beside them: central versions and global references from
  the nearest `Directory.Packages.props`, references in the nearest
  `Directory.Build.props`/`.targets`, and a sibling `packages.config`. Only exact .NET
  versions are queried; floating, ranged and property versions are listed as
  unchecked. A shrinkwrap shadows its sibling `package-lock.json`, `gems.locked`
  its `Gemfile.lock` and a `packages.lock.json` its project file, each with a
  note. A lone binary `bun.lockb` is named in the notes instead of silently
  skipped.
- `scan` (including `--staged`) and `deps` read a committed
  `.oxaudit/config.toml` from the scanned directory: ignored directories,
  `fail_on` and `fail_on_new` gates, maximum file size, the secret and
  pattern scanners, and rule-pack files. A flag wins over the file and ignore
  lists combine; unknown keys are a usage error; every setting the file
  changes is printed on stderr even with `--quiet` (and in the `scan` step
  summary); `fail_on_new` applies only with `--baseline`; `scan --staged`
  takes only `fail_on`; `--no-config` ignores the file. The consumer CI
  example passes `--fail-on none` so a target's config cannot change its
  new-findings-only gate. The repository's own self-scan now takes its ignored directories from
  it.
- A committed `.oxaudit/advisory-policy.json` dismisses dependency and
  container-image advisories by advisory id or alias, optionally narrowed to
  a package, ecosystem and installed version, with a required reason and an
  optional expiry. Dismissed advisories are still reported — `review` in
  JSON, SARIF `suppressions`, a marker in text output and a "Dismissed by
  policy" badge in the app — but no longer count toward `deps`/`image`
  `--fail-on` or `--fail-on-new`. `deps` reads the project's file;
  `--advisory-policy <FILE>` names another for `deps` and one for `image`.
  An invalid file stops the scan unless `--ignore-invalid-policy` is passed.
- `--sarif-uri-prefix` on `scan`, `deps` and `export` prefixes SARIF result
  paths, so GitHub code scanning places alerts correctly when a subdirectory
  was scanned. Under GitHub Actions, `scan` and `deps` apply the scan root's
  path inside `GITHUB_WORKSPACE` automatically, as workflow annotations
  already did; `--sarif-uri-prefix ""` turns that off. The example workflow
  keeps its `jq` prefix step until a published release carries the flag.
- `tools/check-versions.mjs` (run by CI) fails when the README, the
  installation guide, the consumer CI example or the CLI reference name a
  release other than the latest published one listed above, or a CLI
  version other than `Cargo.toml`'s.
- `export` and `--format` accept `github-issues-csv` and `jira-csv`, the
  ticket hand-off formats the desktop Export Center already offered, so CI
  can produce them.
- `.pre-commit-hooks.yaml` defines an `oxaudit-secrets` hook for the
  pre-commit framework, running the installed `oxaudit-cli scan --staged`.
- Image scans read rpm package databases — `rpmdb.sqlite` (RHEL 9 and 10,
  Rocky and Alma 9, Fedora-era layouts under `/usr/lib/sysimage/rpm`) and the
  older Berkeley DB `Packages` (RHEL 7 and 8, Rocky and Alma 8, Amazon Linux
  2, openSUSE Leap up to 15.2) — in memory, and map RHEL, Rocky Linux,
  AlmaLinux, openSUSE Leap, Azure Linux and openEuler `os-release` files to
  their OSV ecosystems. RHEL packages are asked about wherever Red Hat files
  them: the `baseos`, `appstream` and `crb` streams for RHEL 8 and 9, the
  `server` variant for RHEL 6 and 7, and the minor release from RHEL 10. The
  NDB database of newer SUSE releases is named in a note rather than read,
  SUSE Linux Enterprise is not matched (OSV files it under product modules
  the image does not name), and an uncheckpointed rpm write-ahead log is
  noted. A crafted rpm database cannot stall the scan or exhaust memory: a
  `Packages` view is refused, every row counts toward the package cap, and
  SQLite runs under a step budget and value-size limit.


### Performance

- Dependency scans no longer resolve the real path of every file while looking
  for lockfiles. Only directories, links and files whose name makes them a
  lockfile candidate are resolved; containment and `.git` exclusion are
  unchanged. Discovery in a tree with large build output is several times
  faster.
- Source scans fetch the CISA KEV catalog while files are still being
  matched, starting at the first finding that carries a CWE, instead of after
  matching ends. The catalog is still requested only when a finding needs it.
- `scan --db` keeps the fetched KEV catalog as `kev-catalog.json` beside the
  database for one hour, so repeat scans skip the download. `scan --cache-dir
  DIR` keeps it in a directory of your choosing instead, for scans without a
  database (an editor, a pre-commit hook). Without either flag a scan still
  leaves nothing behind.
- Source scans parse a file's syntax tree only when a match needs it. A
  file where no rule matched is never parsed; a Rust file is parsed for the
  SQL rule only when it contains the identifiers and markers that rule
  requires. Findings, analysis tiers and gate notes are unchanged; scan CPU
  time on a large mixed corpus fell by about 60%.
- The headless server gzips the GUI's assets and `/api/invoke` responses for
  clients that accept it, and serves content-hashed assets as immutable. The
  main script goes from 306 KB to 94 KB on the wire and a 140 KB page of
  findings to 28 KB. The event stream is not compressed. The server also
  keeps the KEV catalog in its cache directory across restarts.
- A scan running inside the server or the desktop app tells the async runtime
  before it blocks on file matching, so progress events and other requests
  are not held up behind it.
- Git history scans read blobs in batches and scan each batch on every core.
  Blobs are still accounted for in the order git delivers them, so the byte,
  finding and time budgets stop a run at the same blob as before.
- A source scan stores its file inventory in one database transaction rather
  than one commit per file, and resolves each walked path once per walk
  instead of twice.

### Changed

- A release no longer needs any configured secret. Checksums, build-provenance
  attestations and keyless Sigstore signatures come from the release run's own
  identity. minisign signatures are added only when the repository holds the
  project's key; a release built without it has no `.minisig` files and its
  notes say so, and the installer and guides lead with the attestation check.

### Fixed

- Image scans report only the topmost copy of a package database when a later
  layer rewrites it at the same location (layer order from the registry pull
  or a saved image's `manifest.json`), so an upgraded package no longer also
  appears at its old version; a chroot or sysroot database elsewhere in a
  layer never replaces the OS's own. Compressed registry layers and
  compressed saves (gzip, bzip2, xz, zstd) are ordered too, as are saves
  re-tarred with `./` names; a layer listed twice counts at its topmost
  place; and a layer shared by several images in one save keeps its database
  while any of them still uses it.
- Online image scans look up OSV with up to eight requests in flight,
  keeping results in order; images full of Go binaries finish in seconds.
- OpenVEX and CycloneDX VEX exports carry advisory-policy dismissals: a false
  positive is `not_affected`/`false_positive`, an accepted or suppressed risk
  is stated with its reason.
- CBL-Mariner 2.0 images map to `Azure Linux:2` and openSUSE Tumbleweed to
  `openSUSE:Tumbleweed`; a RHEL component missing streams in an offline
  database is counted once.
- .NET: conditional `<Version>` children and `<Choose>` blocks are noted, an
  id pinned twice in `Directory.Packages.props` is noted, and a symlinked
  nearest `Directory.*` file stops the search with a note.
- Go: unframed module information is ignored like Go's own reader does, and
  the standard library is shown as `go-stdlib`.
- A package-note pre-release (`1.0~rc1`) stays apart from `1.0` and merges
  with grype's row, while repack and backport tags (`~dfsg`, `~22.04`) are
  dropped as before and NVD is still asked about the release; a Go
  build-info length whose tenth byte loses bits is rejected as Go rejects it;
  the "Dismissed by policy" badge tells screen readers when the dismissal
  expires; SARIF prefixes and result paths share one encoding, and the
  automatic GitHub Actions prefix encodes a literal `%`; an image policy
  entry for `stdlib` or `go-stdlib` matches either name, and an expired entry
  under one name no longer hides an active one under the other.
- `--advisory-policy` may name a symlinked file; policy and config read
  errors say what is wrong once ("is a directory, not a file"); an unreadable
  `.oxaudit` directory is a failure (exit 3) again; config TOML errors name
  the line; the agent's dependency tool marks dismissed advisories; the
  "Dismissed by policy" badge exposes its reason to assistive technology.
- SARIF URI prefixes are percent-encoded; grype keeps `1.0~rc1` apart from
  `1.0`; the pre-commit block goes after a hook's plain environment setup
  (`export`, assignments, `set`) and before any sourced file or command;
  `core.hooksPath` is read as git itself resolves it, `git -c`/`GIT_CONFIG_*`
  values and `include` files included, ignoring an inherited `GIT_DIR`;
  flow-style workflow steps (`- {run: …}`) are checked for script injection
  (a `run:` whose script holds a `{…}` literal is still a script);
  credential URLs are judged by their password, not a placeholder-looking
  user name; `.pre-commit-hooks.yaml` declares pre-commit 3.2.0.
- A requirements file line of `-` followed by a non-ASCII character no longer
  aborts the dependency scan (found by fuzzing).
- Debian, Ubuntu and Alpine image packages are now looked up by their source
  package (dpkg `Source:`, apk origin), which is what OSV files those
  distributions' advisories under. Packages whose binary name differs from
  their source — `libc6` from `glibc`, `libssl3` and `libcrypto3` from
  `openssl` — previously matched nothing and were reported clean. Binaries
  built from one source share one OSV lookup.
- The README, installation guide, server guide, CLI reference, release
  checklist and consumer CI example named v0.2.6 as the latest release after
  v0.2.7 was published, so copy-paste installs and the example CI gate
  pinned a CLI without 0.2.7's fixes. They now point at v0.2.7, with its
  commit, checksum and image digest, and the release checklist records what
  was verified for it on 2026-11-02.
- Offline (`--advisory-db`) matching no longer reports advisories that OSV
  marks withdrawn, and sorts a range's events by version before evaluating
  them; a record that listed its events out of order could previously miss
  an affected version.
- NuGet and Packagist versions are compared in their registries' own orders.
  The shared "loose" ordering compared prerelease labels as plain text
  (`rc.10` before `rc.9`, Composer `RC1` before `beta2`), sorted Composer
  `-patch` releases below the release they patch, and ranked a NuGet
  prerelease above a higher fourth segment. Offline matching and the desktop
  fix-candidate proofs both use the corrected orders.
- yarn workspace, `file:`, `link:`, `portal:`, git and tarball entries,
  Composer path repositories and `dev-*` branch versions, and Pub git
  packages are inventoried but no longer queried against the public registry,
  where an internal package sharing a public name produced false positives.
  Yarn `patch:` entries are checked as the package they patch instead of
  under a garbled name.
- Workflow script-injection detection (`gha-script-injection`) covers
  multi-line `run: |` blocks, quoted expressions, `github.head_ref` and
  `actions/github-script` scripts. It previously fired only on an unquoted
  expression on the `run:` line itself, and treated
  `run: echo "${{ github.event.issue.title }}"` as safe, though GitHub
  expands the expression before the shell sees the quotes. The benchmark
  corpus's negative fixture carried the same mistake and is corrected.
- Working-tree scans report vendor-prefixed tokens (`ghp_…`, `AKIA…`,
  `xoxb-…` and the like) and private keys found inside comments. Every secret
  in a comment was dropped, so a commented-out credential went unreported,
  although history and `--staged` scans found it. Generic `password =` and
  `api_key =` matches in comments stay suppressed.
- HashiCorp Vault's current `hvs.`/`hvb.`/`hvr.` tokens are detected (only the
  legacy `s.` form was), and credentials in PostgreSQL, MySQL/MariaDB,
  MongoDB, Redis and AMQP connection strings are reported alongside HTTP and
  FTP URLs. Templated passwords (`${DB_PASSWORD}`, `%(pw)s`, `{{password}}`,
  `<password>`) are not.
- The README's secret-rule count is corrected to 42, and every secret rule
  now has a regression test.
- grype's Debian, RPM and apk components merge with oxAudit's native and
  cve-bin-tool rows: their epoch and packaging revision
  (`1:11.8.6-0+deb13u1`) are reduced to the upstream version before merging,
  so one component no longer appears twice with its CVEs split between rows.
- Findings dismissed in `.oxaudit/policy.json` (false positive, accepted risk,
  suppressed) no longer become GitHub pull-request annotations or VS Code
  diagnostics. They never failed `--fail-on`, but were still shown as errors.
  The job summary lists them as a count.
- `hook install` no longer reports success where git never looks. With
  `core.hooksPath` set (husky sets it), git ignores `.git/hooks`; install now
  refuses and names the line to add to the configured hook instead, and
  `hook status` says the hook is not active. The managed block now goes
  directly after the shebang and no longer uses `exec`, so a user hook that
  ends in `exec` cannot skip the scan and lines after the block still run;
  reinstalling moves a block that earlier releases appended.

## 0.2.7 - 2026-10-29

Release notes: [docs/releases/v0.2.7.md](docs/releases/v0.2.7.md).

### Added

- `oxaudit-cli compliance` (`profiles`, `assess`, `list`, `show`, `review`,
  `report`) brings the Compliance Center and Report Studio to the command
  line, using the same engine, report generator and claim boundary. See
  [the CLI reference](docs/cli.md#compliance).
- Local advisory matching compares RPM distributions (Rocky Linux,
  AlmaLinux, Red Hat, SUSE, openSUSE, Mageia, Azure Linux, openEuler,
  Photon OS) with `rpmvercmp` ordering instead of reporting every advisory
  regardless of version.
- Fuzz targets for every lockfile parser, report import (SARIF, CycloneDX,
  SPDX, OpenVEX, native) and package metadata (ELF package notes,
  os-release, dpkg/apk databases, rule-pack feed index). The parsers moved
  into the lean `oxaudit-parsers` crate so they can be fuzzed.
- ESLint (TypeScript, React hooks, accessibility) and component coverage
  thresholds run in CI.

### Changed

- The default advisory-database ecosystems add Hex and Pub, making ten:
  npm, PyPI, Maven, crates.io, Go, RubyGems, Packagist, NuGet, Hex and Pub.
- Local advisory matching compares Hex versions as SemVer and Pub versions in
  Dart's `pub_semver` order, where build metadata is significant and sorts
  after its release (`1.0.0-pre < 1.0.0-pre+build < 1.0.0 < 1.0.0+build`).
  Bare `Debian` and `Ubuntu` ecosystem names use the Debian comparator;
  Alpine, Wolfi and Chainguard use apk ordering, and RPM distributions use
  `rpmvercmp` (see Added).
- Maven versions with unknown qualifiers (for example `-jre`, `-android`,
  `.v20210629`, `LATEST`) are compared in `ComparableVersion` order,
  case-insensitively and after every known qualifier, instead of being
  refused. Only empty versions and versions with whitespace or non-ASCII
  characters are still refused. See
  [the advisory database guide](docs/advisory-database.md#matching-rules-and-stated-limits).
- Dependency scans recognise `uv.lock` (PyPI). Editable, virtual, path, git
  and URL packages are inventoried but not looked up in the registry.
- Maven `pom.xml` versions written as `${property}` resolve from the POM's
  own `<properties>` and `project.*`/`parent.*` values. Dependencies whose
  version is inherited from a parent POM or BOM, or uses an undefined
  property, are named in an inventory note instead of being passed through
  as literal versions or failing the scan.
- Container image scans map Ubuntu to the standard OSV ecosystems
  (`Ubuntu:22.04:LTS`, `Ubuntu:23.10`) instead of `Ubuntu:Pro:…`, which
  missed every main-archive advisory, and recognise Debian 10 (buster).
- The GitHub Action passes `target` and `args` through the environment
  instead of interpolating them into its shell script, verifies with
  `sha256sum` where `shasum` is missing, and supports Linux ARM64 runners.
- The container image creates `/data` owned by the unprivileged `scanner`
  user, so `oxaudit-server` starts on a fresh named volume.

### Fixed

- pip requirements files no longer fail the whole dependency scan on lines
  that pin no single release. Ranges (`flask>=2.0`), unpinned names,
  editable installs (`-e .`) and direct URL or path references are named in
  inventory notes as not checked; malformed lines still fail.
- Dependency scans discover `requirements-*.txt`, `*-requirements.txt` and
  `requirements/*.txt`, and follow `-r` includes inside the project, whatever
  the included file is called. Remote, missing and out-of-project includes
  are reported as unscanned and never read.
- Alpine, Wolfi and Chainguard versions use apk-tools ordering, so a
  pre-release such as `1.2.3_rc1` is affected by an advisory fixed in
  `1.2.3`; the Debian-style comparator ranked it above the release.
- A malformed ELF package note with a program-header offset near the
  address limit no longer panics debug and test builds (found by fuzzing).
- Compliance assessments count stored source scans as evidence; they were
  never matched to the assessed directory, so controls expecting source
  evidence stayed gaps. Every built-in profile can be assessed in one run,
  which is the Compliance Center's default selection.
- When Assistant conversations cannot be loaded, the sidebar shows a
  persistent error with Retry; deleting the active conversation when its
  replacement cannot be created no longer sends turns to the deleted one.
- The command palette's arrow keys, screen-reader announcement and Enter
  follow the same, visible order; Enter could open a different page than the
  one highlighted.
- Source and history scan views no longer reset a run that changed while
  its results were loading.
- Real Alpine images (`VERSION_ID=3.20.3`) are matched against OSV's
  `Alpine:v3.20` instead of a non-existent `Alpine:v3.20.3`, which left
  image packages unmatched.
- An offline scan of image binaries whose package notes name only the
  distribution (`Debian`, `Ubuntu`, `Alpine`) now reads every release's
  advisories, as OSV's online API does. These packages previously matched
  nothing and appeared clean. A database built from a bare distribution dump
  also covers release-qualified queries such as `Debian:12`.
- Offline matching of `mix.lock` (Hex) and `pubspec.lock` (Pub) packages no
  longer reports every advisory regardless of version.
- Cargo workspace members, path and git crates, Poetry and uv git/path/URL
  packages, and npm workspace members are no longer queried against the
  public registry, which produced false positives when an internal package
  shared a public name.
- Structurally valid lockfiles with no registry packages (an empty
  `gradle.lockfile`, `composer.lock`, `poetry.lock`, `mix.lock`,
  `Pipfile.lock`, `packages.lock.json`, `pubspec.lock`, `yarn.lock` or
  `requirements.txt`) are an empty inventory instead of failing the whole
  dependency scan. Malformed files still fail.
- Lockfile discovery reports unreadable directories as incomplete
  dependency coverage instead of skipping them silently.
- A failed CISA KEV download is no longer cached for an hour as "nothing is
  known exploited"; source scans record an `exploitation_signal_unavailable`
  coverage warning and retry after a minute.
- CVE research lists affected products as `vendor:product` (it showed the
  CPE part and vendor, such as `a:apache`) and prefers NVD's primary CVSS
  score over a secondary source listed first.
- Links in Assistant answers and CVE briefings open in the system browser
  (http, https and mailto only) instead of replacing the app window.
- Settings list fields accept Enter and spaces while typing; number fields
  validate whole numbers within range instead of snapping back or failing
  on save.
- Command errors show their message instead of `[object Object]`.
- The browser GUI works over plain HTTP from another machine, where
  `crypto.randomUUID` is unavailable.
- Rewinding an Assistant conversation asks for confirmation before deleting
  messages and warns before replacing a draft.
- In server mode, Settings no longer offers AI configuration the server
  cannot use.
- Error toasts stay until dismissed, other toasts pause while hovered or
  focused, at most five show at once, and they fit narrow screens.

- SARIF 2.1.0, CycloneDX 1.6, SPDX 2.3 and OpenVEX 0.2 exports are validated
  offline against bundled official schemas, including nested records, before
  delivery. OpenVEX requires at least one advisory statement.
- Inventory import keeps dependency relationships, mapped to the new run's
  component IDs, and retains the original detailed licence metadata for
  same-format re-export. Duplicate or dangling references and relationship
  types without a canonical equivalent are disclosed and kept as evidence.
- PDF compliance reports embed a licensed font, so precomposed Latin accents
  and supported Chinese characters stay searchable; characters the font
  cannot represent fail before the report is saved. Compliance CSV carries
  the claim boundary on every control row.
- Scan cancellation and scan recovery are more reliable. Scheduled entries
  are rechecked immediately before launch, so disabling or removing one
  while an earlier scan runs takes effect.
- Portfolio pages through saved projects in groups of 50 in desktop and
  server modes, with in-place retry of a failed page.

## 0.2.6 - 2026-10-26

Published release; GitHub's latest release at the time of writing. The first
published release after v0.2.1, so it also delivers the 0.2.2–0.2.5 entries
below. Notes: [docs/releases/v0.2.6.md](docs/releases/v0.2.6.md).

### Fixed

- Release packaging selects the application SBOM
  (`src-tauri/oxaudit.cdx.json`) explicitly and checks its name, version and
  non-empty dependency list before upload. Recursive selection had picked a
  workspace helper, which stopped v0.2.5.

## 0.2.5 - 2026-10-26

Tagged; the release workflow was cancelled and no GitHub release exists. Its
changes shipped in v0.2.6. Notes:
[docs/releases/v0.2.5.md](docs/releases/v0.2.5.md).

### Fixed

- Rust SQL detection distinguishes `+`, `format!` and `write!` inside strings
  or comments from real statement construction, including inside macros.
- Alternative Rust match-pattern labels no longer look like generic credential
  assignments. A paired scan of three unchanged files went from 21 findings to
  18, with no unrelated detections removed.

### Added

- A one-week daily-workbench pilot guide and blank scorecard, with a recorded
  agent-run technical rehearsal. These records do not claim human usability
  acceptance or measured time savings.

### 0.2.4 (prepared, never tagged)

Commit `7b5e1b8` moved the version declarations to 0.2.4 but was never
tagged; its changes first shipped in 0.2.5:

- Rust dependency updates, including `zip` 9. ZIP member names in legacy
  CP437 and UTF-8 encodings are decoded during binary-scan extraction, and
  an unreadable member name is counted as skipped. Advisory dumps and
  rule-pack archives with unreadable member names fail with a stated error.

## 0.2.3 - 2026-10-25

Tagged; the release workflow was cancelled and no GitHub release exists. Its
changes shipped in v0.2.6.

### Fixed

- A damaged rule-pack or schedule store is reported as an error instead of
  being read as an empty or partial list. A scheduled scan whose installed
  rule packs cannot be loaded completes with a coverage warning saying so.
- The VEX trust and Portfolio pages ignore superseded responses, so a stale
  read cannot overwrite or unlock controls showing newer state.

## 0.2.2 - 2026-10-25

Tagged; the release exists only as an unpublished draft. Its changes shipped
in v0.2.6.

### Fixed

- GUI copy and states match delivered behaviour; scanner, policy and storage
  behaviour are unchanged. The browser build no longer offers **Open file**
  and reports AI as unsupported rather than offline. Assistant clear, rename
  and delete adopt their new state only after the write succeeds. Export
  previews show the backend's validity flag. History Scan states its budgets,
  and list caps are stated when reached. Disabled controls state why.

## 0.2.1 - 2026-10-25

Published release.

### Fixed

- `oxaudit-cli monitor` selects the latest completed dependency run of every
  target. It previously considered only the newest hundred runs, so older
  targets silently left monitoring while the command reported success.

## 0.2.0 - 2026-10-25

Published release. The first with a Linux aarch64 CLI and a
multi-architecture container image.

### Added

- `oxaudit-cli monitor`: re-match stored dependency inventories against a local
  advisory database and report advisories the stored runs did not, with
  `--update`, `--fail-on` and a Slack-compatible `--webhook` digest.
- `oxaudit-server`, the headless server that serves the desktop GUI to a
  browser, and a linux/amd64 + linux/arm64 container image carrying it and
  the CLI.
- A Linux aarch64 CLI in every release.
- Pre-commit secrets gate (`scan --staged`, `hook install`), GitHub Actions
  annotations and job summaries, dependency fix suggestions, and the VS Code
  extension.
- Desktop: one-off rule-pack files for source scans, resetting a finding
  review to candidate, OWASP Benchmark scoring and compiled grammars in
  Quality Lab, and dependency scans answered from the local advisory
  database.
- Browser import/export, server-side report saving and paged inventory.

### Changed

- The unmaintained YAML parser was replaced with bounded deserialization.
- Java alert noise was reduced.

### Fixed

- Server access hardening, scan rechecks, dependency parsing, scan lifecycle
  and cancellation, binary extraction efficiency, durable evidence, and
  workbench recovery and result ownership.
- Maintenance fixes of 2026-10-22:
  - Scan and tool durations carry rounded seconds into the minute count
    rather than displaying `1m 60s`. Unused path, truncation and
    pluralization helpers were removed from the shared formatting module.
  - AI streaming accepts LF, CRLF and CR event framing, including line
    endings split between network chunks, ignores one stream-leading UTF-8
    BOM, and preserves data-field whitespace after the single optional space
    defined by the
    [SSE format](https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation).
  - Dependency recovery retains the complete live inventory when durable
    history still identifies the same run, but restores a genuinely newer
    run. Target edits are local drafts: **Find lockfiles** or **Check
    dependencies** activates and remembers the project, avoiding
    per-keystroke runtime updates and input corruption. Failed activation
    clears runtime context and offers a retry. Upgrade decision requests
    belong to saved-run lifetimes.
  - npm v1 registry aliases use the real package name and pinned version.
    npm v1 and pnpm git, file, link and tarball coordinates are excluded from
    registry inventory and OSV queries rather than treated as package
    versions. A valid empty pnpm inventory is accepted; malformed sections
    and registry declarations without a readable packages inventory remain
    coverage errors.

## 0.1.0 - 2026-09-26

First published release: the desktop workbench and `oxaudit-cli` over one
engine. Source pattern and secret scanning, Git history secret scanning,
dependency scanning against OSV or a local advisory database, native binary,
archive and container-image scanning (including registry pulls), rule packs
and rule-pack feeds, VEX import and trust, and SARIF, CycloneDX, SPDX and
OpenVEX exports. Releases carry CLIs for Linux x86_64, macOS (universal) and
Windows x86_64, unsigned Linux desktop packages, SBOMs, checksums, minisign
and Sigstore signatures, and build-provenance attestations, plus the
composite GitHub Action and the installer script.

[Unreleased]: https://github.com/HenryCooper86/oxAudit/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/HenryCooper86/oxAudit/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/HenryCooper86/oxAudit/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/HenryCooper86/oxAudit/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/HenryCooper86/oxAudit/releases/tag/v0.3.1
