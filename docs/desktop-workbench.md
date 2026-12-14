# Using the desktop workbench

How the desktop workbench opens projects, reviews changes between runs, takes you to the code
and rechecks a fix. Every screen is listed in [Features](features.md#workbench-screens).

## Project home

The desktop opens to durable project history. Choose a folder, click **Open
project**, or select a recent project. The selected folder is remembered across
restarts and validated again before use. **Resume project** opens saved source
or dependency results; opening a project never starts a scan.

**Check project** runs source scanning with the project's saved options (or your
saved scan defaults), discovers supported lockfiles, then checks dependencies.
The status bar shows the target and current stage and offers cancellation even
when you leave home. Source and dependency scan buttons share ownership so a
second scan cannot interfere with active work. If settings cannot be loaded,
open Settings and save usable scan settings before retrying.

Home leads with what is open across every kind of scan, by severity, and the five
things to fix first. Kinds of scan that never ran are named as not evaluated.
**Create report** opens Report Studio.

Home distinguishes the latest attempt from the last completed results. Source
open/critical/high counts and new findings come from durable source history;
the selected project's dependency total, critical/high counts, and advisory
coverage come from its last completed saved dependency run. Unavailable counts
remain unknown and can be retried from Home; an older run with unknown coverage
does not become a complete check because it has zero observed findings.
Failed, cancelled, unsaved, or incomplete work is labelled explicitly. No
supported lockfiles means **not applicable**, and zero findings is not a claim
that a project is safe. Refresh projects to reload history after external work.

## Reviewing changes

Source Scan’s **Review changes** panel compares a completed saved run with an
older compatible run. Automatic baseline selection remains the default; choosing
another baseline is read-only. **New since baseline** intersects the existing
Open, Other scopes, Closed, and Resolved views. A first scan without a compatible
baseline does not attribute findings to a commit. Missing files without compatible
scan coverage remain **not evaluated**.

Git path modes select findings in all files, changes since a chosen base (using
the merge base), staged paths, or unstaged/untracked paths. Every scan still reads
the full working tree. Staged paths include current working-tree content, including
unstaged edits to partially staged files; these GUI modes do not scan index
contents. The one deliberate exception is `oxaudit-cli scan --staged`: a
pre-commit gate reads exactly what the commit will contain, so it scans the
staged index blobs themselves.
The panel separates the run’s captured revision from the current checkout and
shows scanned/skipped coverage under **Git base and run details**, where the base
reference is also set. Old runs show revision unavailable. Git context
expires on focus changes or after a minute; refresh after editing or staging.
An empty changed-path view is not evidence of a clean project.

Git inspection uses read-only object/index commands with a cleared Git environment,
optional locks and fsmonitor disabled, and no network protocols. It compares raw
file hashes without running repository clean/process filters, external diff, or
textconv. Attribute normalization can therefore add conservative changed paths.
Inspection is bounded to ten seconds, 16 MiB per command/file, 128 MiB of file
content and 100,000 paths. Unsupported Git state (including unresolved merges,
symlinks/submodules or non-UTF-8 paths) and exceeded limits leave normal results
available. Pre/post HEAD and index metadata checks do not promise an atomic
snapshot: the stored artifact content hashes remain the scan evidence.

CLI report baselines are loaded and validated before scanning or writing output,
including when baseline and output paths alias. Report-file-only absence is
labelled **no longer observed (coverage unverified)**, covering skipped/deleted
files; only durable comparisons with compatible coverage claim resolution.
Missing or invalid fingerprint identities are rejected.

For a finding-to-fix workflow, choose **Settings → General → Editor → Visual Studio Code**
and save, then use **Open file** in a finding. The default **System opener** opens
only the file. VS Code navigation uses its registered `vscode` URL handler; no
shell template or editor CLI installation is needed. Paths stay within the
captured scan root. Stored columns are UTF-8 byte offsets; the opener converts
the current UTF-8 line to VS Code's UTF-16 column with an 8 MiB read limit.
Changed files may move the recorded location, and missing lines, invalid byte
boundaries, unsupported encoding or an unavailable handler produce visible
errors. Windows VS Code navigation supports local drive paths; select the system
opener for network/device paths. Editor navigation cannot freeze a file against edits after it is opened.

The finding detail includes constrained before/after examples for JavaScript
code evaluation, command execution and SQL, Python shell execution and SQL, and
secret rotation. Adapt examples to your input contract and driver; JSON parsing
only replaces evaluation of JSON data, SQL value bindings do not bind identifiers,
and scan absence does not prove a credential was revoked.

After saving your change, select **Recheck finding** on a saved completed run.
It repeats the full source scan with that run's captured effective options,
including ignored directories, installed rule-pack selection and one-off pack
files, then compares against that exact original run under current policy.
Missing required packs stop the recheck. Custom-rule absence establishes
resolution only when the original and new runs captured the same pack content
hashes; changed packs or older runs without that evidence remain not evaluated.
The outcome retains the original fingerprint/evidence,
shows the captured options, and links the original and new runs. It distinguishes
still detected, no longer detected in covered file/rule-family evidence, and not
evaluated. A same-rule finding within 20 lines is called out as changed context,
not a verified fix. Deleted/skipped files, missing coverage, cancellation,
failures, unsaved results and invalid policy cannot establish absence. Rechecks
share the normal source/project-check cancellation and ownership controls, and
never change a review decision or create an independent verification record.

Reviewed something and decided it is not a problem? Record it in
[`.oxaudit/policy.json`](configuration.md#suppressing-a-finding) and it stops failing the build —
with a reason, an expiry, and a pull request.
