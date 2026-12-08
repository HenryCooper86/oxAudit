# Durable Git-history evidence

Desktop, server and CLI history scans now use one workflow. The process work
registry owns interactive history work alongside source, dependency, binary and
image scans. A history operation binds its canonical run ID while active;
category cancellation and operation-ID cancellation address that owned work.

History scans save `history` canonical runs and their projections, including
failed and cancelled attempts. Findings contain redacted secret evidence.
Explicit credential validation remains opt-in; raw validation material never
enters the projection, SQLite graph or exported report.

```bash
./src-tauri/target/debug/oxaudit-cli history /path/to/repository \
  --db /tmp/oxaudit-history-evidence/history.sqlite --format json --output /tmp/history.json
./src-tauri/target/debug/oxaudit-cli runs --kind history --db /tmp/oxaudit-history-evidence/history.sqlite --json
./src-tauri/target/debug/oxaudit-cli export --db /tmp/oxaudit-history-evidence/history.sqlite \
  --run RUN_ID --format sarif --output /tmp/history.sarif
```

History also supports direct standards output, such as `history ... --format
sarif`, through the same saved graph. `--db` retains that graph; without it the
CLI uses an in-memory database. Non-completed scans cannot pass the CLI's clean
exit contract. Returned partial evidence is written with exit 3; workflow
errors also exit 3 and leave their failed attempt available in `--db` for reload
and export. Finding-severity gates return exit 1 whenever complete or partial
evidence meets the gate, taking precedence over incomplete-coverage exit 3.

Each inspected UTF-8 blob retains its Git object ID, first enumerated repository
path, byte size and content SHA-256. Finding IDs map to those object IDs. The
canonical artifact location is `git:<object-id>!<historical-path>` and has no
working-tree canonical path. Recreating or editing a file at the same current
path therefore cannot change a saved report's identity. Relative finding paths
remain compatible with existing fingerprints and file baselines, but are
historical locations rather than evidence about today's file.

The receipt saves before/after HEAD and ref object identities. A ref change
marks coverage incomplete; failure to inspect final context records unknown
change state and incomplete coverage. No introduced-commit claim is computed.
The scan covers unique blobs reachable from refs, excludes dangling objects,
and takes each path from a NUL-delimited `git log --raw` listing, so a name is
carried exactly; a ref made straight onto a tree is read through
`ls-tree -z`, and a ref made straight onto a blob is named by its ref, so
those blobs are covered too. It filters text blobs above the
size limit (1 MiB unless `history --max-file-size` raises it, 256 MiB at most)
after probing the first 8 KiB of each to tell whether it is binary; each
probed object is still read to its end to keep the batch stream aligned, and
probing stops at 64 MiB, with what is left unprobed counting as text, the
conservative side. It skips non-UTF-8 content at any size and blobs whose
names are not plain UTF-8 text. Oversized text blobs and
such names are counted in `blobsSkipped`, explained by `limitNote`, and make
the run incomplete; the exact oversized count is recorded as
`filteredOversizedBlobCount`. Binary blobs, oversized ones included, are
skipped without implying incomplete coverage.
Other limits remain 100,000 distinct blobs, 256 MiB accepted text, 10,000
findings, 64 MiB of Git output held in memory at once (the path listing is
streamed and stops at the blob budget) and 120 seconds of Git work.

The Git producer queue holds at most 32 MiB of blobs beyond the one being
scanned, or one blob up to the raised limit when that limit is larger: 32
slots at the default 1 MiB limit, one slot at the 256 MiB maximum. Cancellation
polls both the blob consumer and Git process wait, releases a blocked queue
sender, kills and reaps Git, and joins pipe-reader/writer threads before the
blocking task returns. The queue bound is only one part of memory use:
candidate metadata, accumulated redacted findings, Git's own memory and
stored graph work are additional bounded populations.

The immutable projection supplies observations; canonical run state is
authoritative when it is reloaded. A projection-save or terminal-save failure
must retain a failed attempt and cannot publish completion. Real SQLite tests
cover save/reload, historical SARIF locations, absent raw credential material,
failed/cancelled attempts, projection and terminal save failures, adapter work
ownership and early run-ID binding. Real Git tests exercise deleted secrets,
revision deduplication, queue backpressure, cancellation and resource coverage.
