//! `scan --staged` and the pre-commit hook that runs it.
//!
//! Normal scans deliberately never look inside the git index; this mode does
//! nothing else. A commit is the cheapest place to stop a credential leak —
//! after a push the response is rotation and history purge — so the hook
//! installed by `oxaudit hook install` runs `oxaudit-cli scan --staged
//! --quiet` and blocks the commit when a staged blob contains a secret. Three
//! consequences shape the code below:
//!
//! - It must never block on an empty stage or a directory that is not a
//!   repository: both exit 0 with a note on stderr.
//! - It may only pass a stage it evaluated. Anything that leaves part of the
//!   stage unread — a budget reached, an object the database no longer
//!   holds, a path it cannot name — exits 3 instead of 0; a scan stopped by
//!   a budget still prints its partial report and says so on stderr, even
//!   under `--quiet`.
//! - It runs in memory and stores nothing, so the standards formats that need
//!   a stored run are refused up front.
//!
//! Git access mirrors the history scanner exactly: the hardened command from
//! `git_context`, NUL-delimited `ls-files --stage` for enumeration, and
//! `git cat-file --batch` with a bounded queue for blob content. Nothing here
//! touches the working tree or writes to the index. (The hooks our own git
//! invocations neutralize via `hardened_git_command` are unrelated to the
//! hook this module installs — that hook is for the user's git.)

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use super::{
    emit_github_annotations, failure, gate, render_scan_text_with_status, render_summary_markdown,
    severity_rank, usage, write_output, write_step_summary, CliError, CliResult, FailOn,
    HookCommand, OutputFormat, ScanArgs, EXIT_FAILURE, EXIT_OK,
};
use crate::git_context::{hardened_git_command, DiscoveryError};
use crate::models::{Finding, ScanSummary};

/// Per-blob cap unless `--max-file-size` says otherwise; the same limit the
/// history scanner applies and the working tree's default --max-file-size.
const MAX_BLOB_BYTES: u64 = 1024 * 1024;
/// Total staged bytes scanned before stopping early. A single commit should
/// sit far below this; the budget guards the hook against a pathological
/// stage (for example a generated tree staged by accident).
const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Findings kept before the scan stops early.
const MAX_FINDINGS: usize = 10_000;
/// Staged entries considered; mirrors the path budget of context inspection.
const MAX_ENTRIES: usize = 100_000;
/// `ls-files --stage` output cap. A partial listing cannot be distinguished
/// from a complete one, so past this the scan fails rather than truncates.
const MAX_LIST_BYTES: u64 = 64 * 1024 * 1024;
/// Wall clock for the whole staged scan.
const TIMEOUT: Duration = Duration::from_secs(60);

const UNAVAILABLE: &str = "Git index unavailable: enumeration or blob read failed.";

/// The budgets a staged scan runs within. A run always starts from the
/// defaults and only the per-blob cap moves, for an explicit
/// `--max-file-size`. Tests lower the others to reach a budget without
/// staging 64 MiB or waiting a minute.
#[derive(Clone, Copy)]
struct Limits {
    max_blob_bytes: u64,
    max_total_bytes: u64,
    timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_blob_bytes: MAX_BLOB_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            timeout: TIMEOUT,
        }
    }
}

/// What the scan accounted before it stopped: the findings it kept, the
/// coverage behind them and, if a budget ended it, why.
struct StagedScan {
    findings: Vec<Finding>,
    blobs_scanned: usize,
    blobs_skipped: usize,
    total_bytes: u64,
    /// Set when a budget stopped the scan. The findings are then partial
    /// evidence, never a verdict on the stage.
    truncated_note: Option<String>,
    /// Staged blobs over the per-blob cap, by path: read past to keep the
    /// stream aligned, so their content was never evaluated.
    oversized: Vec<String>,
}

// --------------------------------------------------------------------- scan

pub(super) fn run_staged(args: &ScanArgs, quiet: bool) -> CliResult {
    run_staged_within(args, quiet, Limits::default())
}

fn run_staged_within(args: &ScanArgs, quiet: bool, mut limits: Limits) -> CliResult {
    // The standards formats render from the stored canonical run graph, and
    // staged mode stores nothing — refuse up front instead of scanning first.
    if args.format.as_report_format().is_some() || args.format.is_ci_report() {
        return Err(usage(
            "--staged scans the git index in memory; standards formats need a stored run — use --format text or json",
        ));
    }
    if args.db.is_some() {
        return Err(usage(
            "--staged runs in memory and stores nothing; drop --db",
        ));
    }
    if args.no_secrets {
        return Err(usage(
            "--staged scans staged content for secrets; --no-secrets leaves nothing to scan",
        ));
    }
    if args.baseline.is_some() || args.fail_on_new.is_some_and(|gate| gate != FailOn::None) {
        return Err(usage(
            "--staged reports the current stage only; --baseline and --fail-on-new compare working-tree runs",
        ));
    }
    // Only the built-in secret rules run against the index. A pack the user
    // named and the scan silently never applied must be refused instead.
    if !args.rule_pack_files.is_empty()
        || !args.rule_packs.is_empty()
        || args.rule_pack_db.is_some()
    {
        return Err(usage(
            "--staged scans the index with the built-in secret rules only; --rule-pack-file, --rule-pack and --rule-pack-db are not applied to the index yet",
        ));
    }

    let target = args.path.clone().unwrap_or_else(|| PathBuf::from("."));
    let root = match crate::git_context::repo_root(&target) {
        Ok(root) => root,
        // A pre-commit hook must never block because it was invoked
        // outside a checkout.
        Err(DiscoveryError::NotRepository) => {
            eprintln!("oxaudit: not a git repository; nothing staged to scan");
            return Ok(EXIT_OK);
        }
        Err(DiscoveryError::InvalidTarget) => {
            return Err(usage(format!("{} is not a directory", target.display())));
        }
        Err(DiscoveryError::GitUnavailable(reason)) => {
            return Err(failure(format!(
                "cannot resolve the git repository containing {}: {reason}",
                target.display()
            )));
        }
    };

    // The config is read before anything is scanned or written: an invalid
    // one must not leave a report behind.
    let config = super::load_config(&root, args.no_config)?;
    let merged = super::merge_scan(
        args,
        config.as_ref().map(|config| &config.scan),
        FailOn::High,
        true,
    )?;
    let notice = super::config_notice(&merged.from_config);
    if let Some(notice) = &notice {
        eprintln!("{notice}");
    }
    // An explicit flag is honoured. Without one the cap stays where it is:
    // staged mode takes nothing but the gate from the project config, so a
    // config `max_file_size_kb` must not reach the index.
    if args.max_file_size.is_some() {
        limits.max_blob_bytes = merged.max_file_size_kb.saturating_mul(1024);
    }

    let started = Instant::now();
    // Only an explicit `--ignore-dir` reaches the index, like an explicit
    // `--max-file-size` and for the same reason: the project config's scan
    // settings are for the working tree. It leaves out what a working-tree
    // scan leaves out — every directory of that name, at any depth.
    let listing = parse_index(
        &git_output(&root, &["ls-files", "--stage", "-z", "--"])?,
        &args.ignore_dirs,
    )?;
    let entries = listing.blobs;
    if entries.is_empty() {
        // An empty stage is a commit that cannot leak anything. It still
        // gets its report, so `--format json --output` leaves the document
        // a consumer expects.
        eprintln!("oxaudit: no staged files; nothing to scan");
    } else if !quiet {
        eprintln!(
            "Scanning {} staged file(s) in {}",
            entries.len(),
            root.display()
        );
    }

    // Dedup by object id, like the history scanner: the same blob staged at
    // two paths is one object and one set of findings, reported at the first
    // path git listed.
    let by_oid: HashMap<String, String> = entries.into_iter().collect();
    let mut scanned = scan_blobs(&root, &by_oid, &limits, started + limits.timeout)?;
    // An excluded blob was not read, so it is counted with the other skips.
    // Unlike a budget stop it is no coverage warning: the caller asked for
    // the exclusion, and it does not change the verdict.
    scanned.blobs_skipped += listing.ignored_blobs;

    let elapsed = started.elapsed();
    if !quiet && !by_oid.is_empty() {
        eprintln!(
            "Scanned {} staged blob(s) ({} skipped) in {} ms",
            scanned.blobs_scanned,
            scanned.blobs_skipped,
            elapsed.as_millis()
        );
    }

    let summary = staged_summary(&root, &scanned, elapsed, limits.max_blob_bytes);
    // Printed under --quiet as well: progress is optional, an incomplete
    // scan is not.
    for warning in &summary.coverage_warnings {
        eprintln!("oxaudit: {warning}");
    }
    let rendered = match args.format {
        OutputFormat::Text => render_scan_text_with_status(
            &summary,
            &scanned.findings,
            scanned.truncated_note.is_some() || !scanned.oversized.is_empty(),
            args.show_dismissed,
        ),
        OutputFormat::Json => oxaudit_parsers::stable_json::to_vec_pretty(&serde_json::json!({
            "summary": summary,
            "findings": scanned.findings,
        }))
        .map_err(|error| failure(error.to_string()))?,
        // Refused at the top of the function; unreachable by construction.
        other => return Err(usage(format!("--staged cannot render {other:?}"))),
    };
    write_output(args.output.as_deref(), &rendered)?;

    emit_github_annotations(&scanned.findings, &root);
    let mut step_summary = render_summary_markdown(&summary, &scanned.findings);
    for warning in &summary.coverage_warnings {
        step_summary.push_str(&format!("\n{warning}\n"));
    }
    if let Some(notice) = &notice {
        step_summary.push_str(&format!("\n{notice}\n"));
    }
    write_step_summary(&step_summary, quiet);

    // Secrets fire at high severity, so a staged scan gates on high unless
    // the caller (or the repository's config) deliberately asked otherwise.
    let gated = gate(
        scanned
            .findings
            .iter()
            .map(|finding| severity_rank(&finding.severity)),
        merged.fail_on,
        quiet,
    );
    // A scan that stopped early, or that read past a blob over the cap, is
    // no verdict on the stage whatever it kept: exit 3 outranks the clean
    // and the findings exits alike.
    Ok(
        if scanned.truncated_note.is_some() || !scanned.oversized.is_empty() {
            EXIT_FAILURE
        } else {
            gated
        },
    )
}

/// The sentence that says a staged scan did not evaluate the whole stage. It
/// goes into the report's coverage warnings, the job summary and stderr.
fn incomplete(note: &str) -> String {
    format!("Staged scan stopped early: {note}. Findings are partial; the rest of the stage was not evaluated.")
}

/// Read every staged blob through one `cat-file --batch` and scan it for
/// secrets, stopping at the first budget reached. What was collected by then
/// is kept and reported as partial; a read the consumer cannot account for
/// fails the scan instead.
fn scan_blobs(
    root: &Path,
    by_oid: &HashMap<String, String>,
    limits: &Limits,
    deadline: Instant,
) -> Result<StagedScan, CliError> {
    let mut scan = StagedScan {
        findings: Vec::new(),
        blobs_scanned: 0,
        blobs_skipped: 0,
        total_bytes: 0,
        truncated_note: None,
        oversized: Vec::new(),
    };
    if by_oid.is_empty() {
        return Ok(scan);
    }
    let mut batch = spawn_batch_reader(root, by_oid, limits.max_blob_bytes)?;
    loop {
        // Nothing is evaluated once the wall clock has run out, not even a
        // blob that is already queued.
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        if remaining.is_zero() {
            scan.truncated_note
                .get_or_insert_with(|| "time budget reached".to_owned());
            break;
        }
        let blob = match batch
            .receiver
            .as_ref()
            .expect("staged receiver exists")
            .recv_timeout(remaining.min(Duration::from_millis(25)))
        {
            Ok(Ok(blob)) if blob.oversized => {
                // Drained, not read: the stage holds content nobody
                // evaluated, which the summary names rather than passes.
                scan.blobs_skipped += 1;
                scan.oversized.push(blob.path);
                continue;
            }
            Ok(Ok(blob)) => blob,
            Ok(Err(error)) => return Err(failure(error)),
            // The deadline is rechecked at the top of the loop.
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        let text = match String::from_utf8(blob.bytes) {
            Ok(text) => text,
            Err(_) => {
                // Binary staged content carries no scannable secrets.
                scan.blobs_skipped += 1;
                continue;
            }
        };
        let byte_count = text.len() as u64;
        if scan
            .total_bytes
            .checked_add(byte_count)
            .is_none_or(|bytes| bytes > limits.max_total_bytes)
        {
            scan.truncated_note
                .get_or_insert_with(|| "total scanned-bytes budget reached".to_owned());
            break;
        }
        scan.total_bytes += byte_count;
        match crate::scanners::scan_text_for_secrets_with_raw(
            &text,
            &blob.path,
            MAX_FINDINGS.saturating_sub(scan.findings.len()),
            false,
        ) {
            Some((mut found, _)) => {
                scan.blobs_scanned += 1;
                scan.findings.append(&mut found);
                if scan.findings.len() >= MAX_FINDINGS {
                    scan.truncated_note
                        .get_or_insert_with(|| format!("finding budget of {MAX_FINDINGS} reached"));
                    break;
                }
            }
            // A single blob overflowing the per-content limit mirrors the
            // working tree's per-file limit; keep earlier findings and say so.
            None => {
                scan.blobs_skipped += 1;
                scan.truncated_note.get_or_insert_with(|| {
                    "staged finding allowance exceeded; earlier evidence retained".into()
                });
                break;
            }
        }
    }
    if scan.truncated_note.is_none() {
        let status = batch.child.wait().map_err(|_| failure(UNAVAILABLE))?;
        if !status.success() {
            return Err(failure(UNAVAILABLE));
        }
    }

    Ok(scan)
}

fn staged_summary(
    root: &Path,
    scan: &StagedScan,
    elapsed: Duration,
    max_blob_bytes: u64,
) -> ScanSummary {
    let mut summary = ScanSummary {
        coverage_warnings: scan
            .truncated_note
            .iter()
            .map(|note| incomplete(note))
            .chain(oversized_warning(scan, max_blob_bytes))
            .collect(),
        git_context: None,
        path: root.to_string_lossy().into_owned(),
        files_scanned: scan.blobs_scanned,
        files_skipped: scan.blobs_skipped,
        bytes_scanned: scan.total_bytes,
        duration_ms: elapsed.as_millis() as u64,
        secrets_found: scan.findings.len(),
        vulnerabilities_found: 0,
        total_findings: scan.findings.len(),
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        rules_fired: BTreeMap::new(),
    };
    for finding in &scan.findings {
        match finding.severity.as_str() {
            "critical" => summary.critical += 1,
            "high" => summary.high += 1,
            "medium" => summary.medium += 1,
            "low" => summary.low += 1,
            _ => summary.info += 1,
        }
        *summary
            .rules_fired
            .entry(finding.rule_id.clone())
            .or_default() += 1;
    }
    summary
}

/// The sentence that says which staged blobs were read past, and what raises
/// the cap they exceeded.
fn oversized_warning(scan: &StagedScan, max_blob_bytes: u64) -> Option<String> {
    if scan.oversized.is_empty() {
        return None;
    }
    Some(format!(
        "{} staged blob(s) over the {} KB limit were not evaluated: {}. Raise the limit with --max-file-size to evaluate them.",
        scan.oversized.len(),
        max_blob_bytes / 1024,
        scan.oversized.join(", ")
    ))
}

// -------------------------------------------------------------- git plumbing

/// Run a read-only git plumbing command with the hardened environment,
/// draining stdout concurrently so pipe capacity cannot deadlock the child.
fn git_output(root: &Path, args: &[&str]) -> Result<Vec<u8>, CliError> {
    let mut command = hardened_git_command(root);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| failure(UNAVAILABLE))?;
    let stdout = child.stdout.take().ok_or_else(|| failure(UNAVAILABLE))?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_LIST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let status = child.wait().map_err(|_| failure(UNAVAILABLE))?;
    let bytes = reader
        .join()
        .map_err(|_| failure(UNAVAILABLE))?
        .map_err(|_| failure(UNAVAILABLE))?;
    if !status.success() || bytes.len() as u64 > MAX_LIST_BYTES {
        return Err(failure(UNAVAILABLE));
    }
    Ok(bytes)
}

/// What `ls-files --stage -z` names: the blobs a commit would record, each
/// once, and how many of them sit under an ignored directory.
#[derive(Debug)]
struct IndexListing {
    blobs: Vec<(String, String)>,
    ignored_blobs: usize,
}

/// Parse `ls-files --stage -z` into (oid, path) pairs. Only stage-0 regular
/// files are commit candidates: conflict stages, gitlinks (submodule
/// commits), and symlinks are skipped; deletions never appear in the index.
/// A path under a directory `ignored` names is left out the way a
/// working-tree scan leaves it out, before the blob is deduplicated: the same
/// blob staged elsewhere too is scanned, at its other path.
fn parse_index(bytes: &[u8], ignored: &[String]) -> Result<IndexListing, CliError> {
    if !bytes.is_empty() && bytes.last() != Some(&0) {
        return Err(failure(UNAVAILABLE));
    }
    let mut listing = IndexListing {
        blobs: Vec::new(),
        ignored_blobs: 0,
    };
    let mut seen = HashSet::new();
    let mut ignored_oids = HashSet::new();
    let mut non_utf8 = 0usize;
    for record in bytes.split(|b| *b == 0).filter(|r| !r.is_empty()) {
        // The header is ASCII and ends at the first tab; the path after it
        // is raw bytes, which need not be UTF-8.
        let Some(tab) = record.iter().position(|&byte| byte == b'\t') else {
            return Err(failure(UNAVAILABLE));
        };
        let Ok(header) = std::str::from_utf8(&record[..tab]) else {
            return Err(failure(UNAVAILABLE));
        };
        let fields: Vec<_> = header.split(' ').collect();
        if fields.len() != 3 {
            return Err(failure(UNAVAILABLE));
        }
        if fields[2] != "0" || !matches!(fields[0], "100644" | "100755") {
            continue;
        }
        let oid = fields[1];
        if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(failure(UNAVAILABLE));
        }
        let path = match std::str::from_utf8(&record[tab + 1..]) {
            Ok(path) => path,
            // A staged path that is not UTF-8 can be neither scanned nor
            // reported by name. Dropping it would pass a commit holding
            // content nobody read, so it is counted and fails the listing.
            Err(_) => {
                non_utf8 += 1;
                continue;
            }
        };
        if crate::fs_utils::under_ignored_directory(Path::new(path), ignored) {
            ignored_oids.insert(oid.to_owned());
            continue;
        }
        if seen.insert(oid.to_owned()) {
            listing.blobs.push((oid.to_owned(), path.to_owned()));
        }
        if listing.blobs.len() >= MAX_ENTRIES {
            return Err(failure(format!(
                "staged entry budget of {MAX_ENTRIES} reached; commit in smaller pieces"
            )));
        }
    }
    if non_utf8 > 0 {
        return Err(failure(format!(
            "{non_utf8} staged path(s) are not valid UTF-8 and were not evaluated"
        )));
    }
    // A blob that is also staged outside the ignored directories is scanned,
    // so it is not one of the skipped.
    listing.ignored_blobs = ignored_oids
        .iter()
        .filter(|oid| !seen.contains(*oid))
        .count();
    Ok(listing)
}

/// One staged blob from `cat-file --batch`, with its repository-relative
/// path. A blob over the per-blob cap arrives without content when its first
/// bytes are text: the one skip the consumer can account for, by name. A
/// large binary arrives as the ordinary binary skip, with only its first bytes.
struct StagedBlob {
    path: String,
    bytes: Vec<u8>,
    oversized: bool,
}

/// Spawn `git cat-file --batch` with a writer thread feeding every staged oid
/// and a reader thread parsing the response stream into whole blobs — the
/// same backpressure discipline as the history scanner: a bounded queue of
/// two blobs, a reader that enforces the protocol so the stream can never
/// desynchronize, and a `Drop` that kills the child and joins both threads.
struct BatchReader {
    child: Child,
    receiver: Option<Receiver<Result<StagedBlob, String>>>,
    writer: Option<std::thread::JoinHandle<()>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Drop for BatchReader {
    fn drop(&mut self) {
        // Release a producer blocked by the bounded queue before joining it.
        self.receiver.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
    }
}

fn spawn_batch_reader(
    root: &Path,
    by_oid: &HashMap<String, String>,
    max_blob_bytes: u64,
) -> Result<BatchReader, CliError> {
    let mut command = hardened_git_command(root);
    command
        .arg("cat-file")
        .args(["--batch", "--buffer"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| failure(UNAVAILABLE))?;
    let stdin = child.stdin.take().ok_or_else(|| failure(UNAVAILABLE))?;
    let stdout = child.stdout.take().ok_or_else(|| failure(UNAVAILABLE))?;

    let mut oids: Vec<String> = by_oid.keys().cloned().collect();
    oids.sort_unstable();
    let writer = std::thread::spawn(move || {
        let mut stdin = stdin;
        for oid in &oids {
            if writeln!(stdin, "{oid}").is_err() {
                break;
            }
        }
        // Close stdin so cat-file exits after the last response instead of
        // waiting for more requests.
    });
    let paths: HashMap<String, String> = by_oid.clone();
    // At most two queued blobs, each within the per-blob cap, plus the
    // reader/consumer's current blob.
    let (sender, receiver) = mpsc::sync_channel::<Result<StagedBlob, String>>(2);
    let reader = std::thread::spawn(move || {
        read_batch(BufReader::new(stdout), &paths, max_blob_bytes, &sender)
    });

    Ok(BatchReader {
        child,
        receiver: Some(receiver),
        writer: Some(writer),
        reader: Some(reader),
    })
}

/// Parse a `cat-file --batch` response stream into whole blobs, in request
/// order. An object over the per-blob cap is handed on without its content
/// when text: the one skip the consumer can account for, by name. A binary
/// one is the ordinary binary skip, read at no size.
/// Everything else — an object the database no longer holds, a malformed
/// header, an object that is not a blob — is an error: the index then names
/// content nobody evaluated.
fn read_batch(
    mut stdout: impl BufRead,
    paths: &HashMap<String, String>,
    max_blob_bytes: u64,
    sender: &mpsc::SyncSender<Result<StagedBlob, String>>,
) {
    loop {
        let mut header = String::new();
        match stdout.read_line(&mut header) {
            Ok(0) => break,
            Err(_) => {
                let _ = sender.send(Err("Git index blob stream could not be read".into()));
                break;
            }
            Ok(_) => {}
        }
        let header = header.trim_end();
        let Some((oid, rest)) = header.split_once(' ') else {
            let _ = sender.send(Err("Malformed Git index blob header".into()));
            break;
        };
        let Some((kind, size_text)) = rest.split_once(' ') else {
            // `<oid> missing` has no body: the index names an object the
            // database does not hold.
            let _ = sender.send(Err(if rest == "missing" {
                "Git index blob is missing from the object database".into()
            } else {
                "Malformed Git index blob header".into()
            }));
            break;
        };
        let Ok(size) = size_text.parse::<u64>() else {
            let _ = sender.send(Err("Malformed Git index blob size".into()));
            break;
        };
        if kind != "blob" {
            let _ = sender.send(Err("Git index object is not a blob".into()));
            break;
        }
        if size > max_blob_bytes {
            // The first bytes decide: binary content is read at no size and
            // is the ordinary binary skip, while large text was left
            // unevaluated and must be named. The rest of the body plus the
            // unconditional trailing LF is drained, so the stream stays
            // aligned on the next header.
            let mut probe = [0u8; 8192];
            let want = size.min(probe.len() as u64) as usize;
            let aligned = stdout.read_exact(&mut probe[..want]).is_ok()
                && size
                    .checked_sub(want as u64)
                    .and_then(|rest| rest.checked_add(1))
                    .is_some_and(|rest| drain(&mut stdout, rest));
            if !aligned {
                let _ = sender.send(Err("Incomplete Git index object body".into()));
                break;
            }
            let oversized = crate::fs_utils::is_text_head(&probe[..want]);
            if let Some(path) = paths.get(oid) {
                if sender
                    .send(Ok(StagedBlob {
                        path: path.clone(),
                        bytes: if oversized {
                            Vec::new()
                        } else {
                            probe[..want].to_vec()
                        },
                        oversized,
                    }))
                    .is_err()
                {
                    break;
                }
            }
            continue;
        }
        let mut bytes = vec![0u8; size as usize];
        if stdout.read_exact(&mut bytes).is_err() {
            let _ = sender.send(Err("Incomplete Git index blob body".into()));
            break;
        }
        if !drain(&mut stdout, 1) {
            let _ = sender.send(Err("Incomplete Git index blob terminator".into()));
            break;
        }
        if let Some(path) = paths.get(oid) {
            if sender
                .send(Ok(StagedBlob {
                    path: path.clone(),
                    bytes,
                    oversized: false,
                }))
                .is_err()
            {
                break;
            }
        }
    }
}

/// Read and discard exactly `size` bytes so the stream stays aligned on the
/// next object header.
fn drain(reader: &mut impl BufRead, size: u64) -> bool {
    let mut remaining = size;
    let mut scratch = [0u8; 8192];
    while remaining > 0 {
        let want = remaining.min(scratch.len() as u64) as usize;
        match reader.read(&mut scratch[..want]) {
            Ok(0) | Err(_) => return false,
            Ok(n) => remaining -= n as u64,
        }
    }
    true
}

// ------------------------------------------------------------------ the hook

const HOOK_BEGIN: &str = "# >>> oxaudit secrets scan >>>";
const HOOK_END: &str = "# <<< oxaudit secrets scan <<<";
const HOOK_COMMAND: &str = "oxaudit-cli scan --staged --quiet";
const SHEBANG: &str = "#!/bin/sh";

pub(super) fn run_hook(command: &HookCommand) -> CliResult {
    let cwd = std::env::current_dir().map_err(|error| failure(error.to_string()))?;
    run_hook_in(command, &cwd)
}

fn run_hook_in(command: &HookCommand, cwd: &Path) -> CliResult {
    // Unlike the scan, `hook` has nothing to do outside a checkout, so every
    // discovery failure refuses it — each saying which of the three was
    // missing.
    let root = crate::git_context::repo_root(cwd).map_err(|error| match error {
        DiscoveryError::NotRepository => failure(
            "`oxaudit hook` must run inside a git repository; no checkout found from the current directory",
        ),
        DiscoveryError::InvalidTarget => failure(format!(
            "`oxaudit hook` must run inside a git repository; the current directory {} is no longer usable",
            cwd.display()
        )),
        DiscoveryError::GitUnavailable(reason) => failure(format!(
            "`oxaudit hook` must run inside a git repository; cannot resolve the one containing the current directory: {reason}"
        )),
    })?;
    match command {
        HookCommand::Install => {
            let hooks_path = configured_hooks_path(&root, || user_hooks_path(&root));
            let path = install_hook_with(&root, hooks_path.as_deref())?;
            println!("Installed `{HOOK_COMMAND}` in {}", path.display());
        }
        HookCommand::Uninstall => {
            if uninstall_hook(&root)? {
                println!("Removed the oxaudit block from the pre-commit hook.");
            } else {
                println!("No oxaudit block in the pre-commit hook; nothing to remove.");
            }
        }
        HookCommand::Status => {
            let hooks_path = configured_hooks_path(&root, || user_hooks_path(&root));
            println!("{}", describe_hook_status(&root, hooks_path.as_deref())?);
        }
    }
    Ok(EXIT_OK)
}

fn managed_block() -> String {
    format!(
        "{HOOK_BEGIN}\n# Managed by `oxaudit hook install`; edit outside the markers.\n{HOOK_COMMAND} || exit $?\n{HOOK_END}\n"
    )
}

/// The pre-commit hook path: the common git dir's hooks/pre-commit. Resolved
/// through git so linked worktrees land in the shared hooks directory. The
/// installer never writes into a configured core.hooksPath directory, which
/// a hook manager owns; it refuses instead (see `configured_hooks_path`).
fn hook_path(root: &Path) -> Result<PathBuf, CliError> {
    let bytes = git_output(root, &["rev-parse", "--git-common-dir"])?;
    let text = String::from_utf8(bytes).map_err(|_| failure(UNAVAILABLE))?;
    let text = text.trim();
    if text.is_empty() || text.starts_with('-') {
        return Err(failure(UNAVAILABLE));
    }
    let git_dir = PathBuf::from(text);
    let git_dir = if git_dir.is_absolute() {
        git_dir
    } else {
        root.join(git_dir)
    };
    Ok(git_dir.join("hooks").join("pre-commit"))
}

/// Byte span of the managed block, extended to whole lines. None when the
/// markers are absent or out of order.
fn managed_block_span(content: &str) -> Option<(usize, usize)> {
    let begin = content.find(HOOK_BEGIN)?;
    let end = content[begin..].find(HOOK_END)? + begin + HOOK_END.len();
    let start = content[..begin].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let stop = content[end..]
        .find('\n')
        .map(|i| end + i + 1)
        .unwrap_or(content.len());
    Some((start, stop))
}

/// The `core.hooksPath` git would use for this repository: the repository's
/// own setting, else `global` (the user's global setting in production).
///
/// When it is set, git runs hooks from that directory and never from
/// `.git/hooks`, so a block installed there would never run. Hook managers
/// such as husky set it.
fn configured_hooks_path(root: &Path, user: impl FnOnce() -> Option<String>) -> Option<String> {
    // Git's own answer with the user's environment first (injected, so tests
    // do not depend on the machine): it ranks `git -c`/GIT_CONFIG_* values
    // above local, worktree, global and system config. When that lookup
    // cannot answer, the repository's own scopes, read with hardened git.
    // Each follows `include` files.
    let scope = |flag: &str| {
        git_output(
            root,
            &["config", flag, "--includes", "--get", "core.hooksPath"],
        )
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
    };
    user()
        .or_else(|| scope("--worktree"))
        .or_else(|| scope("--local"))
        .filter(|hooks_path| !names_standard_hooks_dir(root, hooks_path))
}

/// Whether a configured hooks path is the standard hooks directory itself,
/// where the installer writes anyway. Relative paths resolve from the
/// worktree root, as git resolves them; `~/` from the home directory.
fn names_standard_hooks_dir(root: &Path, hooks_path: &str) -> bool {
    let configured = match hooks_path.strip_prefix("~/") {
        Some(rest) => match std::env::var_os("HOME") {
            Some(home) => PathBuf::from(home).join(rest),
            None => return false,
        },
        None => root.join(hooks_path),
    };
    let Some(standard) = hook_path(root)
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
    else {
        return false;
    };
    match (configured.canonicalize(), standard.canonicalize()) {
        (Ok(configured), Ok(standard)) => configured == standard,
        _ => false,
    }
}

/// The `core.hooksPath` git itself would use in this repository with the
/// user's own environment — `git -c`/GIT_CONFIG_* values, then worktree,
/// local, global and system config. A read-only `git config` query, since
/// the hardened git command deliberately hides the user's environment. An
/// inherited GIT_DIR or GIT_WORK_TREE (set when run from inside a hook) is
/// dropped so the query reads this repository, not that one.
fn user_hooks_path(root: &Path) -> Option<String> {
    user_hooks_path_with(root, &[])
}

fn user_hooks_path_with(root: &Path, envs: &[(&str, &str)]) -> Option<String> {
    let output = std::process::Command::new("git")
        .args(["config", "--includes", "--get", "core.hooksPath"])
        .current_dir(root)
        .envs(envs.iter().copied())
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn describe_hook_status(root: &Path, hooks_path: Option<&str>) -> Result<String, CliError> {
    let (path, installed) = hook_status(root)?;
    Ok(match hooks_path {
        Some(hooks_path) => format!(
            "Not active: core.hooksPath is {hooks_path}; git does not run {}{}",
            path.display(),
            if installed {
                " (it holds an oxaudit block that will not run)"
            } else {
                ""
            }
        ),
        None if installed => format!("Installed: {} runs `{HOOK_COMMAND}`", path.display()),
        None => format!("Not installed: no oxaudit block in {}", path.display()),
    })
}

/// Insert the managed block directly after the hook's shebang line (or at
/// the top when there is none), so it runs before the user's own hook, which
/// may end in `exec`.
fn with_block_first(content: &str, block: &str) -> String {
    // The block goes after the shebang and after the hook's environment
    // setup (comments, blank lines, `export`, plain assignments and `set`),
    // so a `PATH` the user sets is in place when `oxaudit-cli` runs — and
    // before the first command, so a hook that ends in `exec` cannot skip
    // it. A sourced file is a command: it can `exit` or `exec`.
    fn is_setup(line: &str) -> bool {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return true;
        }
        // A continued line, an open quote or a chained command is not plain
        // setup, whatever it starts with.
        if line.ends_with('\\') || line.contains([';', '&', '|']) || !quotes_close(line) {
            return false;
        }
        if line.starts_with("export ") || line.starts_with("set -") || line.starts_with("set +") {
            return true;
        }
        // `NAME=value` with nothing after it: an assignment, not a command.
        match line.split_once('=') {
            Some((name, value)) => {
                !name.is_empty()
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                    && !name.starts_with(|c: char| c.is_ascii_digit())
                    && !value.contains(char::is_whitespace)
            }
            None => false,
        }
    }
    fn quotes_close(line: &str) -> bool {
        let (mut single, mut double, mut escaped) = (false, false, false);
        for c in line.chars() {
            match c {
                _ if escaped => escaped = false,
                '\\' if !single => escaped = true,
                '\'' if !double => single = !single,
                '"' if !single => double = !double,
                _ => {}
            }
        }
        !single && !double
    }
    let mut split = 0;
    let mut first_line = true;
    for line in content.split_inclusive('\n') {
        let shebang = first_line && line.starts_with("#!");
        first_line = false;
        if !shebang && !is_setup(line) {
            break;
        }
        split += line.len();
    }
    let (head, rest) = content.split_at(split);
    let mut out = String::with_capacity(content.len() + block.len() + 1);
    out.push_str(head);
    if !head.is_empty() && !head.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(block);
    out.push_str(rest);
    out
}

fn install_hook_with(root: &Path, hooks_path: Option<&str>) -> Result<PathBuf, CliError> {
    let path = hook_path(root)?;
    if let Some(hooks_path) = hooks_path {
        return Err(failure(format!(
            "core.hooksPath is set to {hooks_path}, so git runs hooks from there and never \
             from {}. Add `{HOOK_COMMAND}` to the pre-commit hook in {hooks_path} instead \
             (for husky: .husky/pre-commit).",
            path.display()
        )));
    }
    let existing = match std::fs::read_to_string(&path) {
        Ok(content) => Some(content),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(failure(format!("cannot read {}: {error}", path.display())));
        }
    };
    let block = managed_block();
    let content = match existing {
        // Refresh: take the old block out wherever it sits (earlier releases
        // appended it after the user's hook) and put it back first.
        Some(content) if content.contains(HOOK_BEGIN) => {
            let (start, stop) = managed_block_span(&content).ok_or_else(|| {
                failure(format!(
                    "the oxaudit markers in {} are malformed; edit the hook by hand",
                    path.display()
                ))
            })?;
            let mut rest = String::with_capacity(content.len());
            rest.push_str(&content[..start]);
            rest.push_str(&content[stop..]);
            // The old append left one blank separator line behind it.
            if stop == content.len() && rest.ends_with("\n\n") {
                rest.pop();
            }
            with_block_first(&rest, &block)
        }
        // An empty hook file gets the full skeleton, like an absent one.
        Some(content) if content.trim().is_empty() => format!("{SHEBANG}\n{block}"),
        // An existing hook is the user's: our block goes first, theirs after.
        Some(content) => with_block_first(&content, &block),
        None => format!("{SHEBANG}\n{block}"),
    };
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|error| failure(format!("cannot create {}: {error}", parent.display())))?;
    }
    std::fs::write(&path, content)
        .map_err(|error| failure(format!("cannot write {}: {error}", path.display())))?;
    make_executable(&path)?;
    Ok(path)
}

/// Remove only the managed block; delete the hook file when nothing but the
/// shebang remains. Returns whether a managed block was present.
fn uninstall_hook(root: &Path) -> Result<bool, CliError> {
    let path = hook_path(root)?;
    let content = match std::fs::read_to_string(&path) {
        Ok(content) => content,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(failure(format!("cannot read {}: {error}", path.display())));
        }
    };
    let Some((start, stop)) = managed_block_span(&content) else {
        return Ok(false);
    };
    let mut remaining = String::with_capacity(content.len());
    remaining.push_str(&content[..start]);
    remaining.push_str(&content[stop..]);
    let trimmed = remaining.trim();
    if trimmed.is_empty() || trimmed == SHEBANG {
        std::fs::remove_file(&path)
            .map_err(|error| failure(format!("cannot remove {}: {error}", path.display())))?;
    } else {
        std::fs::write(&path, remaining)
            .map_err(|error| failure(format!("cannot write {}: {error}", path.display())))?;
    }
    Ok(true)
}

fn hook_status(root: &Path) -> Result<(PathBuf, bool), CliError> {
    let path = hook_path(root)?;
    let installed = match std::fs::read_to_string(&path) {
        Ok(content) => managed_block_span(&content).is_some(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            return Err(failure(format!("cannot read {}: {error}", path.display())));
        }
    };
    Ok((path, installed))
}

#[cfg(unix)]
fn make_executable(path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).map_err(|error| {
        failure(format!(
            "cannot make {} executable: {error}",
            path.display()
        ))
    })
}

#[cfg(not(unix))]
fn make_executable(_path: &Path) -> Result<(), CliError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn repository() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| crate::git_context::tests::git(root.path(), args);
        git(&["init", "-b", "main"]);
        git(&["config", "user.email", "staged@example.invalid"]);
        git(&["config", "user.name", "Staged fixture"]);
        root
    }

    /// Stage `content` under `name`, as a commit would record it.
    fn stage(root: &Path, name: &str, content: &str) {
        std::fs::write(root.join(name), content).unwrap();
        crate::git_context::tests::git(root, &["add", "--", name]);
    }

    /// `oxaudit scan <root> --staged --quiet <extra>` run in-process — the
    /// installed hook's invocation.
    fn staged_within(root: &Path, extra: &[&str], limits: Limits) -> CliResult {
        let mut argv = vec![
            "oxaudit",
            "scan",
            root.to_str().unwrap(),
            "--staged",
            "--quiet",
        ];
        argv.extend_from_slice(extra);
        let cli = super::super::Cli::try_parse_from(argv).expect("staged flags parse");
        let super::super::Command::Scan(args) = &cli.command else {
            panic!("scan command expected");
        };
        run_staged_within(args, true, limits)
    }

    fn staged(root: &Path, extra: &[&str]) -> CliResult {
        staged_within(root, extra, Limits::default())
    }

    /// Run the scan with `--format json --output <report>` and parse the
    /// document it wrote.
    fn staged_report(
        root: &Path,
        report: &Path,
        extra: &[&str],
        limits: Limits,
    ) -> (i32, serde_json::Value) {
        let mut flags = vec!["--format", "json", "--output", report.to_str().unwrap()];
        flags.extend_from_slice(extra);
        let code = staged_within(root, &flags, limits).unwrap();
        let document = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();
        (code, document)
    }

    /// The report's coverage warnings; an empty list is left out of the
    /// document.
    fn coverage_warnings(document: &serde_json::Value) -> Vec<String> {
        document["summary"]["coverageWarnings"]
            .as_array()
            .map(|warnings| {
                warnings
                    .iter()
                    .map(|warning| warning.as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn a_staged_secret_is_found_and_gates_high_by_default() {
        let root = repository();
        let git = |args: &[&str]| crate::git_context::tests::git(root.path(), args);
        std::fs::write(
            root.path().join(".env"),
            "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n",
        )
        .unwrap();
        git(&["add", ".env"]);
        let report = root.path().join("staged.json");
        let cli = super::super::Cli::try_parse_from([
            "oxaudit",
            "scan",
            root.path().to_str().unwrap(),
            "--staged",
            "--format",
            "json",
            "--output",
            report.to_str().unwrap(),
        ])
        .expect("staged flags parse");
        let super::super::Command::Scan(args) = &cli.command else {
            panic!("scan command expected");
        };
        assert_eq!(
            super::super::run_scan(args, true).unwrap(),
            super::super::EXIT_FINDINGS
        );
        let json: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
        let findings = json["findings"].as_array().unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0]["filePath"], ".env");
        assert_eq!(findings[0]["line"], 1);
        assert_eq!(json["summary"]["totalFindings"], 1);
        assert_eq!(json["summary"]["high"], 1);
        // The staged content, not a report, may hold the credential.
        assert!(!json.to_string().contains("AKIAZ9X8W7U6T5S4R3Q2"));
    }

    #[test]
    fn staged_scans_take_the_gate_from_config() {
        let root = repository();
        let git = |args: &[&str]| crate::git_context::tests::git(root.path(), args);
        std::fs::write(
            root.path().join(".env"),
            "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n",
        )
        .unwrap();
        git(&["add", ".env"]);
        std::fs::create_dir_all(root.path().join(".oxaudit")).unwrap();
        std::fs::write(
            root.path().join(".oxaudit/config.toml"),
            "version = 1\n[scan]\nfail_on = \"critical\"\n",
        )
        .unwrap();
        let scan = |extra: &[&str]| {
            let mut argv = vec![
                "oxaudit",
                "scan",
                root.path().to_str().unwrap(),
                "--staged",
                "--quiet",
            ];
            argv.extend_from_slice(extra);
            let cli = super::super::Cli::try_parse_from(argv).expect("staged flags parse");
            let super::super::Command::Scan(args) = &cli.command else {
                panic!("scan command expected");
            };
            super::super::run_scan(args, true).unwrap()
        };
        // The high-severity secret no longer reaches the configured gate…
        assert_eq!(scan(&[]), super::super::EXIT_OK);
        // …a flag still wins over the config…
        assert_eq!(scan(&["--fail-on", "high"]), super::super::EXIT_FINDINGS);
        // …and --no-config restores the staged default of high.
        assert_eq!(scan(&["--no-config"]), super::super::EXIT_FINDINGS);
    }

    #[test]
    fn an_empty_stage_and_a_non_repository_pass_quietly() {
        let root = repository();
        let path = root.path().join("staged.json");
        // The empty stage still gets its document: a consumer of the report,
        // or of the file --output names, sees a completed scan of nothing
        // rather than no output at all.
        let (code, document) = staged_report(root.path(), &path, &[], Limits::default());
        assert_eq!(code, EXIT_OK);
        assert_eq!(document["findings"], serde_json::json!([]));
        assert_eq!(document["summary"]["totalFindings"], 0);
        assert_eq!(document["summary"]["filesScanned"], 0);
        assert_eq!(coverage_warnings(&document), Vec::<String>::new());

        let plain = tempfile::tempdir().unwrap();
        assert_eq!(staged(plain.path(), &[]).unwrap(), EXIT_OK);
    }

    #[test]
    fn a_staged_scan_with_an_unusable_target_is_a_usage_error_and_a_checkout_git_refuses_is_a_failure(
    ) {
        let plain = tempfile::tempdir().unwrap();
        let file = plain.path().join("notes.txt");
        std::fs::write(&file, "not a directory").unwrap();
        for target in [plain.path().join("missing"), file] {
            let error = staged(&target, &[])
                .expect_err("no repository can be located from a path that is not a directory");
            assert_eq!(
                error.exit_code,
                super::super::EXIT_USAGE,
                "{}",
                error.message
            );
            assert!(
                error.message.contains("is not a directory"),
                "{}",
                error.message
            );
        }
        // A bare repository is git refusing — "this operation must be run in
        // a work tree" — not git saying there is no repository. The scan must
        // not pass it as if the stage were empty.
        let bare = tempfile::tempdir().unwrap();
        crate::git_context::tests::git(bare.path(), &["init", "--bare"]);
        let error = staged(bare.path(), &[])
            .expect_err("a repository without a work tree has no stage to pass");
        assert_eq!(
            error.exit_code,
            super::super::EXIT_FAILURE,
            "{}",
            error.message
        );
        assert!(
            error.message.contains("must be run in a work tree"),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_staged_object_missing_from_the_database_fails_the_scan() {
        let root = repository();
        stage(
            root.path(),
            ".env",
            "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n",
        );
        // Damage the object database: the index still names the blob, git
        // can no longer serve it.
        let oid = crate::git_context::tests::git(root.path(), &["rev-parse", ":.env"]);
        std::fs::remove_file(
            root.path()
                .join(format!(".git/objects/{}/{}", &oid[..2], &oid[2..])),
        )
        .unwrap();
        let error = staged(root.path(), &[])
            .expect_err("a stage holding an object nobody read is not a pass");
        assert_eq!(
            error.exit_code,
            super::super::EXIT_FAILURE,
            "{}",
            error.message
        );
        assert!(
            error.message.contains("missing from the object database"),
            "{}",
            error.message
        );
    }

    const BLOB: &str = "78cf405fa8c0ac99b055770f6db2ca88c480e88f";

    /// One `cat-file --batch` response: `<oid> <kind> <size>`, the body, and
    /// the terminator.
    fn object(kind: &str, body: &[u8]) -> Vec<u8> {
        let mut stream = format!("{BLOB} {kind} {}\n", body.len()).into_bytes();
        stream.extend_from_slice(body);
        stream.push(b'\n');
        stream
    }

    /// Feed `stream` to the batch reader as `cat-file` would have written it
    /// and collect what it handed the consumer.
    fn read_stream(stream: &[u8], max_blob_bytes: u64) -> Vec<Result<StagedBlob, String>> {
        let paths = HashMap::from([(BLOB.to_owned(), "staged.txt".to_owned())]);
        let (sender, receiver) = mpsc::sync_channel(8);
        read_batch(stream, &paths, max_blob_bytes, &sender);
        drop(sender);
        receiver.try_iter().collect()
    }

    #[test]
    fn a_batch_stream_skips_only_an_oversized_blob_and_stays_aligned() {
        // A blob within the cap, one over it, and another within it: the
        // skip must drain exactly the oversized body and nothing else.
        let mut stream = object("blob", b"first\n");
        stream.extend(object("blob", &[b'x'; 200]));
        stream.extend(object("blob", b"last\n"));
        let read = read_stream(&stream, 100);
        assert_eq!(read.len(), 3);
        let content = |read: &Result<StagedBlob, String>| read.as_ref().unwrap().bytes.clone();
        assert_eq!(content(&read[0]), b"first\n");
        let oversized = read[1].as_ref().unwrap();
        assert!(oversized.oversized, "the oversized object is the one skip");
        assert!(oversized.bytes.is_empty());
        assert_eq!(oversized.path, "staged.txt", "the skip can be named");
        assert_eq!(content(&read[2]), b"last\n");
    }

    #[test]
    fn an_oversized_binary_blob_is_the_ordinary_binary_skip() {
        // Binary from its second byte: read at no size, so it is the ordinary
        // skip. Text whose head is cut inside a multibyte character is not
        // mistaken for binary: it stays the skip the summary names.
        let binary = [0u8, 0x9f, 0x92, 0x96].repeat(50);
        let mut stream = object("blob", &binary);
        stream.extend(object("blob", "€".repeat(4000).as_bytes()));
        let read = read_stream(&stream, 100);
        assert_eq!(read.len(), 2);
        let binary = read[0].as_ref().unwrap();
        assert!(!binary.oversized);
        assert!(
            std::str::from_utf8(&binary.bytes).is_err(),
            "the consumer skips it as binary"
        );
        let text = read[1].as_ref().unwrap();
        assert!(text.oversized);
        assert!(text.bytes.is_empty());
    }

    #[test]
    fn a_batch_stream_fails_on_a_missing_malformed_or_non_blob_object() {
        let mut unreadable = format!("{BLOB} ").into_bytes();
        unreadable.extend_from_slice(b"\xff\n");
        for (stream, expected) in [
            (
                format!("{BLOB} missing\n").into_bytes(),
                "missing from the object database",
            ),
            (
                format!("{BLOB}\n").into_bytes(),
                "Malformed Git index blob header",
            ),
            (
                format!("{BLOB} dangling\n").into_bytes(),
                "Malformed Git index blob header",
            ),
            (
                format!("{BLOB} blob big\n").into_bytes(),
                "Malformed Git index blob size",
            ),
            (object("tree", b"unused"), "is not a blob"),
            (unreadable, "could not be read"),
            (
                format!("{BLOB} blob 5\ncut").into_bytes(),
                "Incomplete Git index blob body",
            ),
        ] {
            let read = read_stream(&stream, 100);
            let error = match read.as_slice() {
                [Err(error)] => error.clone(),
                _ => panic!("{stream:?} must fail the scan, not skip or pass"),
            };
            assert!(error.contains(expected), "{stream:?}: {error}");
        }
    }

    #[test]
    fn an_index_path_that_is_not_utf8_fails_the_listing_instead_of_vanishing() {
        let record = |mode: &str, index_stage: &str, path: &[u8]| -> Vec<u8> {
            let mut record = format!("{mode} {BLOB} {index_stage}\t").into_bytes();
            record.extend_from_slice(path);
            record.push(0);
            record
        };
        assert_eq!(
            parse_index(&record("100644", "0", b"plain.txt"), &[])
                .unwrap()
                .blobs
                .len(),
            1
        );
        // Entries a commit would not record as content are not candidates,
        // whatever bytes their names hold.
        for (mode, index_stage) in [("120000", "0"), ("160000", "0"), ("100644", "2")] {
            let listing = record(mode, index_stage, b"odd-\xff-name");
            assert!(
                parse_index(&listing, &[]).unwrap().blobs.is_empty(),
                "{mode} {index_stage}"
            );
        }
        let error = parse_index(&record("100644", "0", b"secret-\xff.env"), &[])
            .expect_err("a staged path the scan cannot name must not disappear");
        assert_eq!(
            error.exit_code,
            super::super::EXIT_FAILURE,
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("1 staged path(s) are not valid UTF-8 and were not evaluated"),
            "{}",
            error.message
        );
    }

    #[test]
    fn an_ignored_directory_is_left_out_of_the_index_listing() {
        let entry = |oid: &str, path: &str| format!("100644 {oid} 0\t{path}\0").into_bytes();
        let mut listing = Vec::new();
        let (nested, whole_name, shared) = ("1".repeat(40), "2".repeat(40), "3".repeat(40));
        for (oid, path) in [
            (BLOB, "node_modules/x.js"),
            (BLOB, "app/lib.js"),
            (nested.as_str(), "packages/node_modules/y.js"),
            (whole_name.as_str(), "node_modules_extra/z.js"),
            (shared.as_str(), "vendor/a.js"),
            (shared.as_str(), "lib/a.js"),
        ] {
            listing.extend_from_slice(&entry(oid, path));
        }
        let ignored = vec!["node_modules".to_owned(), "vendor".to_owned()];
        let kept = parse_index(&listing, &ignored).unwrap();
        assert_eq!(
            kept.blobs,
            [
                (BLOB.to_owned(), "app/lib.js".to_owned()),
                (whole_name.clone(), "node_modules_extra/z.js".to_owned()),
                // The same blob is staged under vendor/ too: scanned once,
                // at the path that is not ignored.
                (shared.clone(), "lib/a.js".to_owned()),
            ]
        );
        assert_eq!(kept.ignored_blobs, 1, "only y.js's blob is skipped");
        // Without the flag every blob is a candidate, at its first path.
        let all = parse_index(&listing, &[]).unwrap();
        assert_eq!(all.blobs.len(), 4);
        assert_eq!(all.ignored_blobs, 0);
        assert_eq!(all.blobs[0].1, "node_modules/x.js");
    }

    #[test]
    fn ignore_dir_excludes_staged_blobs_and_counts_them_skipped() {
        let root = repository();
        let secret = "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n";
        for directory in ["node_modules", "app"] {
            std::fs::create_dir_all(root.path().join(directory)).unwrap();
        }
        stage(root.path(), "node_modules/x.js", secret);
        stage(root.path(), "app/lib.js", "module.exports = 1;\n");
        let path = root.path().join("staged.json");
        // The flag leaves the directory out as a working-tree scan would:
        // nothing under it is read or reported, and the blob is counted
        // among the skips without making the stage unevaluated.
        let (code, document) = staged_report(
            root.path(),
            &path,
            &["--ignore-dir", "node_modules"],
            Limits::default(),
        );
        assert_eq!(code, EXIT_OK);
        assert_eq!(document["findings"], serde_json::json!([]));
        assert_eq!(document["summary"]["filesScanned"], 1);
        assert_eq!(document["summary"]["filesSkipped"], 1);
        assert_eq!(coverage_warnings(&document), Vec::<String>::new());
        // Without the flag the same stage is scanned whole.
        let (code, document) = staged_report(root.path(), &path, &[], Limits::default());
        assert_eq!(code, super::super::EXIT_FINDINGS);
        assert_eq!(document["summary"]["filesScanned"], 2);
        assert_eq!(document["summary"]["filesSkipped"], 0);
        assert_eq!(document["findings"][0]["filePath"], "node_modules/x.js");
    }

    #[cfg(unix)]
    #[test]
    fn a_staged_file_whose_name_is_not_utf8_fails_the_scan() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let root = repository();
        let git = |args: &[&str]| crate::git_context::tests::git(root.path(), args);
        let secret = "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n";
        stage(root.path(), ".env", secret);
        let name = std::ffi::OsString::from_vec(b"secret-\xff.env".to_vec());
        if std::fs::write(root.path().join(&name), secret).is_ok() {
            git(&["add", "--", "."]);
        } else {
            // macOS file systems refuse names that are not UTF-8. The index
            // is what the scan reads, so there the entry goes straight into
            // it, naming the blob the secret already stored.
            let oid = git(&["rev-parse", ":.env"]);
            let mut entry = format!("100644,{oid},").into_bytes();
            entry.extend_from_slice(name.as_bytes());
            let status = std::process::Command::new("git")
                .current_dir(root.path())
                .arg("update-index")
                .arg("--add")
                .arg("--cacheinfo")
                .arg(std::ffi::OsString::from_vec(entry))
                .status()
                .unwrap();
            assert!(status.success(), "index entry for the non-UTF-8 name");
        }
        let error = staged(root.path(), &[])
            .expect_err("a stage holding a path the scan cannot name is not a pass");
        assert_eq!(
            error.exit_code,
            super::super::EXIT_FAILURE,
            "{}",
            error.message
        );
        assert!(
            error
                .message
                .contains("1 staged path(s) are not valid UTF-8 and were not evaluated"),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_staged_scan_stopped_by_the_byte_budget_is_incomplete_rather_than_clean() {
        let root = repository();
        stage(root.path(), "notes.txt", "nothing to see here\n");
        let path = root.path().join("staged.json");
        // Room for less than the one staged blob: nothing is evaluated.
        let limits = Limits {
            max_total_bytes: 8,
            ..Limits::default()
        };
        let (code, document) = staged_report(root.path(), &path, &[], limits);
        assert_eq!(code, super::super::EXIT_FAILURE, "nothing was evaluated");
        assert_eq!(document["findings"], serde_json::json!([]));
        assert_eq!(document["summary"]["filesScanned"], 0);
        let warnings = coverage_warnings(&document);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("total scanned-bytes budget reached"),
            "{warnings:?}"
        );
        assert!(warnings[0].contains("not evaluated"), "{warnings:?}");
    }

    #[test]
    fn a_staged_scan_that_outlives_its_time_budget_is_incomplete_rather_than_clean() {
        let root = repository();
        stage(
            root.path(),
            ".env",
            "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n",
        );
        let path = root.path().join("staged.json");
        // The clock has run out before the first blob, so the secret is
        // never evaluated: neither the findings exit nor a pass may follow.
        let limits = Limits {
            timeout: Duration::ZERO,
            ..Limits::default()
        };
        let (code, document) = staged_report(root.path(), &path, &[], limits);
        assert_eq!(code, super::super::EXIT_FAILURE);
        assert_eq!(document["findings"], serde_json::json!([]));
        let warnings = coverage_warnings(&document);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("time budget reached"), "{warnings:?}");
    }

    #[test]
    fn a_staged_blob_over_the_finding_allowance_is_incomplete_rather_than_skipped() {
        let root = repository();
        stage(
            root.path(),
            "keys.txt",
            &"AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n".repeat(MAX_FINDINGS + 1),
        );
        let path = root.path().join("staged.json");
        let (code, document) = staged_report(root.path(), &path, &[], Limits::default());
        assert_eq!(code, super::super::EXIT_FAILURE);
        assert_eq!(document["summary"]["filesSkipped"], 1);
        let warnings = coverage_warnings(&document);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].contains("finding allowance exceeded"),
            "{warnings:?}"
        );
    }

    #[test]
    fn an_incomplete_staged_scan_exits_3_even_when_its_partial_findings_reach_the_gate() {
        let root = repository();
        stage(
            root.path(),
            "one.env",
            "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n",
        );
        stage(
            root.path(),
            "two.env",
            "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3QB\n",
        );
        let path = root.path().join("staged.json");
        // Room for one of the two 39-byte blobs, whichever git serves first:
        // one high finding is kept and the other blob is never read.
        let limits = Limits {
            max_total_bytes: 77,
            ..Limits::default()
        };
        let (code, document) = staged_report(root.path(), &path, &[], limits);
        assert_eq!(
            code,
            super::super::EXIT_FAILURE,
            "exit 3 outranks the findings exit"
        );
        assert_eq!(document["findings"].as_array().unwrap().len(), 1);
        assert_eq!(document["summary"]["high"], 1);
        assert_eq!(coverage_warnings(&document).len(), 1);
    }

    #[test]
    fn staged_mode_refuses_storage_dependent_combinations() {
        let cli =
            super::super::Cli::try_parse_from(["oxaudit", "scan", "--staged", "--format", "sarif"])
                .expect("--staged makes the path optional");
        let super::super::Command::Scan(args) = &cli.command else {
            panic!("scan command expected");
        };
        assert!(args.path.is_none());
        let error = super::super::run_scan(args, true).expect_err("sarif needs a stored run");
        assert_eq!(error.exit_code, super::super::EXIT_USAGE);
        assert!(error.message.contains("--staged"), "{}", error.message);
    }

    /// The refusal comes before any repository is looked for, so a directory
    /// outside a checkout cannot turn it into a pass.
    fn rule_pack_refusal(flags: &[&str]) -> CliError {
        let plain = tempfile::tempdir().unwrap();
        staged(plain.path(), flags).expect_err("rule packs do not run against the index")
    }

    #[test]
    fn a_rule_pack_file_is_refused_in_staged_mode() {
        let error = rule_pack_refusal(&["--rule-pack-file", "team-rules.toml"]);
        assert_eq!(
            error.exit_code,
            super::super::EXIT_USAGE,
            "{}",
            error.message
        );
        assert!(
            error.message.contains("--rule-pack-file"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("not applied to the index"),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_rule_pack_id_is_refused_in_staged_mode() {
        let error = rule_pack_refusal(&["--rule-pack", "team"]);
        assert_eq!(
            error.exit_code,
            super::super::EXIT_USAGE,
            "{}",
            error.message
        );
        assert!(error.message.contains("--rule-pack"), "{}", error.message);
        assert!(
            error.message.contains("not applied to the index"),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_rule_pack_db_is_refused_in_staged_mode() {
        let error = rule_pack_refusal(&["--rule-pack-db", "packs.db"]);
        assert_eq!(
            error.exit_code,
            super::super::EXIT_USAGE,
            "{}",
            error.message
        );
        assert!(
            error.message.contains("--rule-pack-db"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("not applied to the index"),
            "{}",
            error.message
        );
    }

    #[test]
    fn an_explicit_max_file_size_raises_the_staged_cap_and_the_config_s_does_not_reach_the_index() {
        let root = repository();
        // About 2 MiB of inert text with the secret at the end, past the
        // default 1 MiB cap.
        let filler = "inert fixture text\n".repeat(2 * 1024 * 1024 / 20);
        stage(
            root.path(),
            "big.log",
            &format!("{filler}AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n"),
        );
        let path = root.path().join("staged.json");
        // Without the flag the blob is read past: counted as skipped, never
        // as scanned, and the stage gets no verdict until the cap admits it.
        let (code, document) = staged_report(root.path(), &path, &[], Limits::default());
        assert_eq!(
            code,
            super::super::EXIT_FAILURE,
            "the stage was not fully evaluated"
        );
        assert_eq!(document["summary"]["filesSkipped"], 1);
        assert_eq!(document["summary"]["filesScanned"], 0);
        assert_eq!(document["findings"], serde_json::json!([]));
        let warnings = coverage_warnings(&document);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("big.log"), "{warnings:?}");
        assert!(warnings[0].contains("not evaluated"), "{warnings:?}");
        // An explicit flag admits it, and the secret past the old cap is found.
        let (code, document) = staged_report(
            root.path(),
            &path,
            &["--max-file-size", "4096"],
            Limits::default(),
        );
        assert_eq!(code, super::super::EXIT_FINDINGS);
        assert_eq!(document["summary"]["filesSkipped"], 0);
        assert_eq!(document["summary"]["filesScanned"], 1);
        assert_eq!(document["findings"].as_array().unwrap().len(), 1);
        assert!(
            coverage_warnings(&document).is_empty(),
            "an admitted blob leaves nothing unevaluated"
        );
        // A project config's max_file_size_kb applies to the working tree
        // only: staged mode takes nothing but the gate from the config.
        std::fs::create_dir_all(root.path().join(".oxaudit")).unwrap();
        std::fs::write(
            root.path().join(".oxaudit/config.toml"),
            "version = 1\n[scan]\nmax_file_size_kb = 4096\n",
        )
        .unwrap();
        let (code, document) = staged_report(root.path(), &path, &[], Limits::default());
        assert_eq!(
            code,
            super::super::EXIT_FAILURE,
            "the config's cap does not reach the index, so the blob stays unevaluated"
        );
        assert_eq!(document["summary"]["filesSkipped"], 1);
        assert_eq!(document["summary"]["filesScanned"], 0);
        let warnings = coverage_warnings(&document);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("big.log"), "{warnings:?}");
    }

    #[test]
    fn a_staged_blob_over_the_cap_is_not_evaluated_even_beside_a_gated_secret() {
        let root = repository();
        stage(
            root.path(),
            "small.env",
            "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n",
        );
        stage(
            root.path(),
            "big.log",
            &"inert fixture text\n".repeat(2 * 1024 * 1024 / 20),
        );
        let path = root.path().join("staged.json");
        let (code, document) = staged_report(root.path(), &path, &[], Limits::default());
        assert_eq!(
            code,
            super::super::EXIT_FAILURE,
            "exit 3 outranks the findings exit"
        );
        assert_eq!(document["findings"].as_array().unwrap().len(), 1);
        assert_eq!(document["summary"]["filesSkipped"], 1);
    }

    #[test]
    fn a_staged_binary_blob_over_the_cap_is_not_unevaluated() {
        let root = repository();
        let font: Vec<u8> = std::iter::repeat_n([0u8, 0x9f, 0x92, 0x96], 2 * 1024 * 1024 / 4)
            .flatten()
            .collect();
        std::fs::write(root.path().join("font.bin"), &font).unwrap();
        crate::git_context::tests::git(root.path(), &["add", "--", "font.bin"]);
        let path = root.path().join("staged.json");
        let (code, document) = staged_report(root.path(), &path, &[], Limits::default());
        assert_eq!(code, super::super::EXIT_OK);
        assert_eq!(document["summary"]["filesSkipped"], 1);
        assert!(coverage_warnings(&document).is_empty());
    }

    #[test]
    fn hook_commands_refuse_without_a_checkout_and_say_which_thing_is_missing() {
        let plain = tempfile::tempdir().unwrap();
        for command in [
            HookCommand::Install,
            HookCommand::Uninstall,
            HookCommand::Status,
        ] {
            let error = run_hook_in(&command, plain.path())
                .expect_err("there is no hook to manage outside a checkout");
            assert_eq!(
                error.exit_code,
                super::super::EXIT_FAILURE,
                "{}",
                error.message
            );
            assert_eq!(
                error.message,
                "`oxaudit hook` must run inside a git repository; no checkout found from the current directory"
            );
        }
        let missing = plain.path().join("gone");
        let error = run_hook_in(&HookCommand::Status, &missing).unwrap_err();
        assert!(
            error.message.contains("no longer usable"),
            "{}",
            error.message
        );
        // A repository git refuses to serve is reported as that, with git's
        // own reason, and nothing is installed into it.
        let bare = tempfile::tempdir().unwrap();
        crate::git_context::tests::git(bare.path(), &["init", "--bare"]);
        let error = run_hook_in(&HookCommand::Install, bare.path()).unwrap_err();
        assert_eq!(
            error.exit_code,
            super::super::EXIT_FAILURE,
            "{}",
            error.message
        );
        assert!(
            error.message.contains("must be run in a work tree"),
            "{}",
            error.message
        );
        assert!(!bare.path().join("hooks/pre-commit").exists());
    }

    /// Install as `hook install` does, ignoring the developer's own global
    /// git config so the tests are hermetic.
    fn install(root: &std::path::Path) -> Result<std::path::PathBuf, CliError> {
        install_hook_with(root, configured_hooks_path(root, || None).as_deref())
    }

    fn status(root: &std::path::Path) -> String {
        describe_hook_status(root, configured_hooks_path(root, || None).as_deref()).unwrap()
    }

    #[test]
    fn hook_install_refresh_and_uninstall_roundtrip() {
        let root = repository();
        let path = install(root.path()).expect("install succeeds");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.starts_with("#!/bin/sh\n"));
        assert!(content.contains(HOOK_BEGIN));
        assert!(content.contains(&format!("{HOOK_COMMAND} || exit $?")));
        assert!(content.contains(HOOK_END));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o755
            );
        }

        // Re-install refreshes in place: identical content, one block.
        install(root.path()).expect("reinstall succeeds");
        let refreshed = std::fs::read_to_string(&path).unwrap();
        assert_eq!(refreshed, content);
        assert_eq!(refreshed.matches(HOOK_BEGIN).count(), 1);

        assert!(status(root.path()).starts_with("Installed: "));

        // Only the shebang remained, so uninstall deletes the file.
        assert!(uninstall_hook(root.path()).expect("uninstall succeeds"));
        assert!(!path.exists());
        assert!(!uninstall_hook(root.path()).expect("uninstall is idempotent"));
        assert!(status(root.path()).starts_with("Not installed: "));
    }

    #[test]
    fn hook_install_preserves_an_existing_hook() {
        let root = repository();
        let path = root.path().join(".git/hooks/pre-commit");
        let original = "#!/bin/sh\necho user-hook\n";
        std::fs::write(&path, original).unwrap();
        install(root.path()).expect("install succeeds");
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(content.contains("echo user-hook\n"));
        assert!(content.contains(HOOK_BEGIN));

        assert!(uninstall_hook(root.path()).expect("uninstall succeeds"));
        // The user's hook survives byte for byte; only our block is gone.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    }

    #[test]
    fn the_block_is_placed_after_the_user_s_environment_setup() {
        let content = "#!/bin/sh\n# Tools live in ~/bin\nexport PATH=\"$HOME/bin:$PATH\"\nNODE_OPTIONS=--max-old-space-size=4096\nset -e\n\nnpm test\nexec npx lint-staged\n";
        let placed = with_block_first(content, "BLOCK\n");
        let block = placed.find("BLOCK").unwrap();
        assert!(block > placed.find("set -e").unwrap(), "{placed}");
        assert!(block < placed.find("npm test").unwrap(), "{placed}");
        // A sourced file is arbitrary code that can `exit` or `exec`, and a
        // line that continues, leaves a quote open or chains a command is
        // not plain setup: the block goes before each of them.
        for user in [
            ". \"$(dirname \"$0\")/husky.sh\"\n",
            "source ~/.hookrc\n",
            "export X=1; exec y\n",
            "export X=1 && exec y\n",
            "X=1 || exec y\n",
            "export X=1 | y\n",
            "export X=1 \\\n  exec y\n",
            "MSG=\"first\nexec y\"\n",
        ] {
            let content = format!("#!/bin/sh\nexport PATH=/opt/bin:$PATH\n{user}");
            assert_eq!(
                with_block_first(&content, "BLOCK\n"),
                format!("#!/bin/sh\nexport PATH=/opt/bin:$PATH\nBLOCK\n{user}"),
                "{user:?}"
            );
        }
        // Without setup lines, the block still goes right after the shebang.
        assert_eq!(
            with_block_first("#!/bin/sh\nexec x\n", "BLOCK\n"),
            "#!/bin/sh\nBLOCK\nexec x\n"
        );
    }

    #[test]
    fn a_hooks_path_from_an_included_config_is_honoured() {
        let root = repository();
        let included = root.path().join("shared.gitconfig");
        std::fs::write(&included, "[core]\n\thooksPath = .shared-hooks\n").unwrap();
        crate::git_context::tests::git(
            root.path(),
            &["config", "include.path", included.to_str().unwrap()],
        );
        assert_eq!(
            configured_hooks_path(root.path(), || None).as_deref(),
            Some(".shared-hooks")
        );
    }

    #[test]
    fn hook_block_runs_before_a_user_hook_that_execs() {
        let root = repository();
        let path = root.path().join(".git/hooks/pre-commit");
        std::fs::write(&path, "#!/bin/sh\nexec npx lint-staged\n").unwrap();
        install(root.path()).expect("install succeeds");
        let content = std::fs::read_to_string(&path).unwrap();
        let block = content.find(HOOK_BEGIN).expect("block present");
        let user = content
            .find("exec npx lint-staged")
            .expect("user hook kept");
        assert!(content.starts_with("#!/bin/sh\n"), "{content}");
        assert!(block < user, "{content}");
    }

    #[test]
    fn managed_block_does_not_exec() {
        let block = managed_block();
        assert!(
            block.contains(&format!("{HOOK_COMMAND} || exit $?")),
            "{block}"
        );
        assert!(!block.contains("exec "), "{block}");
    }

    #[test]
    fn reinstall_moves_an_appended_block_above_the_user_hook() {
        let root = repository();
        let path = root.path().join(".git/hooks/pre-commit");
        // What earlier releases wrote: the block appended after the user's
        // hook, where its `exec` line means the block never runs.
        std::fs::write(
            &path,
            format!("#!/bin/sh\nexec npx lint-staged\n\n{HOOK_BEGIN}\n# Managed by `oxaudit hook install`; edit outside the markers.\nexec {HOOK_COMMAND}\n{HOOK_END}\n"),
        )
        .unwrap();
        install(root.path()).expect("reinstall succeeds");
        let content = std::fs::read_to_string(&path).unwrap();
        assert_eq!(content.matches(HOOK_BEGIN).count(), 1);
        assert!(
            content.find(HOOK_BEGIN).unwrap() < content.find("exec npx lint-staged").unwrap(),
            "{content}"
        );
        assert!(
            !content.contains(&format!("exec {HOOK_COMMAND}")),
            "{content}"
        );
    }

    #[test]
    fn install_refuses_when_core_hooks_path_is_set() {
        let root = repository();
        crate::git_context::tests::git(root.path(), &["config", "core.hooksPath", ".husky"]);
        let error = install(root.path()).expect_err("git would never run .git/hooks");
        assert!(error.message.contains(".husky"), "{}", error.message);
        assert!(error.message.contains(HOOK_COMMAND), "{}", error.message);
        assert!(!root.path().join(".git/hooks/pre-commit").exists());
    }

    #[test]
    fn status_reports_inactive_under_core_hooks_path() {
        let root = repository();
        crate::git_context::tests::git(root.path(), &["config", "core.hooksPath", ".husky"]);
        let message = status(root.path());
        assert!(
            message.starts_with("Not active: core.hooksPath is .husky"),
            "{message}"
        );
    }

    #[test]
    fn a_hooks_path_from_the_environment_is_honoured() {
        // `git -c` and GIT_CONFIG_COUNT pass config through the environment,
        // which outranks the user's own files.
        let root = repository();
        assert_eq!(
            user_hooks_path_with(
                root.path(),
                &[
                    ("GIT_CONFIG_COUNT", "1"),
                    ("GIT_CONFIG_KEY_0", "core.hooksPath"),
                    ("GIT_CONFIG_VALUE_0", ".env-hooks"),
                ],
            )
            .as_deref(),
            Some(".env-hooks")
        );
    }

    /// An empty file standing in for the developer's own global config, so
    /// tests that expect no `core.hooksPath` beyond the repository's do not
    /// see the machine's (system config is switched off alongside it).
    fn empty_global_config(root: &Path) -> String {
        let path = root.join("empty.gitconfig");
        std::fs::write(&path, "").unwrap();
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn git_s_own_answer_wins_and_repository_scopes_are_the_fallback() {
        let root = repository();
        crate::git_context::tests::git(root.path(), &["config", "core.hooksPath", ".husky"]);
        // `git -c`/GIT_CONFIG_* outranks local config, as git ranks it.
        let env = [
            ("GIT_CONFIG_COUNT", "1"),
            ("GIT_CONFIG_KEY_0", "core.hooksPath"),
            ("GIT_CONFIG_VALUE_0", ".env-hooks"),
        ];
        assert_eq!(
            configured_hooks_path(root.path(), || user_hooks_path_with(root.path(), &env))
                .as_deref(),
            Some(".env-hooks")
        );
        // With the user's environment saying nothing extra, local config.
        let global = empty_global_config(root.path());
        assert_eq!(
            user_hooks_path_with(
                root.path(),
                &[("GIT_CONFIG_GLOBAL", &global), ("GIT_CONFIG_NOSYSTEM", "1")]
            )
            .as_deref(),
            Some(".husky")
        );
        // When the user lookup cannot answer, the repository's own scopes.
        assert_eq!(
            configured_hooks_path(root.path(), || None).as_deref(),
            Some(".husky")
        );
    }

    #[test]
    fn an_inherited_git_dir_does_not_redirect_the_lookup() {
        // Run from inside another repository's hook, GIT_DIR names that one.
        let root = repository();
        let other = repository();
        crate::git_context::tests::git(other.path(), &["config", "core.hooksPath", ".other"]);
        let git_dir = other.path().join(".git");
        assert_eq!(
            user_hooks_path_with(
                root.path(),
                &[
                    ("GIT_CONFIG_GLOBAL", &empty_global_config(root.path())),
                    ("GIT_CONFIG_NOSYSTEM", "1"),
                    ("GIT_DIR", git_dir.to_str().unwrap()),
                ],
            ),
            None
        );
    }

    #[test]
    fn a_hooks_path_naming_the_standard_directory_is_not_refused() {
        let root = repository();
        crate::git_context::tests::git(root.path(), &["config", "core.hooksPath", ".git/hooks"]);
        install(root.path()).expect("the configured path is where we install");
        assert!(status(root.path()).starts_with("Installed: "));
    }
}
