//! Git-history secret scanning.
//!
//! The working-tree scanner answers "what is in the project now?" This module
//! answers the incident-response question: *was this credential ever
//! committed?* — including in files deleted long ago. A key removed from the
//! working tree is still live until rotated and purged from history, and the
//! first step of that response is seeing the leak at all.
//!
//! What it covers, stated because it bounds what the result means:
//!
//! - **Objects reachable from refs.** `git log --all` walks commits, branches,
//!   tags, and remote refs. Dangling objects reachable from nothing are not
//!   enumerated; `git fsck --lost-found` is the tool for those.
//! - **One entry per distinct blob.** The same content at the same or different
//!   paths across many commits is one object and one set of findings, reported
//!   at the first path git enumerates. Which commit introduced it is not
//!   computed: `--find-object` per blob is prohibitively expensive on real
//!   histories, and "rotate, then purge" does not need it.
//! - **Text blobs only, at the text tier.** Non-UTF-8 content is skipped, and
//!   unlike the working-tree scanner there is no grammar parse, so a credential
//!   inside a comment is still reported — history scanning errs toward recall.
//!   Findings keep plain repository-relative paths, so fingerprints match the
//!   same leak seen by a working-tree scan and policy suppressions apply.
//! - **Bounded work.** Blob count, per-blob size, total scanned bytes, output
//!   size, and wall clock all have budgets; exceeding any of them keeps the
//!   findings already collected and reports `truncated` with the reason. A
//!   history that silently stopped early would be worse than one that says so.
//!
//! Like every other git surface in oxAudit, inspection is read-only plumbing
//! over a cleared environment: no hooks, no network, no filters, no index
//! writes.

use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use crate::git_context::hardened_git_command;
use crate::models::Finding;

/// Git output held whole in memory: the reference listing and the object
/// sizes. Past this the scan is refused rather than truncated mid-parse,
/// because a partial listing cannot be told from a complete one. The path
/// listing is streamed instead and stops at the blob budget.
const MAX_LIST_BYTES: u64 = 64 * 1024 * 1024;
/// Unique blobs considered. Mirrors the working-tree path budget.
const MAX_BLOBS: usize = 100_000;
/// Per-blob cap unless `history --max-file-size` raises it. The same default
/// the working-tree CLI gives `--max-file-size`.
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 1024 * 1024;
/// Total scanned text across the whole history before the scan stops early.
const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Findings kept before the scan stops early. A history with more leaked
/// credentials than this is an incident with bigger problems than the count.
const MAX_FINDINGS: usize = 10_000;
/// Bytes of oversized blobs read whole to keep Git's stream aligned while
/// their first bytes are examined.
const MAX_PROBE_BYTES: u64 = 64 * 1024 * 1024;
/// Wall clock for the whole scan, shared by every git invocation.
const TIMEOUT: Duration = Duration::from_secs(120);

const UNAVAILABLE: &str = "Git history unavailable: not a git repository, unsupported git version, or enumeration failed. Working-tree scans remain available.";

/// Most blobs scanned together, and the content they may hold between them.
/// With the reader's queue this bounds what is in memory at once.
const BATCH_BLOBS: usize = 64;
const BATCH_BYTES: usize = 16 * 1024 * 1024;
/// Blobs the reader may queue ahead of the scanner at the default size cap.
const READ_AHEAD_BLOBS: usize = 32;
/// What those queued blobs may hold in total. The queue holds blobs up to the
/// size cap, so its depth shrinks as `--max-file-size` raises the cap.
const READ_AHEAD_BYTES: u64 = 32 * 1024 * 1024;

/// What scanning one message from the reader produced.
enum ScannedBlob {
    /// Not a blob, or not text.
    Skipped,
    /// The reader failed; the run fails when this is reached.
    Failed(String),
    Text {
        oid: String,
        path: String,
        byte_count: u64,
        content_sha256: String,
        /// `None` when the blob produced more findings than the allowance.
        result: Option<(Vec<Finding>, Vec<crate::secrets_validation::RawSecret>)>,
    },
}

fn scan_blob(message: Result<Option<HistoryBlob>, String>, allowance: usize) -> ScannedBlob {
    let blob = match message {
        Ok(Some(blob)) => blob,
        Ok(None) => return ScannedBlob::Skipped,
        Err(error) => return ScannedBlob::Failed(error),
    };
    let Ok(text) = String::from_utf8(blob.bytes) else {
        return ScannedBlob::Skipped;
    };
    use sha2::Digest;
    ScannedBlob::Text {
        byte_count: text.len() as u64,
        content_sha256: hex::encode(sha2::Sha256::digest(text.as_bytes())),
        // The raw values are always taken: they identify each credential
        // when revisions are collapsed, whether or not a run validates them.
        result: crate::scanners::scan_text_for_secrets_with_raw(&text, &blob.path, allowance, true),
        oid: blob.oid,
        path: blob.path,
    }
}

/// One blob's content read from `cat-file --batch`, with the repository path
/// git associated with the object.
struct HistoryBlob {
    oid: String,
    path: String,
    bytes: Vec<u8>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryBlobEvidence {
    pub oid: String,
    pub path: String,
    pub size_bytes: u64,
    pub content_sha256: String,
}
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HistoryRef {
    pub name: String,
    pub oid: String,
}
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryGitContext {
    pub head_before: Option<String>,
    pub head_after: Option<String>,
    pub refs_before: Vec<HistoryRef>,
    pub refs_after: Vec<HistoryRef>,
    pub refs_complete_after: bool,
    pub context_changed: Option<bool>,
}

/// What a history scan found, and how completely it looked.
#[derive(Debug)]
pub struct HistoryScanOutcome {
    pub findings: Vec<Finding>,
    /// Distinct blobs whose content was scanned.
    pub blobs_scanned: usize,
    /// Blobs skipped: non-UTF-8 content, a name that cannot be reported
    /// exactly, or a non-blob object at a path (a tree).
    pub blobs_skipped: usize,
    /// Distinct blobs over the size limit; they were never fetched.
    pub filtered_oversized_blob_count: usize,
    /// True when a budget stopped the scan early or selected blobs were not
    /// evaluated. Findings collected so far are returned, never discarded.
    pub truncated: bool,
    pub limit_note: Option<String>,
    /// Raw credential values, present only when the caller asked for them so
    /// live validation can run. Never populated by the default scan: an
    /// ordinary history run never retains credential material.
    pub raw_secrets: Vec<crate::secrets_validation::RawSecret>,
    pub cancelled: bool,
    pub blobs: Vec<HistoryBlobEvidence>,
    pub finding_blob_ids: BTreeMap<String, String>,
    pub git_context: Option<HistoryGitContext>,
}

/// Scan every blob reachable from any ref for leaked credentials.
///
/// The same scan, with control over whether raw credential values are
/// retained for opt-in live validation.
#[cfg(test)]
pub fn scan_history_secrets_with_options(
    root: &Path,
    collect_raw_secrets: bool,
) -> Result<HistoryScanOutcome, String> {
    scan_history_secrets_cancellable(
        root,
        collect_raw_secrets,
        &AtomicBool::new(false),
        DEFAULT_MAX_BLOB_BYTES,
    )
}

/// Scan every blob reachable from any ref for leaked credentials, reading
/// at most `max_blob_bytes` of each.
pub fn scan_history_secrets_cancellable(
    root: &Path,
    collect_raw_secrets: bool,
    cancel: &AtomicBool,
    max_blob_bytes: u64,
) -> Result<HistoryScanOutcome, String> {
    check_cancel(cancel)?;
    let target = root.canonicalize().map_err(|_| UNAVAILABLE.to_owned())?;
    if !target.is_dir() {
        return Err(UNAVAILABLE.into());
    }
    let deadline = Instant::now() + TIMEOUT;

    let (head_before, refs_before) = read_context(&target, deadline, cancel)?;
    let (mut outcome, identities) = scan_history_secrets_bounded(
        &target,
        deadline,
        collect_raw_secrets,
        cancel,
        max_blob_bytes,
    )?;
    let note = outcome.limit_note.take();
    dedupe_revisions(&mut outcome.findings, &identities);
    drop(identities);
    crate::findings::fingerprint::assign_fingerprints(&mut outcome.findings);
    let kept: HashSet<_> = outcome
        .findings
        .iter()
        .map(|finding| finding.id.as_str())
        .collect();
    outcome
        .finding_blob_ids
        .retain(|id, _| kept.contains(id.as_str()));
    // A validating run reports one raw secret per kept credential, not one
    // per revision: the same key committed twice must be validated once.
    outcome
        .raw_secrets
        .retain(|secret| kept.contains(secret.finding_id.as_str()));
    outcome.limit_note = note;
    let after = read_context(&target, deadline, cancel);
    let (head_after, refs_after, refs_complete_after, context_changed) = match after {
        Ok((head, refs)) => {
            let changed = head != head_before || refs != refs_before;
            (head, refs, true, Some(changed))
        }
        Err(_) => {
            outcome.cancelled |= cancel.load(Ordering::SeqCst);
            outcome.truncated = true;
            outcome.limit_note.get_or_insert_with(|| {
                "Git context after scanning is unavailable; coverage cannot be verified".into()
            });
            (None, Vec::new(), false, None)
        }
    };
    if context_changed == Some(true) {
        outcome.truncated = true;
        outcome.limit_note.get_or_insert_with(|| {
            "Git refs changed during scanning; findings retain the inspected blob identities".into()
        });
    }
    outcome.git_context = Some(HistoryGitContext {
        head_before,
        head_after,
        refs_before,
        refs_after,
        refs_complete_after,
        context_changed,
    });
    Ok(outcome)
}

fn check_cancel(cancel: &AtomicBool) -> Result<(), String> {
    if cancel.load(Ordering::SeqCst) {
        Err("history scan cancelled".into())
    } else {
        Ok(())
    }
}

fn git_output(
    target: &Path,
    args: &[&str],
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, String> {
    check_cancel(cancel)?;
    let mut command = hardened_git_command(target);
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| UNAVAILABLE.to_owned())?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_LIST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let status = wait_with_deadline(&mut child, deadline, cancel);
    let bytes = reader
        .join()
        .map_err(|_| UNAVAILABLE)?
        .map_err(|_| UNAVAILABLE)?;
    let status = status?;
    if !status.is_some_and(|status| status.success()) || bytes.len() as u64 > MAX_LIST_BYTES {
        return Err(UNAVAILABLE.into());
    }
    Ok(bytes)
}

fn read_context(
    target: &Path,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(Option<String>, Vec<HistoryRef>), String> {
    let head = git_output(target, &["rev-parse", "--verify", "HEAD"], deadline, cancel)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned());
    check_cancel(cancel)?;
    let bytes = git_output(
        target,
        &["for-each-ref", "--format=%(objectname) %(refname)"],
        deadline,
        cancel,
    )?;
    let refs = String::from_utf8_lossy(&bytes)
        .lines()
        .filter_map(|line| line.split_once(' '))
        .map(|(oid, name)| HistoryRef {
            name: name.into(),
            oid: oid.into(),
        })
        .collect();
    Ok((head, refs))
}

/// Collapse the same leak seen in successive revisions of one file.
///
/// Distinct blobs are scanned distinctly, so a credential that survives while
/// the file around it is edited — including edits that move it to another
/// line — produces one finding per place it appears. For the question this
/// scanner answers — *was this credential ever committed here?* — those are
/// one leak, not several: the response is one rotation and one history purge.
/// A different credential, or the same credential in a different file, stays
/// distinct.
///
/// Credentials are told apart by [`revision_identity`], never by the redacted
/// text: two different keys of one rule in one file redact to the same
/// string, and keying on that text reported the second as a revision of the
/// first and dropped it.
fn dedupe_revisions(findings: &mut Vec<Finding>, identities: &HashMap<String, [u8; 32]>) {
    let mut seen = HashSet::<(String, String, [u8; 32])>::new();
    findings.retain(|finding| {
        let identity = identities
            .get(&finding.id)
            .expect("every history finding names the credential it redacts");
        seen.insert((
            finding.rule_id.clone(),
            finding.file_path.clone(),
            *identity,
        ))
    });
}

/// Identifies a credential across revisions without keeping it: SHA-256 over
/// a random key that exists only in this process and the raw value. The same
/// value gives the same identity for the whole scan, which is what lets one
/// leak collapse into one finding; two different credentials never share one.
/// The identity is used for that comparison and then dropped. It is never
/// stored, serialized or logged.
fn revision_identity(value: &str) -> [u8; 32] {
    static KEY: std::sync::LazyLock<[u8; 32]> = std::sync::LazyLock::new(|| {
        let (first, second) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(first.as_bytes());
        key[16..].copy_from_slice(second.as_bytes());
        key
    });
    use sha2::Digest;
    let mut digest = sha2::Sha256::new();
    digest.update(*KEY);
    digest.update(value.as_bytes());
    digest.finalize().into()
}

fn scan_history_secrets_bounded(
    target: &Path,
    deadline: Instant,
    collect_raw_secrets: bool,
    cancel: &AtomicBool,
    max_blob_bytes: u64,
) -> Result<(HistoryScanOutcome, HashMap<String, [u8; 32]>), String> {
    let max_blob_bytes = effective_blob_limit(max_blob_bytes);
    let candidates = enumerate_history_blobs(target, deadline, cancel, max_blob_bytes)?;
    let mut truncated_note = candidates.truncation_note;
    let mut coverage_notes = Vec::new();
    if candidates.oversized_text_count > 0 {
        coverage_notes.push(oversized_note(
            candidates.oversized_text_count,
            max_blob_bytes,
        ));
    }
    if candidates.refused_name_count > 0 {
        coverage_notes.push(format!(
            "{} blob(s) with a name that is not plain UTF-8 text were not evaluated",
            candidates.refused_name_count
        ));
    }
    if candidates.missing_count > 0 {
        coverage_notes.push(format!(
            "{} blob(s) this repository does not contain (a partial clone that has not fetched them) were not evaluated",
            candidates.missing_count
        ));
    }

    // The enumeration lists each blob once; this dedup costs nothing and
    // guarantees the writer never feeds a duplicate.
    let mut seen = HashSet::new();
    let by_oid: HashMap<String, String> = candidates
        .entries
        .into_iter()
        .filter(|(oid, _)| seen.insert(oid.clone()))
        .collect();

    let mut batch = spawn_batch_reader(target, &by_oid, max_blob_bytes)?;
    let mut findings: Vec<Finding> = Vec::new();
    let mut raw_secrets: Vec<crate::secrets_validation::RawSecret> = Vec::new();
    let mut blobs_scanned = 0usize;
    let mut blobs_skipped = candidates.refused_name_count
        + candidates.oversized_text_count
        + candidates.oversized_binary_count
        + candidates.missing_count;
    let mut total_bytes = 0u64;
    let mut cancelled = false;
    // Set when a budget or the deadline ended reading: Git is then cut off
    // mid-stream on purpose, and its exit status says nothing about the run.
    let mut stopped_early = false;
    let mut blobs = Vec::new();
    let mut finding_blob_ids = BTreeMap::new();
    let mut identities = HashMap::<String, [u8; 32]>::new();

    // Blobs arrive in order from `cat-file`. They are taken a batch at a
    // time, scanned on every core, and then accounted for one by one in
    // arrival order, so every budget stops the run at the same blob it would
    // stop at scanning them singly.
    'batches: loop {
        if cancel.load(Ordering::SeqCst) {
            cancelled = true;
            truncated_note = Some("history scan cancelled".into());
            break;
        }
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .unwrap_or(Duration::ZERO);
        let receiver = batch.receiver.as_ref().expect("history receiver exists");
        let first = match receiver.recv_timeout(
            remaining
                .min(Duration::from_millis(25))
                .max(Duration::from_millis(1)),
        ) {
            Ok(message) => message,
            Err(RecvTimeoutError::Timeout) if Instant::now() < deadline => continue,
            Err(RecvTimeoutError::Timeout) => {
                truncated_note.get_or_insert_with(|| "time budget reached".to_owned());
                stopped_early = true;
                break;
            }
            Err(RecvTimeoutError::Disconnected) => break,
        };
        // Whatever else is already waiting joins the batch, up to its bounds.
        let mut pending = vec![first];
        let mut pending_bytes = 0usize;
        while pending.len() < BATCH_BLOBS && pending_bytes < BATCH_BYTES {
            // A read error ends the batch: nothing after it is wanted.
            if matches!(pending.last(), Some(Err(_))) {
                break;
            }
            match receiver.try_recv() {
                Ok(message) => {
                    if let Ok(Some(blob)) = &message {
                        pending_bytes += blob.bytes.len();
                    }
                    pending.push(message);
                }
                Err(_) => break,
            }
        }
        // The finding allowance at the start of the batch is at least what
        // each blob would be given singly; the exact allowance is applied
        // when the blob is accounted for below.
        let allowance = MAX_FINDINGS.saturating_sub(findings.len());
        // Every finding's raw value is taken, not only a validating run's:
        // it is what tells one credential from another when revisions are
        // collapsed. A value that no validating run asked for is dropped as
        // soon as that comparison has it.
        let scanned: Vec<ScannedBlob> = pending
            .into_par_iter()
            .map(|message| scan_blob(message, allowance))
            .collect();
        for blob in scanned {
            let (oid, path, byte_count, content_sha256, result) = match blob {
                ScannedBlob::Skipped => {
                    blobs_skipped += 1;
                    continue;
                }
                ScannedBlob::Failed(error) => return Err(error),
                ScannedBlob::Text {
                    oid,
                    path,
                    byte_count,
                    content_sha256,
                    result,
                } => (oid, path, byte_count, content_sha256, result),
            };
            if total_bytes
                .checked_add(byte_count)
                .is_none_or(|bytes| bytes > MAX_TOTAL_BYTES)
            {
                truncated_note
                    .get_or_insert_with(|| "total scanned-bytes budget reached".to_owned());
                stopped_early = true;
                break 'batches;
            }
            total_bytes += byte_count;
            let remaining = MAX_FINDINGS.saturating_sub(findings.len());
            match result.filter(|(found, _)| found.len() <= remaining) {
                Some((mut found, mut raw)) => {
                    blobs_scanned += 1;
                    for finding in &found {
                        finding_blob_ids.insert(finding.id.clone(), oid.clone());
                    }
                    blobs.push(HistoryBlobEvidence {
                        oid,
                        path,
                        size_bytes: byte_count,
                        content_sha256,
                    });
                    findings.append(&mut found);
                    for secret in &raw {
                        identities
                            .insert(secret.finding_id.clone(), revision_identity(&secret.value));
                    }
                    // The values themselves stay only for a validating run.
                    if collect_raw_secrets {
                        raw_secrets.append(&mut raw);
                    }
                    if findings.len() >= MAX_FINDINGS {
                        truncated_note.get_or_insert_with(|| {
                            format!("finding budget of {MAX_FINDINGS} reached")
                        });
                        stopped_early = true;
                        break 'batches;
                    }
                }
                // A single blob overflowing the per-content limit is the same
                // condition a working-tree scan reports as a per-file limit error;
                // counting it as skipped keeps the run honest without discarding
                // every other blob's findings.
                None => {
                    blobs_skipped += 1;
                    truncated_note.get_or_insert_with(|| {
                        "history finding allowance exceeded; earlier evidence retained".into()
                    });
                    stopped_early = true;
                    break 'batches;
                }
            }
        }
    }
    // Git's exit status only speaks for a stream it was allowed to finish.
    if !stopped_early && !cancelled {
        let status = wait_with_deadline(&mut batch.child, deadline, cancel)?;
        if !status.is_some_and(|status| status.success()) {
            return Err(UNAVAILABLE.into());
        }
    }

    if let Some(note) = truncated_note {
        coverage_notes.push(note);
    }
    let limit_note = if coverage_notes.is_empty() {
        None
    } else {
        Some(coverage_notes.join("; "))
    };

    Ok((
        HistoryScanOutcome {
            findings,
            blobs_scanned,
            blobs_skipped,
            filtered_oversized_blob_count: candidates.oversized_text_count,
            truncated: limit_note.is_some(),
            limit_note,
            raw_secrets,
            cancelled,
            blobs,
            finding_blob_ids,
            git_context: None,
        },
        identities,
    ))
}

struct Enumeration {
    entries: Vec<(String, String)>,
    /// Blobs whose every name had to be refused.
    refused_name_count: usize,
    /// Listed blobs the repository does not have: a partial clone that never
    /// fetched them. Not evaluated, and reported as such.
    missing_count: usize,
    /// Blobs over the limit that are text: read at no size this scan allows.
    oversized_text_count: usize,
    /// Blobs over the limit that are binary: the ordinary binary skip.
    oversized_binary_count: usize,
    truncation_note: Option<String>,
}

/// The largest blob a history scan reads for a requested limit: never more
/// than the whole scan's text budget. The engine, its coverage notes and the
/// saved receipt all name this one limit.
pub fn effective_blob_limit(requested: u64) -> u64 {
    requested.min(MAX_TOTAL_BYTES)
}

/// Every blob a ref's history adds or changes, with a name it can be reported
/// under. Sizes come from `cat-file --batch-check`; a blob over the limit is
/// then fetched only for the first bytes that tell whether it is binary.
fn enumerate_history_blobs(
    target: &Path,
    deadline: Instant,
    cancel: &AtomicBool,
    max_blob_bytes: u64,
) -> Result<Enumeration, String> {
    let (names, truncation_note) = list_names(target, deadline, cancel)?;
    let sizes = object_sizes(target, names.keys().cloned(), deadline, cancel)?;
    let oversized: Vec<String> = names
        .iter()
        .filter(|(oid, _)| {
            sizes
                .sizes
                .get(*oid)
                .is_some_and(|size| *size > max_blob_bytes)
        })
        .map(|(oid, _)| oid.clone())
        .collect();
    let binaries = binary_heads(target, oversized, deadline, cancel)?;
    let mut entries = Vec::new();
    let mut refused = 0usize;
    let mut oversized_text = 0usize;
    let mut oversized_binary = 0usize;
    for (oid, name) in names {
        // A blob the repository does not have cannot be read; it is counted
        // with the coverage notes instead of being dropped.
        let Some(size) = sizes.sizes.get(&oid) else {
            continue;
        };
        if *size > max_blob_bytes {
            // A binary blob is read at no size, so it is the ordinary skip;
            // only large text was left unevaluated.
            if binaries.contains(&oid) {
                oversized_binary += 1;
            } else {
                oversized_text += 1;
            }
            continue;
        }
        match name {
            Some(name) => entries.push((oid, name)),
            None => refused += 1,
        }
    }
    // A hash map's order is random; reports and stored evidence are not.
    entries.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(Enumeration {
        entries,
        refused_name_count: refused,
        missing_count: sizes.missing,
        oversized_text_count: oversized_text,
        oversized_binary_count: oversized_binary,
        truncation_note,
    })
}

/// The merge diffs of the listing: a merge is compared with its first parent
/// only. That still lists every blob a merge itself creates (a conflict
/// resolution), while a diff against every parent repeats the other side's
/// changes, a listing a hundred times larger on a merge-heavy history.
const MERGE_DIFF: &str = "--diff-merges=first-parent";
/// What Git before 2.31 understands instead. As complete, only larger.
const MERGE_DIFF_BEFORE_2_31: &str = "-m";

/// Each blob with the name it is first reported under, or `None` while every
/// name seen for it had to be refused.
type BlobNames = HashMap<String, Option<String>>;

/// Each blob with the first of its names that can be reported, or `None`
/// while every name seen for it had to be refused; with a note when the blob
/// budget stopped the listing.
///
/// The names come from `git log --all --raw -z --no-renames --no-abbrev`:
/// one NUL-delimited record per changed path with the blob it names, merge
/// commits included, since a merge can itself create a blob (a conflict
/// resolution). It is the listing that carries a name exactly:
/// `rev-list --objects` quotes nothing and ends a name at its first newline,
/// so from it a blob could be reported under a path that never existed.
/// A ref made straight onto a tree or a blob is outside that walk and is
/// read separately, so together they cover every blob a ref reaches.
///
/// The listing is streamed, never held whole: its size grows with the
/// history's length rather than with the blobs kept, and reading stops at the
/// budget.
fn list_names(
    target: &Path,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(BlobNames, Option<String>), String> {
    let (mut names, mut truncated) = match read_names(target, MERGE_DIFF, deadline, cancel)? {
        Some(listed) => listed,
        // Git before 2.31: `-m` is as complete, only larger.
        None => read_names(target, MERGE_DIFF_BEFORE_2_31, deadline, cancel)?
            .ok_or_else(|| UNAVAILABLE.to_owned())?,
    };
    add_tagged_names(target, &mut names, &mut truncated, deadline, cancel)?;
    Ok((names, truncated))
}

/// One reading of the name listing. `None` when Git wrote nothing and exited
/// with an error: an option it does not know.
fn read_names(
    target: &Path,
    merge_diff: &str,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<Option<(BlobNames, Option<String>)>, String> {
    check_cancel(cancel)?;
    let mut command = hardened_git_command(target);
    command
        .args([
            "log",
            "--all",
            "--raw",
            "-z",
            "--no-renames",
            "--no-abbrev",
            merge_diff,
            "--format=%x01%H",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| UNAVAILABLE.to_owned())?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;
    let reader = std::thread::spawn(move || {
        let mut names = BlobNames::new();
        let mut truncated = None;
        let mut records = 0usize;
        let mut stdout = BufReader::new(stdout);
        let mut record = Vec::new();
        let mut path = Vec::new();
        while read_token(&mut stdout, &mut record) {
            // A record starts with `:`, the first after a commit header with
            // a newline in front of it, and its path is the next token. Every
            // record consumes its path, kept or not, so the two stay paired.
            let Some(raw) = record
                .strip_prefix(b":")
                .or_else(|| record.strip_prefix(b"\n:"))
            else {
                continue;
            };
            records += 1;
            let blob = added_blob(raw);
            if !read_token(&mut stdout, &mut path) {
                break;
            }
            let Some(oid) = blob else {
                continue;
            };
            add_name(&mut names, oid, &path, &mut truncated);
            if truncated.is_some() {
                break;
            }
        }
        (names, truncated, records)
    });
    let status = wait_with_deadline(&mut child, deadline, cancel);
    let (names, truncated, records) = reader.join().map_err(|_| UNAVAILABLE)?;
    let succeeded = status?.is_some_and(|status| status.success());
    if records == 0 && !succeeded {
        return Ok(None);
    }
    // A listing stopped at the budget ends with Git's write failing; only
    // one read to its end had to succeed.
    if truncated.is_none() && !succeeded {
        return Err(UNAVAILABLE.into());
    }
    Ok(Some((names, truncated)))
}

/// One NUL-delimited token of a `-z` listing without its terminator. False at
/// the end of the stream.
fn read_token(stdout: &mut impl BufRead, token: &mut Vec<u8>) -> bool {
    token.clear();
    match stdout.read_until(0, token) {
        Ok(read) if read > 0 => {
            token.pop();
            true
        }
        _ => false,
    }
}

/// Keeps a blob under the first name it was seen with that can be reported,
/// and stops the listing at the blob budget.
fn add_name(names: &mut BlobNames, oid: &str, path: &[u8], truncated: &mut Option<String>) {
    if let Some(name) = names.get_mut(oid) {
        if name.is_none() {
            *name = reportable_name(path);
        }
        return;
    }
    names.insert(oid.to_owned(), reportable_name(path));
    if names.len() >= MAX_BLOBS {
        truncated
            .get_or_insert_with(|| format!("object budget of {MAX_BLOBS} distinct blobs reached"));
    }
}

/// The blobs that only a ref made straight onto a tree or a blob reaches.
/// `git log` walks commits, so such a ref adds nothing to its listing and its
/// blobs would be missed without a word. The tree is read with
/// `ls-tree -r -z`, whose names are exact bytes; a tagged blob has the one
/// name its ref gives it. A commit needs nothing here: a diff lists every
/// blob its tree adds over its first parent, and a root commit its whole tree.
fn add_tagged_names(
    target: &Path,
    names: &mut BlobNames,
    truncated: &mut Option<String>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(), String> {
    let listed = git_output(
        target,
        &[
            "for-each-ref",
            "--format=%(objecttype) %(*objecttype) %(*objectname) %(objectname) %(refname)",
        ],
        deadline,
        cancel,
    )?;
    for (kind, oid, name) in ref_targets(&listed)? {
        check_cancel(cancel)?;
        if kind == b"tree" {
            read_tree_names(target, &oid, names, truncated, deadline, cancel)?;
        } else if kind == b"blob" {
            add_name(names, &oid, &name, truncated);
        }
        if truncated.is_some() {
            break;
        }
    }
    Ok(())
}

/// A ref's target: what it finally names, the object id of that target, and
/// the ref's own name.
type RefTarget = (Vec<u8>, String, Vec<u8>);

/// Each ref of that listing with the kind and id of what it finally names, an
/// annotated tag read through to its target, and the ref's own name. A line
/// that is not such a record is an error, not a ref passed over: a ref read
/// wrong is a blob missed.
fn ref_targets(listed: &[u8]) -> Result<Vec<RefTarget>, String> {
    listed
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let mut fields = line.splitn(5, |byte| *byte == b' ');
            let kind = fields.next().unwrap_or(b"");
            let peeled_kind = fields.next().unwrap_or(b"");
            let peeled_oid = fields.next().unwrap_or(b"");
            let oid = fields.next().unwrap_or(b"");
            let name = fields.next().unwrap_or(b"");
            let (kind, oid) = if peeled_kind.is_empty() {
                (kind, oid)
            } else {
                (peeled_kind, peeled_oid)
            };
            is_object_id(oid).then(|| {
                (
                    kind.to_vec(),
                    String::from_utf8_lossy(oid).into_owned(),
                    name.to_vec(),
                )
            })
        })
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| UNAVAILABLE.to_owned())
}

/// The blobs of the tree an object names, recursively, each under its path
/// in that tree.
fn read_tree_names(
    target: &Path,
    oid: &str,
    names: &mut BlobNames,
    truncated: &mut Option<String>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<(), String> {
    check_cancel(cancel)?;
    let mut command = hardened_git_command(target);
    command
        .args(["ls-tree", "-r", "-z", oid])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| UNAVAILABLE.to_owned())?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;
    let reader = std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout.take(MAX_LIST_BYTES + 1));
        let mut entries = Vec::new();
        let mut record = Vec::new();
        let mut listed_bytes = 0u64;
        while read_token(&mut stdout, &mut record) {
            listed_bytes += record.len() as u64 + 1;
            if let Some(entry) = tree_blob(&record) {
                entries.push(entry);
            }
        }
        (entries, listed_bytes > MAX_LIST_BYTES)
    });
    let status = wait_with_deadline(&mut child, deadline, cancel);
    let (entries, over_limit) = reader.join().map_err(|_| UNAVAILABLE)?;
    for (oid, path) in entries {
        add_name(names, &oid, &path, truncated);
        if truncated.is_some() {
            break;
        }
    }
    let succeeded = status?.is_some_and(|status| status.success());
    // Reading past the listing bound refuses the whole enumeration, however
    // Git exited; the budget the caller set is its own choice, so only that
    // may tolerate Git's later write failing against a full pipe.
    if over_limit || (truncated.is_none() && !succeeded) {
        return Err(UNAVAILABLE.into());
    }
    Ok(())
}

/// The oversized blobs that are binary, from the first bytes of each. Each
/// blob is still drained whole to keep Git's stream aligned, so the probing
/// stops at `MAX_PROBE_BYTES`; what is left unprobed counts as text, which
/// can only over-report.
fn binary_heads(
    target: &Path,
    oids: Vec<String>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<HashSet<String>, String> {
    if oids.is_empty() {
        return Ok(HashSet::new());
    }
    check_cancel(cancel)?;
    let mut command = hardened_git_command(target);
    command
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| UNAVAILABLE.to_owned())?;
    let mut stdin = child.stdin.take().ok_or(UNAVAILABLE)?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;
    let writer = std::thread::spawn(move || {
        for oid in oids {
            if writeln!(stdin, "{oid}").is_err() {
                break;
            }
        }
    });
    let reader = std::thread::spawn(move || read_binary_heads(BufReader::new(stdout)));
    let status = wait_with_deadline(&mut child, deadline, cancel);
    let binaries = reader.join().map_err(|_| UNAVAILABLE)?;
    let _ = writer.join();
    // What Git did not answer counts as text: the conservative side.
    status?;
    Ok(binaries)
}

const PROBE_BYTES: usize = 8192;

/// The objects of a `cat-file --batch` stream that are binary by their first
/// bytes, read from the stream without keeping a blob.
fn read_binary_heads(mut stdout: impl BufRead) -> HashSet<String> {
    let mut binaries = HashSet::new();
    let mut drained = 0u64;
    while drained < MAX_PROBE_BYTES {
        let mut header = String::new();
        if stdout.read_line(&mut header).unwrap_or(0) == 0 {
            break;
        }
        let mut fields = header.trim_end().split(' ');
        let (Some(oid), Some(kind), Some(size)) = (fields.next(), fields.next(), fields.next())
        else {
            // `<oid> missing` has no body.
            continue;
        };
        let Ok(size) = size.parse::<u64>() else {
            break;
        };
        let mut probe = [0u8; PROBE_BYTES];
        let want = size.min(PROBE_BYTES as u64) as usize;
        if stdout.read_exact(&mut probe[..want]).is_err() {
            break;
        }
        if kind == "blob" && !crate::fs_utils::is_text_head(&probe[..want]) {
            binaries.insert(oid.to_owned());
        }
        // The rest of the body plus its unconditional trailing LF.
        let Some(rest) = size
            .checked_sub(want as u64)
            .and_then(|rest| rest.checked_add(1))
        else {
            break;
        };
        if !drain(&mut stdout, rest) {
            break;
        }
        drained += size;
    }
    binaries
}

/// How the per-blob limit reads in a coverage note: whole mebibytes when it
/// is one, kilobytes otherwise.
fn blob_limit_label(max_blob_bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if max_blob_bytes.is_multiple_of(MIB) {
        format!("{} MiB", max_blob_bytes / MIB)
    } else {
        format!("{} KB", max_blob_bytes / 1024)
    }
}

/// The blob a `--raw` record names, when it is one: not a deletion (its new
/// object is all zeroes) and not a gitlink (mode `160000` names a commit).
fn added_blob(record: &[u8]) -> Option<&str> {
    let mut fields = record.split(|byte| *byte == b' ');
    let _old_mode = fields.next()?;
    let new_mode = fields.next()?;
    let _old_oid = fields.next()?;
    let new_oid = fields.next()?;
    let status = fields.next()?;
    (new_mode != b"160000" && status.first() != Some(&b'D') && is_object_id(new_oid))
        .then(|| std::str::from_utf8(new_oid).ok())
        .flatten()
}

/// The blob an `ls-tree -z` record names with its path in the tree; `None`
/// for anything else, a gitlink included.
fn tree_blob(record: &[u8]) -> Option<(String, Vec<u8>)> {
    let tab = record.iter().position(|byte| *byte == b'\t')?;
    let (head, path) = record.split_at(tab);
    let mut fields = head.split(|byte| *byte == b' ');
    let _mode = fields.next()?;
    let kind = fields.next()?;
    let oid = fields.next()?;
    (kind == b"blob" && is_object_id(oid)).then(|| {
        (
            String::from_utf8_lossy(oid).into_owned(),
            path[1..].to_vec(),
        )
    })
}

/// A full object id as Git prints it: 40 hexadecimal characters, or 64 in a
/// repository that hashes with SHA-256.
fn is_object_id(id: &[u8]) -> bool {
    matches!(id.len(), 40 | 64) && id.iter().all(u8::is_ascii_hexdigit)
}

/// A name a historical artifact can be reported under: valid UTF-8 with no
/// control character. Anything else would be shown as a path that is not the
/// real one, so it is counted as not evaluated instead.
fn reportable_name(path: &[u8]) -> Option<String> {
    let name = std::str::from_utf8(path).ok()?;
    (!name.is_empty() && !name.chars().any(char::is_control)).then(|| name.to_owned())
}

/// Blob sizes from one `cat-file --batch-check`, with how many of the objects
/// asked about the repository does not have. A blob over the limit is counted
/// without ever being fetched.
struct ObjectSizes {
    sizes: HashMap<String, u64>,
    missing: usize,
}

fn object_sizes(
    target: &Path,
    oids: impl IntoIterator<Item = String>,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<ObjectSizes, String> {
    let oids: Vec<String> = oids.into_iter().collect();
    if oids.is_empty() {
        return Ok(ObjectSizes {
            sizes: HashMap::new(),
            missing: 0,
        });
    }
    check_cancel(cancel)?;
    let mut command = hardened_git_command(target);
    command
        .args([
            "cat-file",
            "--batch-check=%(objectname) %(objecttype) %(objectsize)",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| UNAVAILABLE.to_owned())?;
    let mut stdin = child.stdin.take().ok_or(UNAVAILABLE)?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;
    let writer = std::thread::spawn(move || {
        for oid in &oids {
            if writeln!(stdin, "{oid}").is_err() {
                break;
            }
        }
    });
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_LIST_BYTES + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let status = wait_with_deadline(&mut child, deadline, cancel);
    let bytes = reader
        .join()
        .map_err(|_| UNAVAILABLE)?
        .map_err(|_| UNAVAILABLE)?;
    let _ = writer.join();
    if !status?.is_some_and(|status| status.success()) || bytes.len() as u64 > MAX_LIST_BYTES {
        return Err(UNAVAILABLE.into());
    }
    // `<oid> missing` is what a partial clone answers for a blob it never
    // fetched. Lazy fetching is off, so nothing is downloaded to size one.
    let mut sizes = HashMap::new();
    let mut missing = 0usize;
    for line in String::from_utf8_lossy(&bytes).lines() {
        let mut fields = line.split(' ');
        let (Some(oid), Some(kind)) = (fields.next(), fields.next()) else {
            continue;
        };
        if kind == "missing" {
            missing += 1;
        } else if kind == "blob" {
            if let Some(size) = fields.next().and_then(|size| size.parse().ok()) {
                sizes.insert(oid.to_owned(), size);
            }
        }
    }
    Ok(ObjectSizes { sizes, missing })
}

/// The coverage note for blobs over the limit. The limit cannot be raised
/// past the scan's text budget, so the note does not offer what it cannot.
fn oversized_note(count: usize, max_blob_bytes: u64) -> String {
    let remedy = if max_blob_bytes == MAX_TOTAL_BYTES {
        format!(
            "; {} is the most a history scan reads",
            blob_limit_label(MAX_TOTAL_BYTES)
        )
    } else {
        "; raise the limit with --max-file-size to evaluate them".to_owned()
    };
    format!(
        "{count} blob(s) over the {} limit were not evaluated{remedy}",
        blob_limit_label(max_blob_bytes)
    )
}

/// How many blobs the reader may queue ahead of the scanner for a size cap:
/// enough to fill `READ_AHEAD_BYTES`, no more than at the default cap and
/// never fewer than one.
fn read_ahead_slots(max_blob_bytes: u64) -> usize {
    (READ_AHEAD_BYTES / max_blob_bytes.max(1)).clamp(1, READ_AHEAD_BLOBS as u64) as usize
}

/// Spawn `git cat-file --batch` with a writer thread feeding every candidate
/// oid and a reader thread parsing the response stream into whole blobs.
/// Blobs over `max_blob_bytes` are drained unread: the size check already
/// leaves them out, and this keeps the stream aligned should it ever list one.
///
/// The reader enforces the protocol (header, exactly `size` bytes, LF) so the
/// stream can never desynchronize; the main thread enforces budgets and kills
/// the child on expiry, which ends both threads through closed pipes.
struct BatchReader {
    child: Child,
    receiver: Option<Receiver<Result<Option<HistoryBlob>, String>>>,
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
    target: &Path,
    by_oid: &HashMap<String, String>,
    max_blob_bytes: u64,
) -> Result<BatchReader, String> {
    let mut command = hardened_git_command(target);
    command
        .arg("cat-file")
        .args(["--batch", "--buffer"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().map_err(|_| UNAVAILABLE.to_owned())?;
    let stdin = child.stdin.take().ok_or(UNAVAILABLE)?;
    let stdout = child.stdout.take().ok_or(UNAVAILABLE)?;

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
    // At most `read_ahead_slots` blobs at the limit, plus the
    // reader/consumer's current one.
    let (sender, receiver) =
        mpsc::sync_channel::<Result<Option<HistoryBlob>, String>>(read_ahead_slots(max_blob_bytes));
    let reader = std::thread::spawn(move || {
        let mut stdout = BufReader::new(stdout);
        loop {
            let mut header = String::new();
            match stdout.read_line(&mut header) {
                Ok(0) => break,
                Err(_) => {
                    let _ = sender.send(Err("Git history blob stream could not be read".into()));
                    break;
                }
                Ok(_) => {}
            }
            let header = header.trim_end();
            let Some((oid, rest)) = header.split_once(' ') else {
                let _ = sender.send(Err("Malformed Git history blob header".into()));
                break;
            };
            // `<oid> missing` (gitlink commits from submodules) has no body.
            let Some((kind, size_text)) = rest.split_once(' ') else {
                if sender.send(Ok(None)).is_err() {
                    break;
                }
                continue;
            };
            let Ok(size) = size_text.parse::<u64>() else {
                let _ = sender.send(Err("Malformed Git history blob size".into()));
                break;
            };
            if kind != "blob" || size > max_blob_bytes {
                // Content plus the unconditional trailing LF, so the stream
                // stays aligned on the next header.
                if size
                    .checked_add(1)
                    .is_none_or(|size| !drain(&mut stdout, size))
                {
                    let _ = sender.send(Err("Incomplete Git history object body".into()));
                    break;
                }
                if sender.send(Ok(None)).is_err() {
                    break;
                }
                continue;
            }
            let mut bytes = vec![0u8; size as usize];
            if stdout.read_exact(&mut bytes).is_err() {
                let _ = sender.send(Err("Incomplete Git history blob body".into()));
                break;
            }
            if !drain(&mut stdout, 1) {
                let _ = sender.send(Err("Incomplete Git history blob terminator".into()));
                break;
            }
            if let Some(path) = paths.get(oid) {
                if sender
                    .send(Ok(Some(HistoryBlob {
                        oid: oid.into(),
                        path: path.clone(),
                        bytes,
                    })))
                    .is_err()
                {
                    break;
                }
            }
        }
    });

    // Both threads own their pipe ends; the join handles live in this scope
    // only so a spawn failure cannot leak a process. Killing the child (the
    // main thread's budget path) closes both pipes and ends both threads.
    Ok(BatchReader {
        child,
        receiver: Some(receiver),
        writer: Some(writer),
        reader: Some(reader),
    })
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

fn wait_with_deadline(
    child: &mut Child,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<Option<std::process::ExitStatus>, String> {
    let status = loop {
        if cancel.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("history scan cancelled".into());
        }
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    if status.is_none() {
        return Err(UNAVAILABLE.into());
    }
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // The AWS access-key rule has no entropy floor or keyword requirement, so
    // a synthetic key fires without fighting the placeholder filter.
    const LEAKED_KEY: &str = "AKIAZ9X8W7U6T5S4R3Q2";

    // A second well-formed key of the same rule, distinct from the first.
    const SECOND_KEY: &str = "AKIAZ9X8W7U6T5S4R3Q3";

    #[test]
    fn pre_cancelled_history_never_starts_git_work() {
        let root = repository_with_leak();
        let cancelled = std::sync::atomic::AtomicBool::new(true);
        let error = scan_history_secrets_cancellable(
            root.path(),
            false,
            &cancelled,
            DEFAULT_MAX_BLOB_BYTES,
        )
        .unwrap_err();
        assert!(error.contains("cancelled"));
    }

    #[test]
    #[cfg(unix)]
    fn cancellation_during_git_wait_kills_and_reaps_child_without_waiting_for_deadline() {
        let mut child = std::process::Command::new("sleep")
            .arg("10")
            .spawn()
            .unwrap();
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let started = Instant::now();
        let error = std::thread::scope(|scope| {
            scope.spawn(|| {
                std::thread::sleep(Duration::from_millis(50));
                cancelled.store(true, Ordering::SeqCst);
            });
            wait_with_deadline(
                &mut child,
                Instant::now() + Duration::from_secs(3),
                &cancelled,
            )
            .unwrap_err()
        });
        assert!(error.contains("cancelled"));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(child.try_wait().unwrap().is_some());
    }

    #[test]
    fn blob_reader_applies_backpressure_and_drop_releases_blocked_producer() {
        let root = tempfile::tempdir().unwrap();
        git(root.path(), &["init", "-b", "main"]);
        git(root.path(), &["config", "user.name", "History test"]);
        git(
            root.path(),
            &["config", "user.email", "history-test@example.invalid"],
        );
        // More blobs than the reader may queue ahead, so an unconsumed
        // reader has to block rather than drain the repository.
        for i in 0..READ_AHEAD_BLOBS + 8 {
            fs::write(
                root.path().join(format!("blob-{i}.txt")),
                format!("{i}\n{}", "inert fixture text\n".repeat(16000)),
            )
            .unwrap();
        }
        git(root.path(), &["add", "."]);
        git(
            root.path(),
            &["commit", "-m", "inert bounded queue fixture"],
        );
        let cancel = AtomicBool::new(false);
        let candidates = enumerate_history_blobs(
            root.path(),
            Instant::now() + Duration::from_secs(10),
            &cancel,
            DEFAULT_MAX_BLOB_BYTES,
        )
        .unwrap();
        let mut batch = spawn_batch_reader(
            root.path(),
            &candidates.entries.into_iter().collect(),
            DEFAULT_MAX_BLOB_BYTES,
        )
        .unwrap();
        std::thread::sleep(Duration::from_secs(1));
        assert!(
            batch.child.try_wait().unwrap().is_none(),
            "Git drained all blobs without a consumer; queue was not bounded"
        );
        let started = Instant::now();
        drop(batch);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "dropping a full queue failed to release the producer"
        );
    }

    #[test]
    fn a_blob_exceeding_finding_allowance_is_not_counted_as_covered() {
        let root = tempfile::tempdir().unwrap();
        git(root.path(), &["init", "-b", "main"]);
        git(root.path(), &["config", "user.name", "History test"]);
        git(
            root.path(),
            &["config", "user.email", "history-test@example.invalid"],
        );
        fs::write(
            root.path().join("too-many.txt"),
            format!("AWS_ACCESS_KEY_ID={LEAKED_KEY}\n").repeat(MAX_FINDINGS + 1),
        )
        .unwrap();
        git(root.path(), &["add", "."]);
        git(root.path(), &["commit", "-m", "inert over-budget fixture"]);
        let outcome = scan_history_secrets_with_options(root.path(), false).unwrap();
        assert!(outcome.truncated);
        assert_eq!(
            outcome.blobs_scanned, 0,
            "a blob rejected by the allowance cannot be covered"
        );
        assert_eq!(outcome.blobs_skipped, 1);
        assert!(outcome.blobs.is_empty());
    }

    fn git(root: &Path, args: &[&str]) -> String {
        crate::git_context::tests::git(root, args)
    }

    fn repository_with_leak() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        fs::create_dir(temp.path().join("src")).unwrap();
        // Committed, then deleted: exactly the working-tree scan's blind spot.
        fs::write(
            temp.path().join("src/deploy.sh"),
            format!("#!/bin/sh\nexport AWS_ACCESS_KEY_ID={LEAKED_KEY}\n"),
        )
        .unwrap();
        fs::write(temp.path().join("src/app.js"), "console.log('clean');\n").unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "leak"]);
        fs::remove_file(temp.path().join("src/deploy.sh")).unwrap();
        git(temp.path(), &["add", "-A"]);
        git(temp.path(), &["commit", "-m", "remove leak"]);
        temp
    }

    #[test]
    fn a_blob_a_partial_clone_never_fetched_is_reported_not_evaluated() {
        let origin = repository_with_leak();
        // A local upload-pack only advertises filtering when asked to.
        git(origin.path(), &["config", "uploadpack.allowFilter", "true"]);
        let clone = tempfile::tempdir().unwrap();
        let work = clone.path().join("work");
        let cloned = std::process::Command::new("git")
            .args(["clone", "--quiet", "--filter=blob:none", "--no-checkout"])
            .arg(format!("file://{}", origin.path().display()))
            .arg(&work)
            .status()
            .unwrap();
        assert!(cloned.success(), "a blobless clone is the fixture");
        // Its promisor remote goes as well: nothing can then fetch what the
        // clone lacks, whatever the Git version running the scan.
        git(&work, &["remote", "remove", "origin"]);

        let cancel = AtomicBool::new(false);
        let (outcome, _) = scan_history_secrets_bounded(
            &work,
            Instant::now() + Duration::from_secs(30),
            false,
            &cancel,
            DEFAULT_MAX_BLOB_BYTES,
        )
        .unwrap();

        // The leak is in this history and was not read: said, not dropped.
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.blobs_scanned, 0);
        assert_eq!(outcome.blobs_skipped, 2);
        assert!(outcome.truncated, "{:?}", outcome.limit_note);
        assert_eq!(
            outcome.limit_note.as_deref(),
            Some(
                "2 blob(s) this repository does not contain (a partial clone that has not fetched them) were not evaluated"
            )
        );
    }

    #[test]
    fn deleted_secrets_remain_visible_in_history() {
        let temp = repository_with_leak();
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");

        assert!(
            outcome
                .findings
                .iter()
                .any(|finding| finding.rule_id == "aws-access-key-id"
                    && finding.file_path == "src/deploy.sh"),
            "the deleted key must be reported at its historical path"
        );
        assert!(!outcome.truncated);
        assert!(outcome.blobs_scanned >= 2);

        // The leak itself never crosses the boundary: match text and context
        // are redacted exactly as a working-tree finding would be.
        for finding in &outcome.findings {
            assert!(!finding.match_text.contains(LEAKED_KEY));
            assert!(!finding.context.contains(LEAKED_KEY));
        }
    }

    #[test]
    #[cfg(unix)]
    fn historical_paths_preserve_filename_whitespace() {
        let root = repository_with_leak();
        let historical_path = " spaced.env ";
        fs::write(
            root.path().join(historical_path),
            format!("key={LEAKED_KEY}\n"),
        )
        .unwrap();
        git(root.path(), &["add", "."]);
        git(root.path(), &["commit", "-m", "inert whitespace filename"]);
        let outcome = scan_history_secrets_with_options(root.path(), false).unwrap();
        let finding = outcome
            .findings
            .iter()
            .find(|finding| finding.file_path == historical_path)
            .expect("Git historical paths must preserve their exact filename");
        let oid = &outcome.finding_blob_ids[&finding.id];
        assert!(outcome
            .blobs
            .iter()
            .any(|blob| &blob.oid == oid && blob.path == historical_path));
    }

    #[test]
    fn a_directory_without_git_is_an_error_not_an_empty_answer() {
        let temp = tempfile::tempdir().unwrap();
        assert!(scan_history_secrets_with_options(temp.path(), false).is_err());
    }

    #[test]
    fn an_oversized_blob_is_not_evaluated_or_reported_as_clean() {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        let mut content = "A".repeat(DEFAULT_MAX_BLOB_BYTES as usize);
        content.push_str(&format!("\nAWS_ACCESS_KEY_ID={LEAKED_KEY}\n"));
        fs::write(temp.path().join("oversized.env"), content).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "oversized blob"]);

        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.blobs_scanned, 0);
        assert_eq!(outcome.blobs_skipped, 1);
        assert_eq!(outcome.filtered_oversized_blob_count, 1);
        assert!(outcome.truncated, "an unevaluated blob is not a clean scan");
        assert!(
            outcome.limit_note.as_deref().is_some_and(
                |note| note.contains("1 blob(s) over the 1 MiB limit were not evaluated")
            )
        );
        assert!(outcome.blobs.is_empty());
    }

    #[test]
    fn an_oversized_binary_blob_is_the_ordinary_skip_not_unevaluated() {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        // Over the limit and binary: bytes that are not UTF-8, the rule a
        // whole blob is read by. Read at no size, so a font committed once
        // must not make every history scan incomplete.
        let font = vec![0xffu8; DEFAULT_MAX_BLOB_BYTES as usize + 16];
        fs::write(temp.path().join("font.ttf"), font).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "oversized binary blob"]);

        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.blobs_scanned, 0);
        assert_eq!(outcome.blobs_skipped, 1);
        assert_eq!(outcome.filtered_oversized_blob_count, 0);
        assert!(!outcome.truncated, "{:?}", outcome.limit_note);
        assert!(outcome.limit_note.is_none());
    }

    #[test]
    fn a_blob_created_by_a_merge_commit_is_scanned() {
        // A merge can itself add content (a conflict resolution). Diffing it
        // against its first parent is what lists that blob at all.
        let temp = repository_with_leak();
        git(temp.path(), &["checkout", "-q", "-b", "side"]);
        fs::write(temp.path().join("side.txt"), "inert\n").unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "side"]);
        git(temp.path(), &["checkout", "-q", "main"]);
        fs::write(temp.path().join("main.txt"), "inert\n").unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "main"]);
        git(
            temp.path(),
            &["merge", "-q", "--no-ff", "--no-commit", "side"],
        );
        fs::write(
            temp.path().join("resolved.env"),
            format!("AWS_ACCESS_KEY_ID={SECOND_KEY}\n"),
        )
        .unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "merge"]);

        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(
            outcome
                .findings
                .iter()
                .any(|finding| finding.file_path == "resolved.env"),
            "{:?}",
            outcome
                .findings
                .iter()
                .map(|finding| &finding.file_path)
                .collect::<Vec<_>>()
        );
        assert!(!outcome.truncated, "{:?}", outcome.limit_note);
    }

    #[test]
    fn a_listing_option_git_does_not_know_is_refused_and_the_older_one_read() {
        let temp = repository_with_leak();
        let cancel = AtomicBool::new(false);
        let deadline = Instant::now() + Duration::from_secs(30);
        let refused = read_names(temp.path(), "--no-such-merge-option", deadline, &cancel)
            .expect("a refused option is not a failed scan");
        assert!(refused.is_none());
        let (names, truncated) = read_names(temp.path(), MERGE_DIFF_BEFORE_2_31, deadline, &cancel)
            .expect("the older listing reads")
            .expect("it is not refused");
        assert!(truncated.is_none());
        assert!(
            names
                .values()
                .any(|name| name.as_deref() == Some("src/deploy.sh")),
            "{names:?}"
        );
    }

    #[test]
    fn oversized_blobs_are_binary_only_by_bytes_that_cannot_be_text() {
        use super::read_binary_heads;
        let oid = |n: u8| format!("{n:040x}");
        let mut stream = Vec::new();
        let object = |n: u8, kind: &str, body: &[u8], stream: &mut Vec<u8>| {
            stream.extend_from_slice(format!("{} {kind} {}\n", oid(n), body.len()).as_bytes());
            stream.extend_from_slice(body);
            stream.push(b'\n');
        };
        // Text whose head is cut inside a multibyte character.
        let text = "€".repeat(6000);
        object(1, "blob", text.as_bytes(), &mut stream);
        // Binary from its second byte.
        let binary: Vec<u8> = std::iter::repeat_n([0u8, 0x9f, 0x92, 0x96], 3000)
            .flatten()
            .collect();
        object(2, "blob", &binary, &mut stream);
        // Not a blob, then one with no body at all.
        object(3, "tree", &[0u8; 10], &mut stream);
        stream.extend_from_slice(format!("{} missing\n", oid(4)).as_bytes());
        let binaries = read_binary_heads(std::io::Cursor::new(stream));
        assert_eq!(binaries, HashSet::from([oid(2)]));
    }

    #[test]
    fn non_utf8_blobs_remain_skipped_without_making_coverage_incomplete() {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        fs::write(temp.path().join("binary.bin"), [0xff, 0x00, 0xfe]).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "binary blob"]);

        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(outcome.findings.is_empty());
        assert_eq!(outcome.blobs_scanned, 0);
        assert_eq!(outcome.blobs_skipped, 1);
        assert!(!outcome.truncated);
        assert!(outcome.limit_note.is_none());
    }

    #[test]
    fn clean_history_reports_nothing_and_scans_blobs() {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        fs::write(temp.path().join("README.md"), "nothing to see\n").unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "initial"]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(outcome.findings.is_empty());
        assert!(outcome.blobs_scanned >= 1);
        assert!(!outcome.truncated);
    }

    #[test]
    fn same_blob_under_two_paths_is_scanned_once() {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        let content = format!("token={LEAKED_KEY}\n");
        fs::create_dir(temp.path().join("a")).unwrap();
        fs::write(temp.path().join("a/key.env"), &content).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "first path"]);
        fs::create_dir(temp.path().join("b")).unwrap();
        fs::write(temp.path().join("b/key.env"), &content).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "same content, second path"]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        let paths: Vec<&str> = outcome
            .findings
            .iter()
            .map(|finding| finding.file_path.as_str())
            .collect();
        assert_eq!(paths.len(), 1, "one distinct blob is one finding");
    }

    #[test]
    fn a_leak_surviving_edits_around_it_is_one_finding() {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        let leak = format!("key = {LEAKED_KEY}\n");
        fs::write(temp.path().join("settings.py"), &leak).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "leak"]);
        // Two further revisions of the same file, leak untouched: three
        // distinct blobs, one credential, one finding.
        fs::write(temp.path().join("settings.py"), format!("header()\n{leak}")).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "edit above the leak"]);
        fs::write(
            temp.path().join("settings.py"),
            format!("header()\n{leak}footer()\n"),
        )
        .unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "edit below the leak"]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(
            outcome.blobs_scanned >= 3,
            "three distinct blobs were scanned"
        );
        assert_eq!(outcome.findings.len(), 1);
        assert_eq!(outcome.findings[0].file_path, "settings.py");
        // The reported position comes from the first revision enumerated, so
        // the line is whichever blob git listed first — not asserted, because
        // it legitimately varies with traversal order.
    }

    #[test]
    fn two_different_credentials_in_one_file_stay_two_findings() {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        // Two keys of one rule in one file redact to the same text; only the
        // credentials themselves tell the findings apart. Each needs its own
        // rotation, so neither may be dropped as a revision of the other.
        let keys = format!("first={LEAKED_KEY}\nsecond={SECOND_KEY}\n");
        fs::write(temp.path().join("keys.env"), &keys).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "two keys"]);
        // A later revision keeps both: still one finding per credential.
        fs::write(temp.path().join("keys.env"), format!("# edited\n{keys}")).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "edit"]);
        let outcome = scan_history_secrets_with_options(temp.path(), true).expect("history scan");
        assert_eq!(
            outcome.findings.len(),
            2,
            "{:?}",
            outcome
                .findings
                .iter()
                .map(|finding| &finding.line)
                .collect::<Vec<_>>()
        );
        let mut validated = outcome
            .raw_secrets
            .iter()
            .map(|secret| secret.value.as_str())
            .collect::<Vec<_>>();
        validated.sort();
        let mut expected = vec![LEAKED_KEY, SECOND_KEY];
        expected.sort();
        assert_eq!(
            validated, expected,
            "each credential is validated in its own right"
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_name_that_is_not_utf8_is_counted_not_reported_under_an_invented_path() {
        let temp = repository_with_leak();
        let name = temp
            .path()
            .join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"keys-\xff.env"));
        if let Err(error) = fs::write(&name, format!("key={LEAKED_KEY}\n")) {
            // Filesystems such as APFS reject names that are not valid UTF-8
            // (EILSEQ), so the raw-byte path this test pins cannot exist
            // there; the Linux CI still exercises it for real.
            if error.raw_os_error() == Some(92) {
                return;
            }
            panic!("could not create the invalid-utf-8 fixture: {error}");
        }
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "invalid utf-8 name"]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(
            outcome
                .findings
                .iter()
                .all(|finding| finding.file_path == "src/deploy.sh"),
            "{:?}",
            outcome
                .findings
                .iter()
                .map(|finding| &finding.file_path)
                .collect::<Vec<_>>()
        );
        assert_eq!(outcome.blobs_skipped, 1);
        assert!(outcome.truncated);
        assert!(
            outcome.limit_note.as_deref().is_some_and(|note| note
                .contains("1 blob(s) with a name that is not plain UTF-8 text were not evaluated")),
            "{:?}",
            outcome.limit_note
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_name_with_a_newline_is_counted_not_reported_as_a_shorter_path() {
        // A line-based listing would have reported this blob as "secret".
        let temp = repository_with_leak();
        let name = "secret\nAWS_ACCESS_KEY_ID.env";
        fs::write(
            temp.path().join(name),
            format!("AWS_ACCESS_KEY_ID={LEAKED_KEY}\n"),
        )
        .unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "newline name"]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(
            outcome
                .findings
                .iter()
                .all(|finding| finding.file_path == "src/deploy.sh"),
            "{:?}",
            outcome
                .findings
                .iter()
                .map(|finding| &finding.file_path)
                .collect::<Vec<_>>()
        );
        assert_eq!(outcome.blobs_skipped, 1);
        assert!(outcome.truncated, "{:?}", outcome.limit_note);
        assert!(outcome
            .limit_note
            .as_deref()
            .is_some_and(|note| note.contains("not plain UTF-8 text")));
    }

    #[test]
    fn a_blob_with_a_non_ascii_name_is_scanned_under_its_real_name() {
        // The listing is NUL-delimited and quotes nothing, so a non-ASCII
        // name arrives as its exact bytes and the blob is evaluated.
        let temp = repository_with_leak();
        let name = "clés-部署.env";
        fs::write(
            temp.path().join(name),
            format!("AWS_ACCESS_KEY_ID={LEAKED_KEY}\n"),
        )
        .unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "non-ascii name"]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(
            outcome
                .findings
                .iter()
                .any(|finding| finding.file_path == name),
            "{:?}",
            outcome
                .findings
                .iter()
                .map(|finding| &finding.file_path)
                .collect::<Vec<_>>()
        );
        assert!(outcome.blobs.iter().any(|blob| blob.path == name));
        assert!(outcome.limit_note.is_none(), "{:?}", outcome.limit_note);
        assert!(!outcome.truncated, "{:?}", outcome.limit_note);
    }

    #[test]
    #[cfg(unix)]
    fn a_blob_renamed_off_a_refused_name_is_scanned_under_the_clean_one() {
        // One blob under a refused name first and a clean one later is
        // scanned under the clean one, and counted once either way.
        let temp = repository_with_leak();
        let refused = temp.path().join("secret\nline.env");
        fs::write(&refused, format!("AWS_ACCESS_KEY_ID={LEAKED_KEY}\n")).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "refused name"]);
        fs::rename(&refused, temp.path().join("renamed.env")).unwrap();
        git(temp.path(), &["add", "-A"]);
        git(temp.path(), &["commit", "-m", "renamed"]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(
            outcome
                .findings
                .iter()
                .any(|finding| finding.file_path == "renamed.env"),
            "{:?}",
            outcome
                .findings
                .iter()
                .map(|finding| &finding.file_path)
                .collect::<Vec<_>>()
        );
        assert!(!outcome.truncated, "{:?}", outcome.limit_note);
    }

    #[test]
    fn a_name_is_reportable_only_as_plain_utf8_text() {
        use super::reportable_name;
        assert_eq!(
            reportable_name("clés-部署.env".as_bytes()).as_deref(),
            Some("clés-部署.env")
        );
        // A control character would break a line of text or hide in a
        // report, invalid bytes are no name text can hold, and no name is
        // no path.
        for refused in ["a\nb.env", "a\rb", "a\tb", "a\u{1b}[31mb", "a\u{7f}b", ""] {
            assert_eq!(reportable_name(refused.as_bytes()), None, "{refused:?}");
        }
        assert_eq!(reportable_name(b"keys-\xff.env"), None);
    }

    #[test]
    fn a_raw_record_names_its_blob_unless_it_is_a_deletion_or_a_gitlink() {
        use super::added_blob;
        const BLOB: &str = "78981922613b2afb6025042ff6bd878ac1994e85";
        const NONE: &str = "0000000000000000000000000000000000000000";
        // A repository that hashes with SHA-256 prints 64 characters.
        const SHA256_BLOB: &str =
            "7bfe06a11d3517f953e948483823d5525932fe7f12e5f6106aa02cfc4ed8f8d9";
        const SHA256_NONE: &str =
            "0000000000000000000000000000000000000000000000000000000000000000";
        for status in ["A", "M", "T"] {
            let record = format!("100644 100644 {NONE} {BLOB} {status}");
            assert_eq!(added_blob(record.as_bytes()), Some(BLOB));
        }
        assert_eq!(
            added_blob(format!("100644 100644 {SHA256_NONE} {SHA256_BLOB} A").as_bytes()),
            Some(SHA256_BLOB)
        );
        for record in [
            format!("100644 000000 {BLOB} {NONE} D"),
            format!("000000 160000 {NONE} {BLOB} A"),
            // 40 or 64: nothing else is an object id.
            format!("100644 100644 {NONE} {} A", &BLOB[1..]),
            format!("100644 100644 {NONE} {BLOB}f A"),
        ] {
            assert_eq!(added_blob(record.as_bytes()), None, "{record}");
        }
    }

    #[test]
    fn a_repository_that_hashes_with_sha256_is_scanned() {
        let temp = tempfile::tempdir().unwrap();
        let status = hardened_git_command(temp.path())
            .args(["init", "-q", "--object-format=sha256"])
            .stderr(Stdio::null())
            .status()
            .unwrap();
        // Git before 2.29 cannot make one.
        if !status.success() {
            return;
        }
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        fs::write(
            temp.path().join("secret.env"),
            format!("AWS_ACCESS_KEY_ID={LEAKED_KEY}\n"),
        )
        .unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-q", "-m", "leak"]);
        assert_eq!(
            git(temp.path(), &["rev-parse", "HEAD"]).len(),
            64,
            "the fixture must be a SHA-256 repository"
        );
        let outcome = scan_history_secrets_with_options(temp.path(), false).unwrap();
        assert_eq!(outcome.blobs_scanned, 1);
        assert!(
            outcome
                .findings
                .iter()
                .any(|finding| finding.rule_id == "aws-access-key-id"
                    && finding.file_path == "secret.env"),
            "{:?}",
            outcome.findings
        );
        assert!(!outcome.truncated);
    }

    #[test]
    fn a_tag_made_straight_onto_a_tree_is_scanned_under_its_paths() {
        let temp = repository_with_leak();
        // A build pinned by tagging its tree: no commit ever names it, so
        // the commit log does not list what it holds. Distinct content makes
        // a distinct blob, one per tree.
        let mut trees = Vec::new();
        for (path, key) in [("pinned.env", LEAKED_KEY), ("released.env", SECOND_KEY)] {
            fs::write(temp.path().join(path), format!("key={key}\n")).unwrap();
            let blob = git(temp.path(), &["hash-object", "-w", path]);
            git(
                temp.path(),
                &[
                    "update-index",
                    "--add",
                    "--cacheinfo",
                    &format!("100644,{blob},{path}"),
                ],
            );
            trees.push(git(temp.path(), &["write-tree"]));
        }
        git(temp.path(), &["tag", "pinned", &trees[0]]);
        // The annotated form names a tag object, which names the tree.
        git(
            temp.path(),
            &["tag", "-a", "-m", "pinned release", "released", &trees[1]],
        );
        let log = git(temp.path(), &["log", "--all", "--raw", "--no-abbrev"]);
        assert!(!log.contains("pinned.env") && !log.contains("released.env"));
        let outcome = scan_history_secrets_with_options(temp.path(), false).unwrap();
        for path in ["pinned.env", "released.env"] {
            assert!(
                outcome
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == "aws-access-key-id"
                        && finding.file_path == path),
                "{path}: {:?}",
                outcome.findings
            );
        }
        assert!(!outcome.truncated);
    }

    #[test]
    fn a_tag_made_straight_onto_a_blob_is_scanned_under_its_ref() {
        let temp = repository_with_leak();
        fs::write(temp.path().join("loose.env"), format!("key={LEAKED_KEY}\n")).unwrap();
        let blob = git(temp.path(), &["hash-object", "-w", "loose.env"]);
        git(temp.path(), &["tag", "loose", &blob]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).unwrap();
        assert!(
            outcome
                .findings
                .iter()
                .any(|finding| finding.rule_id == "aws-access-key-id"
                    && finding.file_path == "refs/tags/loose"),
            "{:?}",
            outcome.findings
        );
        assert!(!outcome.truncated);
    }

    #[test]
    fn a_ref_listing_names_what_each_ref_finally_points_at() {
        use super::ref_targets;
        const COMMIT: &str = "78981922613b2afb6025042ff6bd878ac1994e85";
        const TAG: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const TREE: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        // Three spaces: a lightweight tag leaves both peeled fields empty.
        let listed = format!(
            "tag commit {COMMIT} {TAG} refs/tags/v1\n\
             commit   {COMMIT} refs/heads/main\n\
             tree   {TREE} refs/tags/pinned\n"
        );
        assert_eq!(
            ref_targets(listed.as_bytes()).unwrap(),
            vec![
                (
                    b"commit".to_vec(),
                    COMMIT.to_owned(),
                    b"refs/tags/v1".to_vec()
                ),
                (
                    b"commit".to_vec(),
                    COMMIT.to_owned(),
                    b"refs/heads/main".to_vec()
                ),
                (
                    b"tree".to_vec(),
                    TREE.to_owned(),
                    b"refs/tags/pinned".to_vec()
                ),
            ]
        );
        assert!(ref_targets(b"").unwrap().is_empty());
        // A line that is not a ref record is refused, not skipped.
        assert!(ref_targets(b"tree not-an-object-id refs/tags/x").is_err());
    }

    #[test]
    fn a_tree_listing_names_its_blobs_not_its_gitlinks() {
        use super::tree_blob;
        const BLOB: &str = "78981922613b2afb6025042ff6bd878ac1994e85";
        let listed = format!("100644 blob {BLOB}\tclés-部署.env");
        assert_eq!(
            tree_blob(listed.as_bytes()),
            Some((BLOB.to_owned(), "clés-部署.env".as_bytes().to_vec()))
        );
        assert_eq!(
            tree_blob(format!("160000 commit {BLOB}\tvendor/tool").as_bytes()),
            None
        );
        assert_eq!(tree_blob(b"100644 blob"), None);
    }

    #[test]
    #[cfg(unix)]
    fn a_path_that_looks_like_a_record_does_not_unpair_the_listing() {
        // The odd name is deleted in the same commit that adds a secret, so
        // its path token follows a record that names no blob.
        let temp = repository_with_leak();
        let odd = temp.path().join(":100644 100644 old new M");
        fs::write(&odd, "inert\n").unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "odd name"]);
        fs::remove_file(&odd).unwrap();
        fs::write(
            temp.path().join("late.env"),
            format!("AWS_ACCESS_KEY_ID={LEAKED_KEY}\n"),
        )
        .unwrap();
        git(temp.path(), &["add", "-A"]);
        git(temp.path(), &["commit", "-m", "delete and add"]);
        let outcome = scan_history_secrets_with_options(temp.path(), false).expect("history scan");
        assert!(
            outcome
                .findings
                .iter()
                .any(|finding| finding.file_path == "late.env"),
            "{:?}",
            outcome
                .findings
                .iter()
                .map(|finding| &finding.file_path)
                .collect::<Vec<_>>()
        );
        assert!(!outcome.truncated, "{:?}", outcome.limit_note);
    }

    #[test]
    fn the_read_ahead_queue_is_bounded_by_bytes() {
        use super::{read_ahead_slots, READ_AHEAD_BLOBS, READ_AHEAD_BYTES};
        assert_eq!(read_ahead_slots(DEFAULT_MAX_BLOB_BYTES), READ_AHEAD_BLOBS);
        assert_eq!(read_ahead_slots(READ_AHEAD_BYTES / 4), 4);
        // A cap above the queue's budget still lets a single blob through.
        assert_eq!(read_ahead_slots(READ_AHEAD_BYTES), 1);
        assert_eq!(read_ahead_slots(u64::MAX), 1);
        assert!(
            read_ahead_slots(DEFAULT_MAX_BLOB_BYTES) as u64 * DEFAULT_MAX_BLOB_BYTES
                <= READ_AHEAD_BYTES
        );
    }

    #[test]
    fn a_blob_limit_is_clamped_once_for_the_engine_and_its_notes() {
        use super::{
            effective_blob_limit, oversized_note, DEFAULT_MAX_BLOB_BYTES, MAX_TOTAL_BYTES,
        };
        assert_eq!(
            effective_blob_limit(DEFAULT_MAX_BLOB_BYTES),
            DEFAULT_MAX_BLOB_BYTES
        );
        assert_eq!(effective_blob_limit(u64::MAX), MAX_TOTAL_BYTES);
        let raisable = oversized_note(2, DEFAULT_MAX_BLOB_BYTES);
        assert!(raisable.contains("2 blob(s) over the 1 MiB limit were not evaluated"));
        assert!(raisable.contains("--max-file-size"));
        // At the budget the note does not offer a raise that cannot be made.
        let at_most = oversized_note(1, MAX_TOTAL_BYTES);
        assert!(at_most.contains("256 MiB is the most a history scan reads"));
        assert!(!at_most.contains("--max-file-size"));
    }

    #[test]
    fn a_raised_blob_limit_evaluates_a_blob_the_default_limit_skips() {
        let temp = tempfile::tempdir().unwrap();
        git(temp.path(), &["init", "-b", "main"]);
        git(
            temp.path(),
            &["config", "user.email", "test@example.invalid"],
        );
        git(temp.path(), &["config", "user.name", "Test"]);
        let mut content = "A".repeat(DEFAULT_MAX_BLOB_BYTES as usize);
        content.push_str(&format!("\nAWS_ACCESS_KEY_ID={LEAKED_KEY}\n"));
        fs::write(temp.path().join("oversized.env"), content).unwrap();
        git(temp.path(), &["add", "."]);
        git(temp.path(), &["commit", "-m", "oversized blob"]);

        let cancel = AtomicBool::new(false);
        let outcome = scan_history_secrets_cancellable(
            temp.path(),
            false,
            &cancel,
            2 * DEFAULT_MAX_BLOB_BYTES,
        )
        .expect("history scan");
        assert!(outcome
            .findings
            .iter()
            .any(|finding| finding.file_path == "oversized.env"));
        assert_eq!(outcome.blobs_scanned, 1);
        assert_eq!(outcome.filtered_oversized_blob_count, 0);
        assert!(!outcome.truncated, "{:?}", outcome.limit_note);
    }
}
