//! Compiling rules, walking a target, and scanning its files in parallel.
//!
//! Nothing here is under the run lifecycle: it takes owned inputs, a
//! cancellation flag, and a progress callback, so the command can run it on
//! blocking threads while it keeps the run state.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use oxaudit_yara::{CompileLimits, FileScanner, RuleMatch, RuleSet};
use rayon::prelude::*;
use sha2::{Digest, Sha256};

use super::{YaraRuleSkip, MASKED_EXCERPT_BYTES, MAX_RULE_SKIP_ROWS, SECRET_RULE_TAGS};
pub(crate) use crate::filewalk::{open_no_follow, walk, SkipList, WalkedFile};
use crate::filewalk::{read_budget_bytes, read_reserved, ReadBudget};
use crate::sigpacks::PackFile;

/// Per-file scan timeout.
pub(crate) const FILE_TIMEOUT: Duration = Duration::from_secs(30);

/// One pack's rule files, ready to compile.
pub(crate) struct PackInput {
    pub id: String,
    pub files: Vec<PackFile>,
}

pub(crate) struct Compiled {
    pub set: RuleSet,
    pub skips: Vec<YaraRuleSkip>,
    pub skips_total: usize,
    /// Compiled rules per pack id.
    pub rules_per_pack: BTreeMap<String, usize>,
}

/// Compile every pack's files into one rule set. The namespace of each file
/// is `<pack id>/<relative path>`; pack ids never contain `/`, so the pack
/// can always be read back from a namespace.
pub(crate) fn compile(inputs: &[PackInput]) -> Result<Compiled, String> {
    let mut sources = Vec::new();
    for pack in inputs {
        for file in &pack.files {
            let namespace = format!("{}/{}", pack.id, file.path);
            sources.push(oxaudit_yara::RuleSource {
                origin: namespace.clone(),
                namespace,
                text: file.text.clone(),
            });
        }
    }
    if sources.is_empty() {
        return Err("no YARA rule files were provided".into());
    }
    let set =
        RuleSet::compile(&sources, &CompileLimits::default()).map_err(|error| error.to_string())?;
    let skips_total = set.skipped().len();
    let skips = set
        .skipped()
        .iter()
        .take(MAX_RULE_SKIP_ROWS)
        .map(|skip| {
            let (pack, file) = skip
                .origin
                .split_once('/')
                .unwrap_or(("", skip.origin.as_str()));
            YaraRuleSkip {
                pack: pack.to_owned(),
                file: file.to_owned(),
                line: skip.line,
                message: skip.message.clone(),
            }
        })
        .collect();
    let mut rules_per_pack = BTreeMap::new();
    for rule in set.rules() {
        let pack = rule.namespace.split('/').next().unwrap_or("").to_owned();
        *rules_per_pack.entry(pack).or_insert(0) += 1;
    }
    Ok(Compiled {
        set,
        skips,
        skips_total,
        rules_per_pack,
    })
}

/// True for a rule that reports secrets: a tag in [`SECRET_RULE_TAGS`]
/// (any case) or `meta: sensitive = true` (a boolean, or the string
/// `"true"`).
pub(crate) fn is_sensitive_rule(m: &RuleMatch) -> bool {
    m.tags.iter().any(|tag| {
        SECRET_RULE_TAGS
            .iter()
            .any(|secret| tag.eq_ignore_ascii_case(secret))
    }) || m.meta.iter().any(|(key, value)| {
        key.eq_ignore_ascii_case("sensitive")
            && match value {
                oxaudit_yara::MetaValue::Bool(flag) => *flag,
                oxaudit_yara::MetaValue::String(text) => text.trim().eq_ignore_ascii_case("true"),
                _ => false,
            }
    })
}

/// Masks the excerpts of every rule that reports secrets, in place, before
/// they leave the scan: only the first [`MASKED_EXCERPT_BYTES`] bytes are
/// kept, and only when the match is longer than 8 bytes. The match length
/// is kept as is.
pub(crate) fn mask_sensitive(matches: &mut [RuleMatch]) {
    for m in matches.iter_mut().filter(|m| is_sensitive_rule(m)) {
        for string in &mut m.strings {
            let keep = if string.length > 8 {
                MASKED_EXCERPT_BYTES * 2
            } else {
                0
            };
            string
                .excerpt_hex
                .truncate(keep.min(string.excerpt_hex.len()));
        }
    }
}

/// One matched file.
#[derive(Debug)]
pub(crate) struct FileMatches {
    pub abs: PathBuf,
    pub rel: String,
    pub sha256: String,
    pub size: u64,
    pub matches: Vec<RuleMatch>,
}

/// An archive whose nested content was only partly examined. `rel` is the
/// archive's path relative to the target; `reason` says what was not scanned.
#[derive(Debug)]
pub(crate) struct ArchiveGap {
    pub rel: String,
    pub reason: String,
}

#[derive(Debug, Default)]
pub(crate) struct ScanOutput {
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub matched: Vec<FileMatches>,
    pub skipped: SkipList,
    pub timed_out: u64,
    pub engine_errors: u64,
    pub cancelled: bool,
    /// The most file bytes held in memory at once by the workers.
    pub peak_read_bytes: u64,
    /// Archives whose members were not all examined, in walk order. Their raw
    /// bytes were scanned and their matches are in `matched`; what stayed
    /// inside was only partly examined, so "no match" says nothing about it.
    pub archive_gaps: Vec<ArchiveGap>,
}

pub(crate) struct ScanLimits {
    pub max_file_bytes: u64,
    pub timeout: Duration,
    /// Bytes all workers' file buffers may hold at once
    /// ([`read_budget_bytes`] unless a test overrides it).
    pub read_budget_bytes: u64,
}

impl ScanLimits {
    pub(crate) fn new(max_file_bytes: u64, timeout: Duration) -> Self {
        Self {
            max_file_bytes,
            timeout,
            read_budget_bytes: read_budget_bytes(max_file_bytes),
        }
    }
}

enum Outcome {
    Scanned {
        bytes: u64,
        matched: Vec<FileMatches>,
        /// Set when the file is an archive whose nested content was only
        /// partly examined: what was not scanned.
        archive_gap: Option<String>,
    },
    Skipped(String),
    TimedOut,
    EngineError(String),
    Cancelled,
}

/// Member scans that produced no verdict, so the member is not evaluated.
#[derive(Default)]
struct FailedMembers {
    timed_out: u64,
    engine_errors: u64,
    first_error: Option<String>,
}

/// What one archive's extraction left unexamined, or `None` when every member
/// was scanned. Markers (directories, links, devices) carry no content and
/// are not a gap.
fn archive_gap(
    stats: &oxaudit_archive::extract::ExtractStats,
    failed: &FailedMembers,
) -> Option<String> {
    let mut parts = Vec::new();
    if stats.skipped_unreadable > 0 {
        parts.push(format!(
            "{} member(s) or stream(s) could not be read and were not scanned",
            stats.skipped_unreadable
        ));
    }
    if stats.skipped_oversized > 0 {
        parts.push(format!(
            "{} member(s) were over the per-member extraction cap and were not scanned",
            stats.skipped_oversized
        ));
    }
    if failed.timed_out > 0 {
        parts.push(format!(
            "{} member(s) timed out and were not fully evaluated",
            failed.timed_out
        ));
    }
    if failed.engine_errors > 0 {
        parts.push(format!(
            "{} member(s) could not be scanned by the YARA engine (first: {})",
            failed.engine_errors,
            failed.first_error.as_deref().unwrap_or("unknown error")
        ));
    }
    if let Some(reason) = &stats.stopped {
        parts.push(format!(
            "extraction stopped early ({reason}), so later members were not scanned"
        ));
    }
    (!parts.is_empty()).then(|| parts.join("; "))
}

fn mib(bytes: u64) -> u64 {
    bytes / (1024 * 1024)
}

fn scan_one(
    scanner: &mut FileScanner<'_>,
    file: &WalkedFile,
    limits: &ScanLimits,
    budget: &ReadBudget,
    cancel: &AtomicBool,
) -> Outcome {
    if cancel.load(Ordering::Relaxed) {
        return Outcome::Cancelled;
    }
    let handle = match open_no_follow(&file.abs) {
        Ok(handle) => handle,
        Err(error) => return Outcome::Skipped(format!("unreadable: {error}")),
    };
    let meta = match handle.metadata() {
        Ok(meta) => meta,
        Err(error) => return Outcome::Skipped(format!("unreadable: {error}")),
    };
    if !meta.is_file() {
        return Outcome::Skipped("not a regular file; not read".into());
    }
    let too_large = |size: u64| {
        Outcome::Skipped(format!(
            "larger than the {} MiB limit ({size} bytes)",
            mib(limits.max_file_bytes)
        ))
    };
    if meta.len() > limits.max_file_bytes {
        return too_large(meta.len());
    }
    // The buffer is reserved from the scan's shared budget and held until
    // the scan of this file is done.
    let (bytes, _permit) =
        match read_reserved(handle, meta.len(), limits.max_file_bytes, budget, cancel) {
            Ok(Some(read)) => read,
            Ok(None) => return Outcome::Cancelled,
            Err(reason) => return Outcome::Skipped(reason),
        };
    let mut found: Vec<FileMatches> = Vec::new();
    let mut total_scanned_bytes = bytes.len() as u64;
    let mut gap = None;
    match scanner.scan(&bytes, limits.timeout) {
        Ok(mut matches) => {
            mask_sensitive(&mut matches);
            if !matches.is_empty() {
                found.push(FileMatches {
                    abs: file.abs.clone(),
                    rel: file.rel.clone(),
                    sha256: hex::encode(Sha256::digest(&bytes)),
                    size: bytes.len() as u64,
                    matches,
                });
            }
        }
        Err(oxaudit_yara::ScanError::Timeout) => return Outcome::TimedOut,
        Err(oxaudit_yara::ScanError::Engine(message)) => return Outcome::EngineError(message),
    }

    // Archive-aware YARA scanning: when the file is a supported archive
    // (ZIP, APK, JAR, TAR, GZ, XZ, ZSTD, BZIP2, AR/DEB, RPM, SquashFS, CramFS),
    // also scan extracted members with bounded depth/bytes so payloads nested
    // inside archives or APKs are detected rather than hidden behind compression.
    // Members the extraction skipped, never reached, or failed to scan are
    // recorded as a gap: the archive's raw bytes were scanned, but "no match"
    // says nothing about the content that stayed inside.
    if matches!(
        oxaudit_archive::filetype::classify(&bytes),
        oxaudit_archive::filetype::Classification::Archive(_)
    ) {
        let archive_budget = oxaudit_archive::extract::ExtractBudget {
            max_depth: 3,
            max_entries: 2_000,
            max_entry_bytes: limits.max_file_bytes.min(32 * 1024 * 1024),
            max_total_bytes: limits
                .max_file_bytes
                .saturating_mul(4)
                .min(256 * 1024 * 1024),
        };
        let mut failed_members = FailedMembers::default();
        let mut visitor = |member: oxaudit_archive::extract::ExtractedMember| {
            if cancel.load(Ordering::Relaxed) {
                return false;
            }
            if member.bytes.is_empty() {
                return true;
            }
            match scanner.scan(&member.bytes, limits.timeout) {
                Ok(mut member_matches) => {
                    total_scanned_bytes =
                        total_scanned_bytes.saturating_add(member.bytes.len() as u64);
                    mask_sensitive(&mut member_matches);
                    if !member_matches.is_empty() {
                        found.push(FileMatches {
                            abs: file.abs.clone(),
                            rel: member.path.clone(),
                            sha256: hex::encode(Sha256::digest(&member.bytes)),
                            size: member.bytes.len() as u64,
                            matches: member_matches,
                        });
                    }
                }
                Err(oxaudit_yara::ScanError::Timeout) => failed_members.timed_out += 1,
                Err(oxaudit_yara::ScanError::Engine(message)) => {
                    failed_members.engine_errors += 1;
                    failed_members.first_error.get_or_insert(message);
                }
            }
            !cancel.load(Ordering::Relaxed)
        };
        let stats = oxaudit_archive::extract::extract_visit_cancellable(
            &file.rel,
            &bytes,
            &archive_budget,
            cancel,
            &mut visitor,
        );
        // A cancelled run is discarded by the caller; its stops are not gaps.
        if !cancel.load(Ordering::Relaxed) {
            gap = archive_gap(&stats, &failed_members);
        }
    }

    Outcome::Scanned {
        bytes: total_scanned_bytes,
        matched: found,
        archive_gap: gap,
    }
}

/// Scan `files` with one scanner per worker thread. Results come back in
/// `files` order whatever the thread schedule was, so two runs over the same
/// tree produce the same rows. `progress(done, total, bytes)` is called at
/// most every 250 ms and once at the end.
pub(crate) fn scan_files(
    set: &RuleSet,
    files: &[WalkedFile],
    limits: &ScanLimits,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u64, u64, u64) + Sync),
) -> ScanOutput {
    let total = files.len() as u64;
    let budget = ReadBudget::new(limits.read_budget_bytes);
    let done = AtomicU64::new(0);
    let bytes_done = AtomicU64::new(0);
    let last_emit = AtomicU64::new(0);
    let started = Instant::now();
    let outcomes: Vec<Outcome> = files
        .par_iter()
        .map_init(
            || set.scanner(),
            |scanner, file| {
                let outcome = scan_one(scanner, file, limits, &budget, cancel);
                let finished = done.fetch_add(1, Ordering::Relaxed) + 1;
                if let Outcome::Scanned { bytes, .. } = &outcome {
                    bytes_done.fetch_add(*bytes, Ordering::Relaxed);
                }
                // `+ 1` so the first call (last_emit == 0) always passes.
                let now_ms = started.elapsed().as_millis() as u64 + 1;
                let previous = last_emit.load(Ordering::Relaxed);
                if (previous == 0 || now_ms.saturating_sub(previous) >= 250)
                    && last_emit
                        .compare_exchange(previous, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    progress(finished, total, bytes_done.load(Ordering::Relaxed));
                }
                outcome
            },
        )
        .collect();
    progress(
        done.load(Ordering::Relaxed),
        total,
        bytes_done.load(Ordering::Relaxed),
    );

    let mut out = ScanOutput::default();
    for (file, outcome) in files.iter().zip(outcomes) {
        match outcome {
            Outcome::Scanned {
                bytes,
                matched,
                archive_gap,
            } => {
                out.files_scanned += 1;
                out.bytes_scanned += bytes;
                out.matched.extend(matched);
                if let Some(reason) = archive_gap {
                    out.archive_gaps.push(ArchiveGap {
                        rel: file.rel.clone(),
                        reason,
                    });
                }
            }
            Outcome::Skipped(reason) => out.skipped.push(file.rel.clone(), reason),
            Outcome::TimedOut => {
                out.timed_out += 1;
                out.skipped.push(
                    file.rel.clone(),
                    format!(
                        "scan timed out after {} s; this file was not fully evaluated",
                        limits.timeout.as_secs()
                    ),
                );
            }
            Outcome::EngineError(message) => {
                out.engine_errors += 1;
                out.skipped.push(
                    file.rel.clone(),
                    format!("the YARA engine could not scan this file: {message}"),
                );
            }
            Outcome::Cancelled => out.cancelled = true,
        }
    }
    out.cancelled |= cancel.load(Ordering::SeqCst);
    out.peak_read_bytes = budget.peak();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_file_buffers_stay_within_the_read_budget() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..12 {
            std::fs::write(
                dir.path().join(format!("f{i:02}.bin")),
                vec![b'a'; 64 * 1024],
            )
            .unwrap();
        }
        // Larger than the whole budget: scanned alone, not skipped.
        std::fs::write(dir.path().join("big.bin"), vec![b'b'; 200 * 1024]).unwrap();
        let compiled = compile(&[PackInput {
            id: "p".into(),
            files: vec![PackFile {
                path: "r.yar".into(),
                text: "rule r { strings: $a = \"aaaa\" condition: $a }".into(),
            }],
        }])
        .unwrap();
        let cancel = AtomicBool::new(false);
        let walked = walk(dir.path(), &cancel).unwrap();
        let budget = 150 * 1024;
        let limits = ScanLimits {
            max_file_bytes: 1024 * 1024,
            timeout: FILE_TIMEOUT,
            read_budget_bytes: budget,
        };
        let out = scan_files(
            &compiled.set,
            &walked.files,
            &limits,
            &cancel,
            &|_, _, _| {},
        );
        assert_eq!(out.files_scanned, 13);
        assert!(out.skipped.rows.is_empty(), "{:?}", out.skipped.rows);
        assert_eq!(out.matched.len(), 12);
        // Alone, the big file's reservation is the peak; the small ones
        // never held more than the budget together.
        assert_eq!(out.peak_read_bytes, 200 * 1024 + 1);
    }

    #[test]
    fn the_largest_accepted_file_size_is_one_gibibyte() {
        let request = |mb| super::super::YaraScanRequest {
            max_file_size_mb: Some(mb),
            ..Default::default()
        };
        assert_eq!(
            super::super::max_file_bytes(&request(1024)).unwrap(),
            1024 * 1024 * 1024
        );
        let error = super::super::max_file_bytes(&request(1025)).unwrap_err();
        assert!(error.contains("between 1 and 1024"), "{error}");
        assert!(error.contains("read into memory"), "{error}");
    }

    /// A zip whose members are deflated, so their content is not in the
    /// archive's own bytes.
    fn zip_with(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, bytes) in members {
            writer
                .start_file(
                    (*name).to_string(),
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated),
                )
                .expect("start zip member");
            std::io::Write::write_all(&mut writer, bytes).expect("zip write");
        }
        writer.finish().expect("zip finish").into_inner()
    }

    #[test]
    fn a_member_scan_that_times_out_leaves_the_archive_partly_examined() {
        // The loop's range is empty unless the marker is present, so the
        // compressed archive bytes scan instantly while the member, which
        // does contain the marker, runs past the timeout.
        let dir = tempfile::tempdir().unwrap();
        let zip = zip_with(&[("member.txt", b"xx-OXAUDIT-SLOW-MEMBER-yy")]);
        assert!(!zip
            .windows(b"OXAUDIT-SLOW-MEMBER".len())
            .any(|w| w == b"OXAUDIT-SLOW-MEMBER"));
        std::fs::write(dir.path().join("slow.zip"), &zip).unwrap();
        let compiled = compile(&[PackInput {
            id: "p".into(),
            files: vec![PackFile {
                path: "r.yar".into(),
                text: r#"
                    rule slow_member {
                        strings:
                            $a = "OXAUDIT-SLOW-MEMBER"
                        condition:
                            for any i in (0..#a * 1000000000) : ( uint8(i) == 0xCC )
                    }"#
                .into(),
            }],
        }])
        .unwrap();
        let cancel = AtomicBool::new(false);
        let walked = walk(dir.path(), &cancel).unwrap();
        // Two ticks of YARA-X's one-second timeout clock: the member cannot
        // finish its billion iterations before them, and the instant raw scan
        // cannot straddle both.
        let limits = ScanLimits {
            max_file_bytes: 1024 * 1024,
            timeout: Duration::from_secs(2),
            read_budget_bytes: 2 * 1024 * 1024,
        };
        let out = scan_files(
            &compiled.set,
            &walked.files,
            &limits,
            &cancel,
            &|_, _, _| {},
        );
        assert_eq!(out.files_scanned, 1, "the archive's raw bytes were scanned");
        assert_eq!(out.timed_out, 0);
        assert!(out.matched.is_empty());
        assert_eq!(out.archive_gaps.len(), 1, "{:?}", out.archive_gaps);
        assert_eq!(out.archive_gaps[0].rel, "slow.zip");
        let reason = &out.archive_gaps[0].reason;
        assert!(reason.contains("1 member(s) timed out"), "{reason}");
    }
}
