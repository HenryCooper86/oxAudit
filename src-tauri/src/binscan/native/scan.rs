//! Walking a target and turning detections into components.
//!
//! Two detectors run over every scannable file, and they are complementary
//! rather than redundant:
//!
//! - the **ELF package note**, which is what the builder declared, and is
//!   exact where it exists;
//! - **string signatures**, which are inference, and are all you have for a
//!   stripped or vendor-built binary — the firmware case.
//!
//! Where both fire, the note wins on version and the signature still counts as
//! corroboration. That ordering is deliberate: a declared version beats one
//! scraped out of a string table.
//!
//! Extracted filesystem images carry a third surface: their own **package
//! databases** (`/var/lib/dpkg/status`, `/lib/apk/db/installed`), read against
//! the `os-release` in the same image. Those produce one detection per
//! installed package, keyed to a release-qualified distribution ecosystem —
//! see [`super::os_packages`]. A directory tree is read the same way.
//!
//! A container image is read as its layers, bottom first. A saved image
//! declares their order in `manifest.json`; a registry pull and an OCI layout
//! bring it with the layers. Only the topmost copy of a path is in the image,
//! and a later layer's whiteout removes what an earlier one put there, so the
//! scan records what every layer holds and reduces the detections to that
//! merged filesystem before folding them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::{Deref, DerefMut};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rayon::prelude::*;
use serde::Serialize;
use walkdir::WalkDir;

use super::extract;
use super::filetype::{self, Classification, PROBE_BYTES};
use super::os_packages::{self, DistroIdentity};
use super::package_note::{self, upstream_version};
use super::signature::{Evidence, SignatureSet, SIGNATURES};
use super::strings;
use crate::binscan::report::{BinaryComponent, BinaryScanResult, BinaryScanSummary};

/// Scanner identifier, so a merged result says where a component came from.
pub const NATIVE: &str = "oxaudit";
pub const MAX_BINARY_FILES: usize = 100_000;
pub const MAX_BINARY_BYTES: u64 = 20 * 1024 * 1024 * 1024;
pub const NATIVE_WORKERS: usize = 4;
/// Payload reservation includes input, two buffers per extraction level
/// (nested member and RPM staging), and at most two input sizes of strings.
/// Codec internals and result metadata are outside this payload allowance.
pub const NATIVE_WORKSPACE_BYTES: usize = (2 * 3 + 3) * (strings::MAX_FILE_BYTES + 1) + 1024 * 1024;
pub const NATIVE_RETAINED_BYTES: usize = 2 * NATIVE_WORKSPACE_BYTES;

fn native_allowance() -> &'static NativeAllowance {
    static ALLOWANCE: std::sync::OnceLock<NativeAllowance> = std::sync::OnceLock::new();
    ALLOWANCE.get_or_init(|| NativeAllowance::new(NATIVE_RETAINED_BYTES))
}

struct NativeAllowance {
    limit: usize,
    retained: std::sync::Mutex<usize>,
    available: std::sync::Condvar,
}

struct NativeReservation<'a> {
    allowance: &'a NativeAllowance,
    bytes: usize,
}

impl NativeAllowance {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            retained: std::sync::Mutex::new(0),
            available: std::sync::Condvar::new(),
        }
    }

    fn acquire(&self, bytes: usize, cancel: &AtomicBool) -> Result<NativeReservation<'_>, String> {
        if bytes > self.limit {
            return Err("native workspace exceeds the shared payload allowance".into());
        }
        let mut retained = self
            .retained
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err("scan cancelled".into());
            }
            if bytes <= self.limit.saturating_sub(*retained) {
                *retained += bytes;
                return Ok(NativeReservation {
                    allowance: self,
                    bytes,
                });
            }
            let (next, _) = self
                .available
                .wait_timeout(retained, std::time::Duration::from_millis(50))
                .unwrap_or_else(|error| error.into_inner());
            retained = next;
        }
    }
}

impl Drop for NativeReservation<'_> {
    fn drop(&mut self) {
        *self
            .allowance
            .retained
            .lock()
            .unwrap_or_else(|error| error.into_inner()) -= self.bytes;
        self.allowance.available.notify_all();
    }
}

/// How a component was recognized, strongest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum DetectionSource {
    /// Inferred from a string in the binary.
    Content,
    /// Inferred from the file's name.
    Filename,
    /// Declared by a JAR's `MANIFEST.MF` attributes (title and version).
    JarManifest,
    /// Declared by a JAR's embedded Maven `pom.properties`.
    PomProperties,
    /// Declared by the image's own package database (`dpkg`/`apk`).
    OsPackageDatabase,
    /// Declared by the builder in the ELF package note.
    PackageNote,
    /// Recorded by the Go linker in the binary's build information: the
    /// exact Go version and modules the program was built from.
    GoBuildInfo,
}

impl From<Evidence> for DetectionSource {
    fn from(evidence: Evidence) -> Self {
        match evidence {
            Evidence::Filename => DetectionSource::Filename,
            Evidence::Content => DetectionSource::Content,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Detection {
    pub vendor: String,
    pub product: String,
    /// Upstream version, with any distribution packaging stripped.
    pub version: Option<String>,
    /// The version exactly as declared, packaging intact — `1.5.7+dfsg-1`.
    ///
    /// Kept alongside the upstream form because the two advisory sources want
    /// different ones: NVD's CPE data is keyed on upstream, and OSV's
    /// distribution ecosystems compare against the packaged version, so
    /// normalizing to one would make the other silently return nothing.
    pub raw_version: Option<String>,
    /// OSV ecosystem this came from, when the package note named a
    /// distribution we can query.
    pub ecosystem: Option<String>,
    /// The distribution's own package name, when it differs from the canonical
    /// product. OSV is keyed on this; NVD is keyed on the canonical one.
    pub package_name: Option<String>,
    /// The source package an OS package was built from (dpkg `Source:`, apk
    /// origin, rpm `SOURCERPM`). Most distributions file advisories under it,
    /// so it is what OSV is asked about when the distribution names sources.
    pub source_package: Option<String>,
    pub path: String,
    pub source: DetectionSource,
    /// The file was larger than the read cap and only a prefix was examined.
    pub truncated: bool,
}

/// What a scan left unexamined, as data rather than note text: a run must not
/// have to read its own notes back to know whether it looked at everything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanCoverage {
    /// Content the scan never got to: a file it could not read or read only
    /// in part, an archive member skipped, an extraction stopped at a budget.
    pub unexamined_content: usize,
    /// Inventories read only in part: package databases bounded or unread,
    /// Go module and Maven coordinate lists capped.
    pub partial_inventories: usize,
    /// Images whose layers could not be read in order — an unreadable
    /// `manifest.json`, a layer it does not list, an OCI layout or blob it
    /// could not resolve — so files a later layer replaced or deleted may
    /// also be reported.
    pub unordered_images: usize,
}

impl ScanCoverage {
    /// Whether the scan examined everything it set out to.
    pub fn is_complete(&self) -> bool {
        *self == Self::default()
    }

    /// What was left unexamined, one phrase per kind of limit.
    pub fn reasons(&self) -> Vec<String> {
        let mut reasons = Vec::new();
        if self.unexamined_content > 0 {
            reasons.push(format!(
                "{} file(s) or archive member(s) were not examined in full",
                self.unexamined_content
            ));
        }
        if self.partial_inventories > 0 {
            reasons.push(format!(
                "{} package database(s) or component list(s) were read only in part",
                self.partial_inventories
            ));
        }
        if self.unordered_images > 0 {
            reasons.push(format!(
                "{} image(s) could not be read in layer order",
                self.unordered_images
            ));
        }
        reasons
    }

    fn absorb(&mut self, other: &ScanCoverage) {
        self.unexamined_content += other.unexamined_content;
        self.partial_inventories += other.partial_inventories;
        self.unordered_images += other.unordered_images;
    }
}

/// Everything one scan collects besides its detections. The notes read as
/// the list they always were; what they say about coverage, and the layer
/// records a saved image is resolved by, travel with them so no scan path
/// has to carry a second accumulator — and none can forget to.
#[derive(Debug, Default)]
struct ScanNotes {
    lines: Vec<String>,
    coverage: ScanCoverage,
    layers: LayerBook,
    apk_issues: Vec<crate::binscan::report::ApkSecurityFinding>,
}

impl Deref for ScanNotes {
    type Target = Vec<String>;

    fn deref(&self) -> &Vec<String> {
        &self.lines
    }
}

impl DerefMut for ScanNotes {
    fn deref_mut(&mut self) -> &mut Vec<String> {
        &mut self.lines
    }
}

impl ScanNotes {
    /// Take over another scan's notes and limits.
    fn absorb(&mut self, other: ScanNotes) {
        self.coverage.absorb(&other.coverage);
        self.lines.extend(other.lines);
        for issue in other.apk_issues {
            if !self.apk_issues.contains(&issue) {
                self.apk_issues.push(issue);
            }
        }
    }

    fn record_apk_issue(&mut self, issue: crate::binscan::report::ApkSecurityFinding) {
        self.lines.push(format!(
            "{} [APK {} / {}]: {}",
            issue.path, issue.severity, issue.code, issue.detail
        ));
        if !self.apk_issues.contains(&issue) {
            self.apk_issues.push(issue);
        }
    }

    /// A file the scan could not read at all.
    fn cannot_read(&mut self, display: &str, error: &std::io::Error) {
        self.coverage.unexamined_content += 1;
        self.push(format!("{display}: cannot read file; not scanned: {error}"));
    }

    /// Report what one extraction did: its note, the limits it hit, and the
    /// layer records it kept.
    fn extraction(&mut self, container: &str, stats: &extract::ExtractStats) {
        if let Some(note) = stats.note(container) {
            self.push(note);
        }
        self.coverage.unexamined_content += stats.skipped_oversized
            + stats.skipped_unreadable
            + usize::from(stats.stopped.is_some());
        self.coverage.unordered_images += usize::from(stats.layer_records_capped);
        for whiteout in &stats.whiteouts {
            self.layers.whiteout(whiteout);
        }
        for path in &stats.occupied {
            self.layers.record(path);
        }
    }

    /// Apply what was recorded of the image layers to the detections.
    fn resolve_layers(&mut self, detections: &mut Vec<Detection>) {
        let resolution = self.layers.resolve(detections);
        self.coverage.unordered_images += usize::from(resolution.unordered);
        self.lines.extend(resolution.notes);
    }
}

/// Read a file's prefix, decide whether it is worth scanning, and if so pull
/// out its detections — including everything inside it, when it is an
/// archive. Notes about extraction budgets land in `notes`.
pub fn scan_file(
    path: &Path,
    signatures: &SignatureSet,
    notes: &mut Vec<String>,
) -> Vec<Detection> {
    scan_file_as(path, None, signatures, notes)
}

/// The same scan where this file is known to be a blob of an OCI image
/// layout: its members carry the layout's ordered alias
/// (`image@<digest12>!layer-0003!/bin/busybox`) instead of the blob's
/// 64-character hash filename, so findings name the image they came from.
pub fn scan_file_as(
    path: &Path,
    alias: Option<&str>,
    signatures: &SignatureSet,
    notes: &mut Vec<String>,
) -> Vec<Detection> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => {
            notes.push(format!(
                "{}: cannot open file; not scanned: {error}",
                path.display()
            ));
            return Vec::new();
        }
    };

    scan_reader_as(file, path, alias, signatures, notes)
}

fn scan_reader_as(
    reader: impl std::io::Read,
    path: &Path,
    alias: Option<&str>,
    signatures: &SignatureSet,
    notes: &mut Vec<String>,
) -> Vec<Detection> {
    let mut scan = ScanNotes::default();
    let mut distro = None;
    let cancel = AtomicBool::new(false);
    let mut detections = scan_reader_in_context(
        reader,
        path,
        alias,
        signatures,
        &mut scan,
        &mut distro,
        &cancel,
    );
    finish_metadata(&mut detections, &distro, &mut scan);
    notes.extend(scan.lines);
    detections
}

fn scan_reader_in_context(
    mut reader: impl std::io::Read,
    path: &Path,
    alias: Option<&str>,
    signatures: &SignatureSet,
    notes: &mut ScanNotes,
    distro: &mut Option<DistroIdentity>,
    cancel: &AtomicBool,
) -> Vec<Detection> {
    use std::io::Read;

    // Classify before loading the full file. The prefix is replayed from
    // memory, so scannable files still read each byte from disk only once.
    let mut prefix = Vec::with_capacity(PROBE_BYTES);
    if let Err(error) = (&mut reader)
        .take(PROBE_BYTES as u64)
        .read_to_end(&mut prefix)
    {
        notes.cannot_read(&path.display().to_string(), &error);
        return Vec::new();
    }
    let classification = filetype::classify(&prefix);
    if !classification.is_scannable() {
        return Vec::new();
    }
    if classification == Classification::Archive(filetype::ArchiveKind::Tar) {
        let name = alias.map(str::to_owned).unwrap_or_else(|| {
            path.file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        });
        return scan_layer_reader(
            &mut prefix.as_slice().chain(reader),
            path,
            &name,
            signatures,
            notes,
            distro,
            cancel,
        );
    }
    let display = alias
        .map(str::to_owned)
        .unwrap_or_else(|| path.to_string_lossy().into_owned());
    let file_name = alias.map(str::to_owned).unwrap_or_else(|| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    let Some(extracted) = read_for_scan(prefix.as_slice().chain(reader), &display, notes, cancel)
    else {
        return Vec::new();
    };
    scan_buffer_at_depth(
        &display,
        &file_name,
        &extracted.bytes,
        extracted.truncated,
        signatures,
        notes,
        distro,
        0,
        cancel,
    )
}

/// Read an ordinary file under the shared payload allowance and the per-file
/// cap, saying so when it could not be read at all.
fn read_for_scan(
    reader: impl std::io::Read,
    display: &str,
    notes: &mut ScanNotes,
    cancel: &AtomicBool,
) -> Option<strings::Capped> {
    read_for_scan_with(reader, notes, cancel, |notes, error| {
        notes.cannot_read(display, error)
    })
}

/// [`read_for_scan`] where the caller records a read that failed itself: a
/// package database is a partial inventory, not ordinary unread content.
fn read_for_scan_with(
    mut reader: impl std::io::Read,
    notes: &mut ScanNotes,
    cancel: &AtomicBool,
    cannot_read: impl FnOnce(&mut ScanNotes, &std::io::Error),
) -> Option<strings::Capped> {
    let _reservation =
        match native_allowance().acquire(3 * (strings::MAX_FILE_BYTES + 1) + 1024 * 1024, cancel) {
            Ok(reservation) => reservation,
            Err(error) => {
                notes.push(error);
                return None;
            }
        };
    match strings::read_capped_cancellable(&mut reader, cancel) {
        Ok(extracted) => Some(extracted),
        Err(error) => {
            cannot_read(notes, &error);
            None
        }
    }
}

/// The scan of one already-read buffer: classification, extraction when the
/// buffer is an archive, package-note and signature detection otherwise.
#[cfg(test)]
fn scan_buffer(
    display: &str,
    file_name: &str,
    bytes: &[u8],
    truncated: bool,
    signatures: &SignatureSet,
    notes: &mut Vec<String>,
    distro: &mut Option<DistroIdentity>,
) -> Vec<Detection> {
    let mut scan = ScanNotes::default();
    let mut detections = scan_buffer_at_depth(
        display,
        file_name,
        bytes,
        truncated,
        signatures,
        &mut scan,
        distro,
        0,
        &AtomicBool::new(false),
    );
    finish_metadata(&mut detections, distro, &mut scan);
    notes.extend(scan.lines);
    detections
}

#[allow(clippy::too_many_arguments)]
fn scan_buffer_at_depth(
    display: &str,
    file_name: &str,
    bytes: &[u8],
    truncated: bool,
    signatures: &SignatureSet,
    notes: &mut ScanNotes,
    distro: &mut Option<DistroIdentity>,
    depth: usize,
    cancel: &AtomicBool,
) -> Vec<Detection> {
    if truncated {
        notes.coverage.unexamined_content += 1;
        notes.push(format!(
            "{display}: scanned only the first {} bytes (prefix); later content was not examined",
            bytes.len()
        ));
    }
    let classification = filetype::classify(&bytes[..bytes.len().min(PROBE_BYTES)]);
    if !classification.is_scannable() {
        return Vec::new();
    }

    // A raw firmware blob is usually a header, a kernel, and a squashfs
    // partition bolted together — opaque to magic classification, but the
    // filesystem inside is the entire finding surface. The search is the
    // smallest useful slice of binwalk: a bounded sliding magic search,
    // behind the same budgets as every other container.
    let budget = extract::ExtractBudget {
        max_depth: extract::ExtractBudget::default()
            .max_depth
            .saturating_sub(depth),
        ..extract::ExtractBudget::default()
    };
    if classification == Classification::OpaqueBinary
        || matches!(classification, Classification::Archive(_))
    {
        let mut detections = Vec::new();
        let mut maven_artifacts = 0;
        let mut maven_bounded = false;
        let mut visitor = |member: extract::ExtractedMember| {
            if cancel.load(Ordering::Relaxed) {
                return false;
            }
            scan_member(
                &member,
                signatures,
                notes,
                distro,
                &mut detections,
                &mut maven_artifacts,
                &mut maven_bounded,
                depth + member.depth,
                cancel,
            );
            !cancel.load(Ordering::Relaxed)
        };
        let stats = if classification == Classification::OpaqueBinary {
            extract::extract_embedded_squashfs_visit_cancellable(
                file_name,
                bytes,
                &budget,
                cancel,
                &mut visitor,
            )
        } else {
            extract::extract_visit_cancellable(file_name, bytes, &budget, cancel, &mut visitor)
        };
        notes.extraction(display, &stats);
        if stats.entries > 0 {
            if file_name.to_ascii_lowercase().ends_with(".apk") {
                let sig_block = oxaudit_parsers::android_apk::inspect_apk_signing_block(bytes);
                if sig_block.is_none_or(|b| !b.has_v2 && !b.has_v3) {
                    notes.record_apk_issue(crate::binscan::report::ApkSecurityFinding {
                        code: "apk-missing-v2-v3-signature".into(),
                        severity: "medium".into(),
                        cwe: "CWE-347".into(),
                        title: "Android APK lacks v2/v3 full-file signature block".into(),
                        detail: "APK carries no APK Signing Block v2/v3 (relies only on legacy v1 JAR signing, leaving it exposed to Janus-style signature bypass on older Android versions)".into(),
                        path: display.to_string(),
                    });
                }
            }
            annotate_packages(&mut detections, distro);
            supersede_manifest_identities(&mut detections);
            if classification != Classification::OpaqueBinary {
                return detections;
            }
            // For firmware / opaque images with embedded SquashFS partitions,
            // keep the SquashFS detections AND still scan the outer raw bytes
            // so bootloaders (e.g. U-Boot) and raw kernels outside SquashFS
            // are not dropped.
            let raw_truncated = bytes.len() > strings::MAX_FILE_BYTES;
            if raw_truncated {
                notes.coverage.unexamined_content += 1;
                notes.push(format!(
                    "{display}: scanned only the first {} bytes (prefix); later content was not examined",
                    strings::MAX_FILE_BYTES
                ));
            }
            let extracted_products: BTreeSet<(String, String)> = detections
                .iter()
                .map(|d| {
                    (
                        d.vendor.to_ascii_lowercase(),
                        d.product.to_ascii_lowercase(),
                    )
                })
                .collect();
            let raw_bytes = &bytes[..bytes.len().min(strings::MAX_FILE_BYTES)];
            let blob = strings::extract(raw_bytes);
            for hit in signatures.detect(file_name, &blob, raw_bytes) {
                let key = (
                    hit.vendor.to_ascii_lowercase(),
                    hit.product.to_ascii_lowercase(),
                );
                if extracted_products.contains(&key) {
                    continue;
                }
                detections.push(Detection {
                    vendor: hit.vendor,
                    product: hit.product,
                    raw_version: hit.version.clone(),
                    version: hit.version,
                    ecosystem: None,
                    package_name: None,
                    source_package: None,
                    path: display.to_string(),
                    source: hit.evidence.into(),
                    truncated: truncated || raw_truncated,
                });
            }
            annotate_packages(&mut detections, distro);
            supersede_manifest_identities(&mut detections);
            return detections;
        }
        if matches!(classification, Classification::Archive(_)) {
            notes.push(format!("{display}: no members were extracted; scanning raw archive bytes only; member coverage is unavailable"));
        }
    }

    // The compatible in-memory layer API can borrow inputs larger than the
    // ordinary file cap. Archive extraction remains member-bounded, and a
    // raw fallback must also bound its additional string buffer.
    let raw_truncated = bytes.len() > strings::MAX_FILE_BYTES;
    if raw_truncated {
        notes.coverage.unexamined_content += 1;
        notes.push(format!(
            "{display}: scanned only the first {} bytes (prefix); later content was not examined",
            strings::MAX_FILE_BYTES
        ));
    }
    let bytes = &bytes[..bytes.len().min(strings::MAX_FILE_BYTES)];
    let truncated = truncated || raw_truncated;

    let mut detections = Vec::new();

    if matches!(
        classification,
        Classification::Executable(filetype::Format::Elf)
    ) {
        if let Some(note) = package_note::read(bytes) {
            let version = upstream_version(&note.version);
            let raw = note.version.trim().to_string();
            // Debian says `libzstd`; NVD says `facebook:zstandard`. Resolving
            // gives the note a CPE identity it otherwise lacks entirely, and
            // stops it becoming a second row beside the same library found by
            // signature.
            let (vendor, product) = match signatures.resolve_alias(&note.name) {
                Some((vendor, product)) => (vendor.to_string(), product.to_string()),
                None => (String::new(), note.name.clone()),
            };
            detections.push(Detection {
                vendor,
                product,
                version: (!version.is_empty()).then_some(version),
                raw_version: (!raw.is_empty()).then_some(raw),
                ecosystem: super::enrich::osv_ecosystem(&note.kind, &note.os),
                package_name: Some(note.name),
                source_package: None,
                path: display.to_string(),
                source: DetectionSource::PackageNote,
                truncated,
            });
        }
    }

    if matches!(
        classification,
        Classification::Executable(
            filetype::Format::Elf | filetype::Format::MachO | filetype::Format::Pe
        )
    ) {
        detections.extend(go_build_info_detections(display, bytes, truncated, notes));
        detections.extend(cargo_auditable_detections(display, bytes, truncated, notes));
    }

    if matches!(
        classification,
        Classification::Executable(filetype::Format::Pe)
    ) {
        if let Some(pe_info) = oxaudit_parsers::binary_meta::extract_pe_version_info(bytes) {
            let candidate_name = pe_info
                .product_name
                .as_deref()
                .or(pe_info.original_filename.as_deref());
            let candidate_ver = pe_info
                .product_version
                .as_deref()
                .or(pe_info.file_version.as_deref())
                .map(|v| v.replace(',', ".").replace(' ', ""));
            if let Some(raw_name) = candidate_name {
                let normalized_name = raw_name
                    .trim()
                    .trim_end_matches(".dll")
                    .trim_end_matches(".exe");
                if let Some((vendor, product)) = signatures.resolve_alias(normalized_name) {
                    let version = candidate_ver
                        .as_deref()
                        .map(upstream_version)
                        .filter(|v| !v.is_empty());
                    detections.push(Detection {
                        vendor: vendor.to_string(),
                        product: product.to_string(),
                        raw_version: candidate_ver,
                        version,
                        ecosystem: None,
                        package_name: None,
                        source_package: None,
                        path: display.to_string(),
                        source: DetectionSource::Content,
                        truncated,
                    });
                }
            }
        }
    }

    if matches!(
        classification,
        Classification::Executable(filetype::Format::MachO)
    ) {
        for dylib in oxaudit_parsers::binary_meta::extract_macho_dylib_info(bytes) {
            if let Some((vendor, product)) = signatures.resolve_alias(&dylib.library_name) {
                detections.push(Detection {
                    vendor: vendor.to_string(),
                    product: product.to_string(),
                    raw_version: Some(dylib.current_version.clone()),
                    version: Some(dylib.current_version),
                    ecosystem: None,
                    package_name: None,
                    source_package: None,
                    path: display.to_string(),
                    source: DetectionSource::Content,
                    truncated,
                });
            }
        }
    }

    if matches!(
        classification,
        Classification::Executable(filetype::Format::Dex)
    ) {
        if let Some(dex) = oxaudit_parsers::android_apk::parse_dex(bytes) {
            for lib in dex.libraries {
                detections.push(Detection {
                    vendor: String::new(),
                    product: lib.coordinates.clone(),
                    raw_version: lib.version.clone(),
                    version: lib.version,
                    ecosystem: Some("Maven".to_string()),
                    package_name: Some(lib.coordinates),
                    source_package: None,
                    path: display.to_string(),
                    source: DetectionSource::JarManifest,
                    truncated,
                });
            }
            for issue in dex.issues {
                notes.record_apk_issue(crate::binscan::report::ApkSecurityFinding {
                    code: issue.code.into(),
                    severity: issue.severity.into(),
                    cwe: issue.cwe.into(),
                    title: issue.title.into(),
                    detail: issue.detail,
                    path: display.to_string(),
                });
            }
        }
    }

    let blob = strings::extract(bytes);

    for hit in signatures.detect(file_name, &blob, bytes) {
        detections.push(Detection {
            vendor: hit.vendor,
            product: hit.product,
            raw_version: hit.version.clone(),
            version: hit.version,
            ecosystem: None,
            package_name: None,
            source_package: None,
            path: display.to_string(),
            source: hit.evidence.into(),
            truncated,
        });
    }

    detections
}

/// Extract Rust crate dependencies embedded by `cargo auditable` in `.dep-v0`
/// / `__DATA,__dep_v0` sections (zlib-compressed JSON, capped at 16 MiB).
fn cargo_auditable_detections(
    display: &str,
    bytes: &[u8],
    truncated: bool,
    notes: &mut ScanNotes,
) -> Vec<Detection> {
    const MAX_AUDITABLE_JSON_BYTES: u64 = 16 * 1024 * 1024;
    let Some(compressed) = oxaudit_parsers::binary_meta::extract_dep_v0_section(bytes) else {
        return Vec::new();
    };
    if compressed.is_empty() {
        return Vec::new();
    }
    let mut decoder = flate2::read::ZlibDecoder::new(compressed);
    let mut json_bytes = Vec::new();
    use std::io::Read;
    if let Err(err) = decoder
        .by_ref()
        .take(MAX_AUDITABLE_JSON_BYTES + 1)
        .read_to_end(&mut json_bytes)
    {
        notes.coverage.partial_inventories += 1;
        notes.push(format!(
            "{display}: cargo-auditable .dep-v0 section could not be decompressed: {err}"
        ));
        return Vec::new();
    }
    if json_bytes.len() as u64 > MAX_AUDITABLE_JSON_BYTES {
        notes.coverage.partial_inventories += 1;
        notes.push(format!(
            "{display}: cargo-auditable .dep-v0 section exceeded the {MAX_AUDITABLE_JSON_BYTES}-byte cap"
        ));
        return Vec::new();
    }
    let inventory = match oxaudit_parsers::binary_meta::parse_cargo_auditable_json(&json_bytes) {
        Ok(inventory) => inventory,
        Err(reason) => {
            notes.coverage.partial_inventories += 1;
            notes.push(format!("{display}: {reason}"));
            return Vec::new();
        }
    };
    if inventory.unreadable > 0 {
        notes.coverage.partial_inventories += 1;
        notes.push(format!(
            "{display}: cargo-auditable payload has {} package record(s) with no usable name or version; they are not reported",
            inventory.unreadable
        ));
    }
    let crates = inventory.crates;
    crates
        .into_iter()
        .filter(|c| c.source == "crates.io")
        .map(|c| Detection {
            vendor: String::new(),
            product: c.name.clone(),
            version: Some(c.version.clone()),
            raw_version: Some(c.version),
            ecosystem: Some("crates.io".to_string()),
            package_name: Some(c.name),
            source_package: None,
            path: display.to_string(),
            source: DetectionSource::GoBuildInfo,
            truncated,
        })
        .collect()
}

/// The standard library and modules a Go binary was linked with, from its
/// build information. The standard library is asked about as OSV's Go
/// `stdlib` package at the exact Go version; `toolchain` is not, because
/// toolchain advisories affect the machine that builds, not the program.
fn go_build_info_detections(
    display: &str,
    bytes: &[u8],
    truncated: bool,
    notes: &mut ScanNotes,
) -> Vec<Detection> {
    let info = match oxaudit_parsers::go_buildinfo::read(bytes) {
        Ok(Some(info)) => info,
        Ok(None) => return Vec::new(),
        Err(reason) => {
            notes.coverage.partial_inventories += 1;
            notes.push(format!("{display}: {reason}"));
            return Vec::new();
        }
    };
    let detection = |name: &str, version: String| Detection {
        vendor: String::new(),
        // OSV calls the standard library `stdlib`; in a component list that
        // says nothing, so it is shown as `go-stdlib`.
        product: if name == "stdlib" {
            "go-stdlib".to_string()
        } else {
            name.to_string()
        },
        version: Some(version.clone()),
        raw_version: Some(version),
        ecosystem: Some("Go".into()),
        package_name: Some(name.to_string()),
        source_package: None,
        path: display.to_string(),
        source: DetectionSource::GoBuildInfo,
        truncated,
    };
    let mut detections = Vec::new();
    match oxaudit_parsers::go_inventory::osv_go_version(&info.go_version) {
        Some(version) => detections.push(detection("stdlib", version)),
        None => notes.push(format!(
            "{display}: built by Go {:?}, which names no release; its standard library is not checked",
            info.go_version
        )),
    }
    // The program's own module, when the build recorded a release or VCS
    // version (Go 1.24+ for `go install mod@v…` and git builds). A `(devel)`
    // or `+dirty` main is a local build with no release to look up.
    if let Some((path, version)) = &info.main {
        if !version.is_empty() && version != "(devel)" && !version.ends_with("+dirty") {
            detections.push(detection(path, version.trim_start_matches('v').to_string()));
        }
    }
    for (path, version) in &info.deps {
        // Module versions carry Go's `v`; OSV's Go records do not.
        detections.push(detection(path, version.trim_start_matches('v').to_string()));
    }
    if info.truncated {
        notes.coverage.partial_inventories += 1;
        notes.push(format!(
            "{display}: Go build information lists more than {} modules; later ones are not reported",
            oxaudit_parsers::go_buildinfo::MAX_DEPS
        ));
    }
    detections
}

/// Collect every file under `root` (or `root` itself, if it is a file).
fn candidates_with_budget(
    root: &Path,
    max_files: usize,
    max_bytes: u64,
    cancel: &AtomicBool,
) -> Result<Vec<std::path::PathBuf>, String> {
    let mut files = Vec::new();
    let mut total_bytes = 0_u64;

    if cancel.load(Ordering::Relaxed) {
        return Err("scan cancelled".into());
    }
    let metadata = std::fs::metadata(root)
        .map_err(|error| format!("cannot inspect {}: {error}", root.display()))?;
    if metadata.is_file() {
        let size = metadata.len();
        if max_files == 0 {
            return Err(format!(
                "binary inventory exceeds the safety limit of {max_files} files; scan a smaller \
                 subdirectory or ignore generated/vendor paths"
            ));
        }
        if size > max_bytes {
            return Err(format!(
                "binary inventory exceeds the safety limit of {max_bytes} bytes; scan a smaller \
                 subdirectory or ignore generated/vendor paths"
            ));
        }
        return Ok(vec![root.to_path_buf()]);
    }
    if !metadata.is_dir() {
        return Err(format!(
            "{} is not a regular file or directory",
            root.display()
        ));
    }

    for entry in WalkDir::new(root).follow_links(false).into_iter() {
        if cancel.load(Ordering::Relaxed) {
            return Err("scan cancelled".into());
        }
        let entry = entry.map_err(|error| {
            format!("cannot walk binary scan target {}: {error}", root.display())
        })?;
        if !entry.file_type().is_file() {
            continue;
        }
        if files.len() >= max_files {
            return Err(format!(
                "binary inventory exceeds the safety limit of {max_files} files; scan a smaller \
                 subdirectory or ignore generated/vendor paths"
            ));
        }
        let metadata = entry
            .metadata()
            .map_err(|error| format!("cannot inspect {}: {error}", entry.path().display()))?;
        total_bytes = total_bytes.checked_add(metadata.len()).ok_or_else(|| {
            format!(
                "binary inventory exceeds the safety limit of {max_bytes} bytes; scan a smaller \
                 subdirectory or ignore generated/vendor paths"
            )
        })?;
        if total_bytes > max_bytes {
            return Err(format!(
                "binary inventory exceeds the safety limit of {max_bytes} bytes; scan a smaller \
                 subdirectory or ignore generated/vendor paths"
            ));
        }
        files.push(entry.into_path());
    }

    Ok(files)
}

/// The package databases of a directory tree, and the `os-release` each is
/// matched against. An extracted filesystem a user points the scan at is read
/// the way an archive's members are: against the identity of its own root —
/// `srv/sysroot/` for a chroot, nothing for the tree itself — rather than
/// left as text files and binaries that happen to be named like a database.
struct TreeMetadata {
    /// Each package database and record beside one, with the root of the
    /// filesystem it belongs to.
    databases: HashMap<PathBuf, String>,
    /// What each root's `os-release` names.
    identities: BTreeMap<String, os_packages::OsReleaseMatch>,
}

/// The canonical tails that name a package database, or a record rpm keeps
/// beside one, inside an extracted filesystem. The tail is matched whole, so
/// a chroot's database is `rootfs/` + tail and a root whose own name happens
/// to look like a directory inside one is not split off.
const PACKAGE_METADATA_TAILS: &[&[&str]] = &[
    &["var", "lib", "dpkg", "status"],
    &["lib", "apk", "db", "installed"],
    &["var", "lib", "rpm", "rpmdb.sqlite"],
    &["usr", "lib", "sysimage", "rpm", "rpmdb.sqlite"],
    &["var", "lib", "rpm", "Packages"],
    &["usr", "lib", "sysimage", "rpm", "Packages"],
    &["var", "lib", "rpm", "Packages.db"],
    &["usr", "lib", "sysimage", "rpm", "Packages.db"],
    &["var", "lib", "rpm", "rpmdb.sqlite-wal"],
    &["usr", "lib", "sysimage", "rpm", "rpmdb.sqlite-wal"],
    &["var", "lib", "rpmmanifest", "container-manifest-2"],
];

/// A path relative to the scan root, component by component.
fn relative_components<'a>(root: &Path, path: &'a Path) -> Option<Vec<&'a str>> {
    path.strip_prefix(root)
        .ok()?
        .components()
        .map(|component| match component {
            std::path::Component::Normal(part) => part.to_str(),
            _ => None,
        })
        .collect()
}

/// The root prefix a filesystem's files sit under inside a tree.
fn root_of(components: &[&str]) -> String {
    components
        .iter()
        .map(|component| format!("{component}/"))
        .collect()
}

/// Where a package-metadata file sits in a tree: the root of the filesystem
/// it belongs to — `rootfs/` for a chroot, nothing for the tree itself.
fn tree_filesystem(root: &Path, path: &Path) -> Option<String> {
    let components = relative_components(root, path)?;
    PACKAGE_METADATA_TAILS.iter().find_map(|tail| {
        components
            .ends_with(tail)
            .then(|| root_of(&components[..components.len() - tail.len()]))
    })
}

/// The file names a package database or a record beside one can have — the
/// cheap gate in front of the path rules.
fn is_metadata_file_name(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|name| name.to_str()),
        Some(
            "status"
                | "installed"
                | "rpmdb.sqlite"
                | "rpmdb.sqlite-wal"
                | "Packages"
                | "Packages.db"
                | "container-manifest-2"
        )
    )
}

/// Most of an `os-release` worth reading: the file is a few hundred bytes,
/// and anything larger is not one.
const OS_RELEASE_MAX_BYTES: u64 = 64 * 1024;

fn read_os_release_file(path: &Path) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    file.take(OS_RELEASE_MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > OS_RELEASE_MAX_BYTES {
        return Err(format!(
            "it is larger than {OS_RELEASE_MAX_BYTES} bytes and was not read"
        ));
    }
    Ok(bytes)
}

/// Find a tree's package databases, and read an `os-release` for each
/// filesystem that has one. The identities are read before the tree is
/// scanned in parallel, and only once a database exists to match them
/// against: an identity nothing is compared with is not worth a note.
fn tree_metadata(root: &Path, files: &[PathBuf], notes: &mut ScanNotes) -> TreeMetadata {
    let mut databases = HashMap::new();
    for path in files {
        if !is_metadata_file_name(path) {
            continue;
        }
        if let Some(filesystem) = tree_filesystem(root, path) {
            databases.insert(path.clone(), filesystem);
        }
    }
    let mut identities = BTreeMap::new();
    if databases.is_empty() {
        return TreeMetadata {
            databases,
            identities,
        };
    }

    // One identity per filesystem: `etc/os-release` where it has one, else
    // `usr/lib/os-release`, so the two never race on walk order.
    let mut candidates: Vec<(String, bool, &Path)> = Vec::new();
    for path in files {
        if path.file_name().and_then(|name| name.to_str()) != Some("os-release") {
            continue;
        }
        let Some(components) = relative_components(root, path) else {
            continue;
        };
        if components.ends_with(&["etc", "os-release"]) {
            candidates.push((root_of(&components[..components.len() - 2]), true, path));
        } else if components.ends_with(&["usr", "lib", "os-release"]) {
            candidates.push((root_of(&components[..components.len() - 3]), false, path));
        }
    }
    candidates.sort();
    for (filesystem, _, path) in candidates {
        if identities.contains_key(&filesystem) {
            continue;
        }
        let display = path.to_string_lossy();
        match read_os_release_file(path) {
            Ok(bytes) => {
                let release = read_os_release(&display, &bytes, notes);
                identities.insert(filesystem, release);
            }
            Err(error) => {
                notes.coverage.partial_inventories += 1;
                notes.push(format!("{display}: os-release {error}"));
            }
        }
    }
    TreeMetadata {
        databases,
        identities,
    }
}

/// Consume one decoded member immediately. Metadata becomes detections,
/// which can be annotated after later identity members arrive.
#[allow(clippy::too_many_arguments)]
fn scan_member(
    member: &extract::ExtractedMember,
    signatures: &SignatureSet,
    notes: &mut ScanNotes,
    distro: &mut Option<DistroIdentity>,
    detections: &mut Vec<Detection>,
    maven_artifacts: &mut usize,
    maven_bounded: &mut bool,
    depth: usize,
    cancel: &AtomicBool,
) {
    notes.layers.record(&member.path);
    notes.layers.root_entry(&member.path, &member.bytes);
    if scan_os_metadata(&member.path, &member.bytes, true, notes, distro, detections) {
        return;
    }
    if is_manifest_path(&member.path) {
        // Inventory only: a manifest declares a name and a version but
        // never Maven coordinates or an ecosystem, and an advisory
        // query on a guessed identity would answer the wrong package.
        if let Some((name, version)) = parse_manifest_identity(&member.bytes) {
            detections.push(Detection {
                vendor: String::new(),
                product: name,
                version: Some(version.clone()),
                raw_version: Some(version),
                ecosystem: None,
                package_name: None,
                source_package: None,
                path: member.path.clone(),
                source: DetectionSource::JarManifest,
                truncated: false,
            });
        }
        return;
    }
    if is_pom_properties_path(&member.path) {
        if *maven_artifacts >= MAX_MAVEN_ARTIFACTS {
            if !*maven_bounded {
                *maven_bounded = true;
                notes.coverage.partial_inventories += 1;
                notes.push(format!(
                        "Maven coordinates are bounded at {MAX_MAVEN_ARTIFACTS} artifacts per archive; later pom.properties members are not reported"
                    ));
            }
            return;
        }
        if let Some((group, artifact, version)) = parse_pom_properties(&member.bytes) {
            // OSV's Maven ecosystem keys on group:artifact; the bare
            // artifactId would answer for whichever project owns it.
            let coordinates = format!("{group}:{artifact}");
            detections.push(Detection {
                vendor: String::new(),
                product: coordinates.clone(),
                version: Some(version.clone()),
                raw_version: Some(version),
                ecosystem: Some("Maven".to_string()),
                package_name: Some(coordinates),
                source_package: None,
                path: member.path.clone(),
                source: DetectionSource::PomProperties,
                truncated: false,
            });
            *maven_artifacts += 1;
        }
        return;
    }
    if oxaudit_parsers::android_apk::is_android_manifest_path(&member.path) {
        if let Some(manifest) = oxaudit_parsers::android_apk::parse_android_manifest(&member.bytes)
        {
            if let Some(pkg) = manifest.package_name.as_ref().filter(|p| !p.is_empty()) {
                detections.push(Detection {
                    vendor: String::new(),
                    product: pkg.clone(),
                    version: manifest.version_name.clone(),
                    raw_version: manifest.version_name.clone(),
                    ecosystem: None,
                    package_name: Some(pkg.clone()),
                    source_package: None,
                    path: member.path.clone(),
                    source: DetectionSource::JarManifest,
                    truncated: false,
                });
            }
            for issue in &manifest.issues {
                notes.record_apk_issue(crate::binscan::report::ApkSecurityFinding {
                    code: issue.code.into(),
                    severity: issue.severity.into(),
                    cwe: issue.cwe.into(),
                    title: issue.title.into(),
                    detail: issue.detail.clone(),
                    path: member.path.clone(),
                });
            }
            return;
        }
    }
    if oxaudit_parsers::android_apk::is_resources_arsc_path(&member.path) {
        if let Some(resources) = oxaudit_parsers::android_apk::parse_resources_arsc(&member.bytes) {
            for issue in resources.issues {
                notes.record_apk_issue(crate::binscan::report::ApkSecurityFinding {
                    code: issue.code.into(),
                    severity: issue.severity.into(),
                    cwe: issue.cwe.into(),
                    title: issue.title.into(),
                    detail: issue.detail,
                    path: member.path.clone(),
                });
            }
        }
        return;
    }
    if let Some((coordinates, version)) =
        oxaudit_parsers::android_apk::parse_meta_inf_version(&member.path, &member.bytes)
    {
        if *maven_artifacts < MAX_MAVEN_ARTIFACTS {
            detections.push(Detection {
                vendor: String::new(),
                product: coordinates.clone(),
                version: Some(version.clone()),
                raw_version: Some(version),
                ecosystem: Some("Maven".to_string()),
                package_name: Some(coordinates),
                source_package: None,
                path: member.path.clone(),
                source: DetectionSource::PomProperties,
                truncated: false,
            });
            *maven_artifacts += 1;
        }
        return;
    }
    if let Some((coordinates, version)) =
        oxaudit_parsers::android_apk::parse_app_metadata_properties(&member.path, &member.bytes)
    {
        if *maven_artifacts < MAX_MAVEN_ARTIFACTS {
            detections.push(Detection {
                vendor: String::new(),
                product: coordinates.clone(),
                version: Some(version.clone()),
                raw_version: Some(version),
                ecosystem: Some("Maven".to_string()),
                package_name: Some(coordinates),
                source_package: None,
                path: member.path.clone(),
                source: DetectionSource::PomProperties,
                truncated: false,
            });
            *maven_artifacts += 1;
        }
        return;
    }
    if oxaudit_parsers::android_apk::is_apk_signature_path(&member.path) {
        if let Some(sig) = oxaudit_parsers::android_apk::inspect_apk_signature(&member.bytes) {
            if sig.debug_certificate {
                notes.record_apk_issue(crate::binscan::report::ApkSecurityFinding {
                    code: "apk-debug-signed".into(),
                    severity: "high".into(),
                    cwe: "CWE-295".into(),
                    title: "Android APK signed with debug certificate".into(),
                    detail: "APK is signed with an Android Debug certificate and must not be distributed to production".into(),
                    path: member.path.clone(),
                });
            }
            if let Some(algo) = sig.weak_digest_algorithm {
                notes.record_apk_issue(crate::binscan::report::ApkSecurityFinding {
                    code: "apk-weak-signature-algorithm".into(),
                    severity: "medium".into(),
                    cwe: "CWE-327".into(),
                    title: "Android APK uses weak v1 signature digest algorithm".into(),
                    detail: format!("APK v1 signature uses weak digest algorithm {algo}"),
                    path: member.path.clone(),
                });
            }
        }
        return;
    }
    let member_name = member
        .path
        .rsplit('/')
        .next()
        .unwrap_or(&member.path)
        .to_string();
    detections.extend(scan_buffer_at_depth(
        &member.path,
        &member_name,
        &member.bytes,
        false,
        signatures,
        notes,
        distro,
        depth,
        cancel,
    ));
}

/// What an `os-release` names: the identity later package databases are
/// matched against, or the reason none can be.
fn read_os_release(path: &str, bytes: &[u8], notes: &mut ScanNotes) -> os_packages::OsReleaseMatch {
    let release = os_packages::parse_os_release(bytes);
    if let os_packages::OsReleaseMatch::Unsupported(reason) = &release {
        notes.push(reason.clone());
    }
    notes.layers.os_release(path, &release);
    release
}

/// The operating-system metadata an extracted filesystem carries: the
/// `os-release` naming its distribution, a package database, or a record rpm
/// leaves beside one. Returns false for anything else, which is scanned as a
/// file. Every limit is said out loud: a database cut short or left unread
/// must not look like a system without packages.
fn scan_os_metadata(
    path: &str,
    bytes: &[u8],
    read_in_full: bool,
    notes: &mut ScanNotes,
    distro: &mut Option<DistroIdentity>,
    detections: &mut Vec<Detection>,
) -> bool {
    if os_packages::is_os_release_path(path) {
        let release = read_os_release(path, bytes, notes);
        if let os_packages::OsReleaseMatch::Distro(identity) = &release {
            // The first one read names the filesystem until the image's
            // layers are resolved; a tree's caller sets it up front.
            if distro.is_none() {
                *distro = Some(identity.clone());
            }
        }
        return true;
    }
    if os_packages::is_rpmdb_wal_path(path) {
        if !bytes.is_empty() {
            notes.coverage.partial_inventories += 1;
            notes.push(format!(
                "rpm database at {} has an uncheckpointed write-ahead log; the newest package changes may be missing",
                path.trim_end_matches("-wal")
            ));
        }
        return true;
    }
    let rpm_database = if os_packages::is_rpmdb_sqlite_path(path) {
        Some(super::rpmdb::read_sqlite(bytes))
    } else if os_packages::is_rpmdb_bdb_path(path) {
        Some(super::rpmdb::read_bdb(bytes))
    } else if os_packages::is_rpmdb_ndb_path(path) {
        Some(super::rpmdb::read_ndb(bytes))
    } else {
        None
    };
    if let Some(read) = rpm_database {
        match read {
            Ok(database) => {
                // One inventory, counted once however many limits it met.
                if !read_in_full || database.unreadable > 0 || database.truncated {
                    notes.coverage.partial_inventories += 1;
                }
                if database.unreadable > 0 {
                    notes.push(format!(
                        "rpm database at {}: {} package header(s) could not be decoded and are not reported",
                        path, database.unreadable
                    ));
                }
                if database.truncated {
                    notes.push(format!(
                        "package database {path} is bounded at {} packages; later entries are not reported",
                        os_packages::MAX_PACKAGES_PER_DATABASE
                    ));
                }
                let ecosystem = distro
                    .as_ref()
                    .map(|identity| identity.osv_ecosystem.clone());
                for package in database.packages {
                    let evr = package.evr();
                    detections.push(Detection {
                        vendor: String::new(),
                        source_package: package.source_name(),
                        product: package.name.clone(),
                        version: Some(evr.clone()),
                        raw_version: Some(evr),
                        ecosystem: ecosystem.clone(),
                        package_name: Some(package.name),
                        path: path.to_string(),
                        source: DetectionSource::OsPackageDatabase,
                        truncated: false,
                    });
                }
            }
            Err(error) => {
                notes.coverage.partial_inventories += 1;
                notes.push(format!("rpm database at {path} could not be read: {error}"));
            }
        }
        return true;
    }
    let package_list = if os_packages::is_dpkg_status_path(path) {
        Some(os_packages::parse_dpkg_status(bytes))
    } else if os_packages::is_apk_installed_path(path) {
        Some(os_packages::parse_apk_installed(bytes))
    } else if os_packages::is_rpm_container_manifest_path(path) {
        Some(os_packages::parse_rpm_container_manifest(bytes))
    } else {
        None
    };
    if let Some(parsed) = package_list {
        match parsed {
            Ok(inventory) => {
                // One inventory, counted once however many limits it met.
                if !read_in_full
                    || inventory.unreadable > 0
                    || inventory.packages.len() >= os_packages::MAX_PACKAGES_PER_DATABASE
                {
                    notes.coverage.partial_inventories += 1;
                }
                if inventory.unreadable > 0 {
                    notes.push(format!(
                        "package database {path}: {} package record(s) have no usable name or version and are not reported",
                        inventory.unreadable
                    ));
                }
                if inventory.packages.len() >= os_packages::MAX_PACKAGES_PER_DATABASE {
                    notes.push(format!(
                        "package database {path} is bounded at {} packages; later entries are not reported",
                        os_packages::MAX_PACKAGES_PER_DATABASE
                    ));
                }
                let ecosystem = distro
                    .as_ref()
                    .map(|identity| identity.osv_ecosystem.clone());
                for package in inventory.packages {
                    // OSV is asked about the source package at the source version —
                    // that is what Debian, Ubuntu and Alpine file advisories under —
                    // while the component keeps the installed binary's identity.
                    let query_version = package
                        .source_version
                        .clone()
                        .unwrap_or_else(|| package.version.clone());
                    detections.push(Detection {
                        vendor: String::new(),
                        product: package.name.clone(),
                        version: Some(package.version),
                        raw_version: Some(query_version),
                        ecosystem: ecosystem.clone(),
                        package_name: Some(package.name),
                        source_package: package.source_name,
                        path: path.to_string(),
                        source: DetectionSource::OsPackageDatabase,
                        truncated: false,
                    });
                }
            }
            // A database that cannot be read is not a system without packages.
            Err(error) => {
                notes.coverage.partial_inventories += 1;
                notes.push(format!(
                    "package database {path} could not be read: {error}"
                ));
            }
        }
        return true;
    }
    false
}

fn annotate_packages(detections: &mut [Detection], distro: &Option<DistroIdentity>) {
    if let Some(identity) = distro {
        for detection in detections {
            if detection.source == DetectionSource::OsPackageDatabase
                && detection.ecosystem.is_none()
            {
                detection.ecosystem = Some(identity.osv_ecosystem.clone());
            }
        }
    }
}

/// Where a package database sits, for supersession: the image, the layer,
/// the filesystem root inside the layer (empty for the OS itself, non-empty
/// for a chroot or sysroot), and its kind: dpkg, apk, or rpm (SQLite and
/// Berkeley DB, at either rpm location, are one database).
/// `image.tar!/top/layer.tar!/srv/sysroot/var/lib/dpkg/status` →
/// (`image.tar`, `top/layer.tar`, `srv/sysroot/`, `dpkg`); a registry chain
/// `ref@digest!layer-0001.tar!/…` the same way.
fn package_database_location(path: &str) -> Option<(&str, &str, &str, &'static str)> {
    const SUFFIXES: [(&str, &str); 6] = [
        ("var/lib/dpkg/status", "dpkg"),
        ("lib/apk/db/installed", "apk"),
        ("var/lib/rpm/rpmdb.sqlite", "rpm"),
        ("usr/lib/sysimage/rpm/rpmdb.sqlite", "rpm"),
        ("var/lib/rpm/Packages", "rpm"),
        ("usr/lib/sysimage/rpm/Packages", "rpm"),
    ];
    let (suffix, kind) = SUFFIXES.iter().find(|(suffix, _)| path.ends_with(suffix))?;
    let mut parts = path.splitn(3, '!');
    let image = parts.next()?;
    let layer = parts.next()?;
    let inside = parts.next()?.trim_start_matches('/');
    let root = inside.strip_suffix(suffix)?;
    Some((image, layer, root, kind))
}

/// A layer's name as extraction writes it into member paths: no leading `/`
/// or `./`, and a compressed layer's suffix reduced (`layer.tar.gz` →
/// `layer.tar`), so manifest and registry names match detection paths.
fn layer_name(name: &str) -> String {
    let name = name.trim_start_matches('/');
    oxaudit_archive::extract::strip_archive_suffix(name.strip_prefix("./").unwrap_or(name))
}

// --- image layers ---------------------------------------------------------

/// The layer a path's content sits in, and the file it is there, once that
/// layer is a nested container of the one being read:
/// `image.tar!/top/layer.tar!/app/lib/x.jar!/META-INF/MANIFEST.MF` is the
/// file `app/lib/x.jar` of layer `top/layer.tar`. `None` for anything
/// directly inside the container being read, and for a filesystem embedded in
/// a member (`fw.bin!sqfs@0x2000!/bin/busybox`), which is not a layer.
fn place(path: &str) -> Option<(&str, &str)> {
    let mut components = path.splitn(3, '!');
    components.next()?;
    let layer = components.next()?.trim_start_matches('/');
    if layer.starts_with("sqfs@") {
        return None;
    }
    let inside = components.next()?.trim_start_matches('/');
    Some((layer, inside.split('!').next().unwrap_or(inside)))
}

/// Whether `file` lies inside `directory`, which may be a layer's root.
fn under(file: &str, directory: &str) -> bool {
    file.strip_prefix(directory)
        .is_some_and(|rest| directory.is_empty() || rest.starts_with('/'))
}

/// What a scan saw of the nested containers inside the one it is reading:
/// enough to rebuild each image's merged filesystem, in which only the
/// topmost copy of a path exists.
#[derive(Debug, Default)]
struct LayerBook {
    /// The files each nested container holds, keyed by that container's own
    /// member path: `image.tar!/top/layer.tar!/bin/busybox` files
    /// `bin/busybox` under `top/layer.tar`.
    files: BTreeMap<String, BTreeSet<String>>,
    /// Deletion markers by the layer holding them: the path they act on —
    /// empty for the layer's root — and whether they empty a directory
    /// rather than remove it.
    whiteouts: BTreeMap<String, Vec<(String, bool)>>,
    /// Every `os-release` a layer holds, with what it names.
    os_releases: Vec<(String, os_packages::OsReleaseMatch)>,
    /// `manifest.json` at the root of the container being read, once seen.
    manifest: RootManifest,
    /// `repositories`, which marks a save from before `manifest.json`.
    legacy: bool,
    /// `oci-layout` and `index.json`, which mark one saved in OCI form.
    oci_layout: bool,
    oci_index: bool,
    /// Raw `index.json` bytes from an OCI archive tar (bounded to `MAX_MANIFEST_BYTES`).
    oci_index_bytes: Option<Vec<u8>>,
    /// Small JSON blobs under `blobs/sha256/<hex>` seen at the root of an OCI archive tar.
    oci_json_blobs: HashMap<String, Vec<u8>>,
    /// Resolved OCI archive layer stacks once `index.json` + manifest blobs are inspected.
    oci_stacks: Option<Result<Vec<Vec<String>>, String>>,
    /// Layer order known before any member is read — a registry pull's or an
    /// OCI layout's — for images whose layers are separate files.
    stacks: Option<Vec<Vec<String>>>,
    /// The key each layer is recorded under, by the name its paths carry.
    keys: HashMap<String, String>,
    /// The container being read, for notes about it.
    container: String,
}

/// What the `manifest.json` at the root of the container being read is.
#[derive(Debug, Default, PartialEq, Eq)]
enum RootManifest {
    #[default]
    Absent,
    /// Valid, but not the array of images a saved image declares: some other
    /// product's manifest, which says nothing about layers.
    Foreign,
    /// A saved image's, read or not.
    Image(Result<Vec<Vec<String>>, String>),
}

/// Whether the container is a saved image, and what is known about the order
/// of its layers.
#[derive(Debug, PartialEq, Eq)]
enum LayerOrder<'a> {
    /// Nothing says it is one: its nested archives are independent, and
    /// nothing in them supersedes anything.
    NotAnImage,
    /// Each image's layers, bottom first.
    Ordered(&'a [Vec<String>]),
    /// It is one, but its layers cannot be put in order.
    Unreadable(&'a str),
}

/// Most of a `manifest.json` worth reading: a save of hundreds of tags is a
/// few kilobytes.
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;

/// The layer stacks a saved image's `manifest.json` declares: one per image,
/// bottom first, each layer named as extraction names the container it is
/// read as.
fn parse_root_manifest(bytes: &[u8]) -> RootManifest {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return RootManifest::Image(Err(format!(
            "its manifest.json is {} bytes, over the {}-byte limit",
            bytes.len(),
            MAX_MANIFEST_BYTES
        )));
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => return RootManifest::Image(Err("its manifest.json is not valid UTF-8".into())),
    };
    let manifest: serde_json::Value = match serde_json::from_str(text) {
        Ok(manifest) => manifest,
        Err(error) => {
            return RootManifest::Image(Err(format!(
                "its manifest.json is not valid JSON: {error}"
            )))
        }
    };
    let Some(images) = manifest.as_array() else {
        return RootManifest::Foreign;
    };
    let stacks = images
        .iter()
        .map(|image| {
            let layers = image
                .get("Layers")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| "an image in its manifest.json has no Layers array".to_string())?;
            layers
                .iter()
                .map(|layer| {
                    layer.as_str().map(layer_name).ok_or_else(|| {
                        "its manifest.json lists a layer that is not a name".to_string()
                    })
                })
                .collect()
        })
        .collect();
    RootManifest::Image(stacks)
}

/// Why a lower layer's file is absent from an image's merged filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Removal {
    /// A layer above holds a file at the same path.
    Replaced,
    /// A layer above carries a whiteout covering it.
    Deleted,
}

/// What became of one file of one layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// Still in the image with this index among those sharing the layer.
    Present(usize),
    /// No image lists its layer, so nothing can be said about it.
    Unlisted,
    /// Gone from every image that lists its layer.
    Removed(Removal),
}

/// What applying an image's layers changed.
#[derive(Debug, Default)]
struct Resolution {
    notes: Vec<String>,
    unordered: bool,
}

/// The files a note names: sorted, and the first few only.
fn listed(files: &BTreeSet<String>) -> String {
    let names: Vec<&str> = files.iter().map(String::as_str).collect();
    if names.len() > 10 {
        format!("{} and {} more", names[..10].join(", "), names.len() - 10)
    } else {
        names.join(", ")
    }
}

impl LayerBook {
    fn order(&self) -> LayerOrder<'_> {
        if let Some(stacks) = &self.stacks {
            return LayerOrder::Ordered(stacks);
        }
        let marked = self.legacy || (self.oci_layout && self.oci_index);
        match &self.manifest {
            RootManifest::Image(Ok(stacks)) => LayerOrder::Ordered(stacks),
            RootManifest::Image(Err(reason)) => LayerOrder::Unreadable(reason),
            RootManifest::Foreign if marked => {
                LayerOrder::Unreadable("its manifest.json is not one of images")
            }
            RootManifest::Absent if self.oci_layout && self.oci_index => match &self.oci_stacks {
                Some(Ok(stacks)) => LayerOrder::Ordered(stacks),
                Some(Err(reason)) => LayerOrder::Unreadable(reason),
                None => LayerOrder::Unreadable("its OCI index.json could not be resolved"),
            },
            RootManifest::Absent if marked => LayerOrder::Unreadable("it has no manifest.json"),
            RootManifest::Absent | RootManifest::Foreign => LayerOrder::NotAnImage,
        }
    }

    /// Resolve `oci-archive` (`index.json` + `blobs/sha256/<hex>`) layer stacks
    /// when a saved OCI tarball has no Docker `manifest.json`.
    fn finalize_oci_archive(&mut self) {
        if self.manifest != RootManifest::Absent || !self.oci_layout || !self.oci_index {
            return;
        }
        let Some(index_bytes) = self.oci_index_bytes.as_deref() else {
            self.oci_stacks = Some(Err("its OCI index.json exceeded the size limit".into()));
            return;
        };
        let index: serde_json::Value = match serde_json::from_slice(index_bytes) {
            Ok(v) => v,
            Err(e) => {
                self.oci_stacks = Some(Err(format!("its OCI index.json is not valid JSON: {e}")));
                return;
            }
        };
        let Some(entries) = index.get("manifests").and_then(serde_json::Value::as_array) else {
            self.oci_stacks = Some(Err("its OCI index.json lists no manifests".into()));
            return;
        };
        let mut manifest_digests = Vec::new();
        for entry in entries {
            let Some(digest) = entry
                .get("digest")
                .and_then(serde_json::Value::as_str)
                .and_then(|d| d.strip_prefix("sha256:"))
            else {
                continue;
            };
            let media_type = entry
                .get("mediaType")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let blob_key = format!("blobs/sha256/{digest}");
            if media_type.contains("index") || media_type.contains("manifest.list") {
                if let Some(nested_bytes) = self.oci_json_blobs.get(&blob_key) {
                    if let Ok(nested) = serde_json::from_slice::<serde_json::Value>(nested_bytes) {
                        if let Some(nested_entries) = nested
                            .get("manifests")
                            .and_then(serde_json::Value::as_array)
                        {
                            for nested_entry in nested_entries {
                                if let Some(nd) = nested_entry
                                    .get("digest")
                                    .and_then(serde_json::Value::as_str)
                                    .and_then(|d| d.strip_prefix("sha256:"))
                                {
                                    manifest_digests.push(format!("blobs/sha256/{nd}"));
                                }
                            }
                        }
                    }
                }
            } else {
                manifest_digests.push(blob_key);
            }
        }
        let mut stacks = Vec::new();
        for manifest_blob in manifest_digests {
            let Some(bytes) = self.oci_json_blobs.get(&manifest_blob) else {
                continue;
            };
            let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(bytes) else {
                continue;
            };
            let Some(layer_entries) = manifest.get("layers").and_then(serde_json::Value::as_array)
            else {
                continue;
            };
            let stack: Vec<String> = layer_entries
                .iter()
                .filter_map(|layer| {
                    let digest = layer
                        .get("digest")
                        .and_then(serde_json::Value::as_str)?
                        .strip_prefix("sha256:")?;
                    Some(layer_name(&format!("blobs/sha256/{digest}")))
                })
                .collect();
            if !stack.is_empty() {
                stacks.push(stack);
            }
        }
        if stacks.is_empty() {
            self.oci_stacks = Some(Err(
                "its OCI index.json resolved no readable image manifests".into(),
            ));
        } else {
            self.oci_stacks = Some(Ok(stacks));
        }
    }

    /// Note one member. Only the structure matters here — which nested
    /// container holds which file, and which entries at the root mark a saved
    /// image — never the content beyond a manifest's.
    fn record(&mut self, path: &str) {
        let Some((layer, file)) = place(path) else {
            return;
        };
        if self.container.is_empty() {
            self.container = path.split('!').next().unwrap_or(path).to_owned();
        }
        let key = self.key(layer);
        match self.files.get_mut(&key) {
            // Most of an image's members share a handful of layers.
            Some(files) => {
                files.insert(file.to_owned());
            }
            None => {
                self.files.entry(key).or_default().insert(file.to_owned());
            }
        }
    }

    /// The key a layer is recorded under: every form of its name — a
    /// leading slash, a compression suffix — reduces to one.
    fn key(&mut self, layer: &str) -> String {
        if let Some(key) = self.keys.get(layer) {
            return key.clone();
        }
        let key = layer_name(layer);
        self.keys.insert(layer.to_owned(), key.clone());
        key
    }

    /// Note an entry directly inside the container being read.
    fn root_entry(&mut self, path: &str, bytes: &[u8]) {
        let Some((_, name)) = path.split_once('!') else {
            return;
        };
        let name = name.trim_start_matches('/');
        if name.contains('!') {
            return;
        }
        if let Some(hex) = name.strip_prefix("blobs/sha256/") {
            if !hex.contains('/')
                && hex.len() == 64
                && hex.bytes().all(|b| b.is_ascii_hexdigit())
                && bytes.len() <= MAX_MANIFEST_BYTES
                && self.oci_json_blobs.len() < 64
                && bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{')
            {
                self.oci_json_blobs
                    .insert(format!("blobs/sha256/{hex}"), bytes.to_vec());
            }
            return;
        }
        if name.contains('/') {
            return;
        }
        match name {
            "manifest.json" if self.manifest == RootManifest::Absent => {
                self.manifest = parse_root_manifest(bytes)
            }
            "repositories" => self.legacy = true,
            "oci-layout" => self.oci_layout = true,
            "index.json" => {
                self.oci_index = true;
                if bytes.len() <= MAX_MANIFEST_BYTES {
                    self.oci_index_bytes = Some(bytes.to_vec());
                }
            }
            _ => {}
        }
    }

    fn whiteout(&mut self, whiteout: &extract::Whiteout) {
        let (path, opaque) = match whiteout {
            extract::Whiteout::Delete(path) => (path, false),
            extract::Whiteout::Opaque(path) => (path, true),
        };
        let Some((layer, file)) = place(path) else {
            return;
        };
        let key = self.key(layer);
        self.whiteouts
            .entry(key)
            .or_default()
            .push((file.to_owned(), opaque));
    }

    fn os_release(&mut self, path: &str, release: &os_packages::OsReleaseMatch) {
        if place(path).is_some() && !matches!(release, os_packages::OsReleaseMatch::NotOsRelease) {
            self.os_releases.push((path.to_owned(), release.clone()));
        }
    }

    /// What the layers above `layer` do to `file` in one image: replace it,
    /// or delete it with a whiteout. `None` when the image still shows it.
    fn hidden_by(&self, stack: &[String], layer: &str, file: &str) -> Option<Removal> {
        const RPM_DB_SUFFIXES: [&str; 4] = [
            "var/lib/rpm/rpmdb.sqlite",
            "usr/lib/sysimage/rpm/rpmdb.sqlite",
            "var/lib/rpm/Packages",
            "usr/lib/sysimage/rpm/Packages",
        ];
        let rpm_root = RPM_DB_SUFFIXES
            .iter()
            .find_map(|suffix| file.strip_suffix(suffix))
            .filter(|root| root.is_empty() || root.ends_with('/'));

        let above = stack.iter().rposition(|name| name == layer)? + 1;
        stack[above..].iter().find_map(|upper| {
            self.files
                .get(upper)
                .is_some_and(|files| {
                    files.contains(file)
                        || rpm_root.is_some_and(|root| {
                            RPM_DB_SUFFIXES
                                .iter()
                                .any(|suffix| files.contains(&format!("{root}{suffix}")))
                        })
                })
                .then_some(Removal::Replaced)
                .or_else(|| {
                    self.whiteouts
                        .get(upper)?
                        .iter()
                        .find_map(|(path, opaque)| {
                            // An opaque directory hides what is under it and keeps
                            // the directory itself; a deletion takes both.
                            let hidden = if *opaque {
                                under(file, path)
                            } else {
                                file == path || under(file, path)
                            };
                            hidden.then_some(Removal::Deleted)
                        })
                })
        })
    }

    /// What became of one file of one layer across every image using it.
    fn fate(&self, stacks: &[Vec<String>], layer: &str, file: &str) -> Fate {
        let using: Vec<usize> = (0..stacks.len())
            .filter(|&index| stacks[index].iter().any(|name| name == layer))
            .collect();
        if using.is_empty() {
            return Fate::Unlisted;
        }
        let hidden: Vec<Option<Removal>> = using
            .iter()
            .map(|&index| self.hidden_by(&stacks[index], layer, file))
            .collect();
        // `hidden` is compacted to the images using the layer (`using`), so
        // its indexes are positions within `using`, not global stack indexes.
        hidden.iter().position(Option::is_none).map_or_else(
            || Fate::Removed(hidden[0].expect("every image using the layer hides the file")),
            |at| Fate::Present(using[at]),
        )
    }

    /// The `os-release` a layer shows for one filesystem root in one image.
    fn release_in<'a>(
        &'a self,
        stack: &[String],
        layer: &str,
        root: &str,
        releases: &[(&str, &str, &'a os_packages::OsReleaseMatch)],
    ) -> Option<&'a os_packages::OsReleaseMatch> {
        let names = [
            format!("{root}etc/os-release"),
            format!("{root}usr/lib/os-release"),
        ];
        releases.iter().find_map(|&(at, file, release)| {
            (at == layer
                && names.iter().any(|name| name == file)
                && self.hidden_by(stack, layer, file).is_none())
            .then_some(release)
        })
    }

    /// The identity a layer's package database is matched against: the
    /// `os-release` its own filesystem root shows in that layer, else the
    /// topmost one that root shows anywhere in the image, else — for a
    /// chroot's database — the image's own.
    fn identity<'a>(
        &'a self,
        stack: &[String],
        layer: &str,
        root: &str,
        releases: &[(&str, &str, &'a os_packages::OsReleaseMatch)],
    ) -> Option<&'a os_packages::OsReleaseMatch> {
        self.release_in(stack, layer, root, releases)
            .or_else(|| self.visible_release(stack, root, releases))
            // A chroot with no identity of its own is matched against the image's.
            .or_else(|| {
                (!root.is_empty())
                    .then(|| self.visible_release(stack, "", releases))
                    .flatten()
            })
    }

    /// The `os-release` a filesystem root shows where it is still visible,
    /// from the top down.
    fn visible_release<'a>(
        &'a self,
        stack: &[String],
        root: &str,
        releases: &[(&str, &str, &'a os_packages::OsReleaseMatch)],
    ) -> Option<&'a os_packages::OsReleaseMatch> {
        stack
            .iter()
            .rev()
            .find_map(|upper| self.release_in(stack, upper, root, releases))
    }

    /// Reduce the detections to each image's merged filesystem, and give its
    /// package entries the identity that filesystem declares. A container
    /// that is not a saved image is left exactly as scanned.
    fn resolve(&mut self, detections: &mut Vec<Detection>) -> Resolution {
        self.finalize_oci_archive();
        let mut resolution = Resolution::default();
        let stacks: &[Vec<String>] = match self.order() {
            LayerOrder::NotAnImage => return resolution,
            LayerOrder::Ordered(stacks) => stacks,
            LayerOrder::Unreadable(reason) => {
                if detections
                    .iter()
                    .any(|detection| place(&detection.path).is_some())
                {
                    resolution.unordered = true;
                    resolution.notes.push(format!(
                        "{}: its layers are reported as scanned although their order is unknown ({reason}), so files a later layer replaced or deleted may be listed as present",
                        self.container
                    ));
                }
                return resolution;
            }
        };
        let releases: Vec<(&str, &str, &os_packages::OsReleaseMatch)> = self
            .os_releases
            .iter()
            .filter_map(|(path, release)| place(path).map(|(layer, file)| (layer, file, release)))
            .collect();

        // Every detection of one file shares its fate, and an image holds far
        // fewer files than package entries.
        let mut fates: BTreeMap<&str, BTreeMap<String, Fate>> = BTreeMap::new();
        for detection in detections.iter() {
            let Some((layer, file)) = place(&detection.path) else {
                continue;
            };
            let Some(layer) = self.keys.get(layer).map(String::as_str) else {
                continue;
            };
            if fates.get(layer).and_then(|files| files.get(file)).is_none() {
                let fate = self.fate(stacks, layer, file);
                fates
                    .entry(layer)
                    .or_default()
                    .entry(file.to_owned())
                    .or_insert(fate);
            }
        }

        let mut replaced: (usize, BTreeSet<String>) = (0, BTreeSet::new());
        let mut deleted: (usize, BTreeSet<String>) = (0, BTreeSet::new());
        let mut unlisted: (usize, BTreeSet<String>) = (0, BTreeSet::new());
        detections.retain(|detection| {
            let Some((layer, file)) = place(&detection.path) else {
                return true;
            };
            let Some(layer) = self.keys.get(layer).map(String::as_str) else {
                return true;
            };
            match fates.get(layer).and_then(|files| files.get(file)) {
                Some(Fate::Present(_)) => true,
                Some(Fate::Unlisted) => {
                    unlisted.0 += 1;
                    unlisted.1.insert(layer.to_owned());
                    true
                }
                Some(Fate::Removed(Removal::Replaced)) => {
                    replaced.0 += 1;
                    replaced.1.insert(file.to_owned());
                    false
                }
                Some(Fate::Removed(Removal::Deleted)) => {
                    deleted.0 += 1;
                    deleted.1.insert(file.to_owned());
                    false
                }
                None => true,
            }
        });

        for ((count, files), how) in [
            (replaced, "a later layer replaced their file"),
            (deleted, "a later layer's whiteout deleted them"),
        ] {
            if count > 0 {
                resolution.notes.push(format!(
                    "{count} detection(s) from lower layers are not part of the merged image: {how} ({})",
                    listed(&files)
                ));
            }
        }
        if unlisted.0 > 0 {
            resolution.unordered = true;
            resolution.notes.push(format!(
                "{} detection(s) are in layers no manifest entry lists ({}); their order against the listed layers is unknown, so files a later layer replaced or deleted may be listed as present",
                unlisted.0,
                listed(&unlisted.1)
            ));
        }

        for detection in detections
            .iter_mut()
            .filter(|detection| detection.source == DetectionSource::OsPackageDatabase)
        {
            let Some((layer, file)) = place(&detection.path) else {
                continue;
            };
            let Some(layer) = self.keys.get(layer).map(String::as_str) else {
                continue;
            };
            let Some(Fate::Present(index)) = fates.get(layer).and_then(|files| files.get(file))
            else {
                continue;
            };
            let root =
                package_database_location(&detection.path).map_or("", |(_, _, root, _)| root);
            let ecosystem = self
                .identity(&stacks[*index], layer, root, &releases)
                .and_then(|release| match release {
                    os_packages::OsReleaseMatch::Distro(identity) => {
                        Some(identity.osv_ecosystem.clone())
                    }
                    _ => None,
                });
            detection.ecosystem = ecosystem;
        }
        resolution
    }
}

fn finish_metadata(
    detections: &mut Vec<Detection>,
    distro: &Option<DistroIdentity>,
    notes: &mut ScanNotes,
) {
    annotate_packages(detections, distro);
    notes.resolve_layers(detections);
    let unannotated = detections
        .iter()
        .filter(|detection| {
            detection.source == DetectionSource::OsPackageDatabase && detection.ecosystem.is_none()
        })
        .count();
    if unannotated > 0 {
        notes.push(format!("{unannotated} package(s) from a package database carry no distribution identity (no usable os-release in this target); they are reported as components but not matched against a distribution advisory source"));
    }
    supersede_manifest_identities(detections);
}

/// Maven coordinates are the identity an advisory query needs. Where a JAR
/// declares both, its manifest's bare title would only repeat them as a
/// second, unqueryable row — so the coordinates supersede it. Only the same
/// archive counts: separate JARs routinely reuse a title such as `core`, and
/// each is its own inventory.
fn supersede_manifest_identities(detections: &mut Vec<Detection>) {
    let maven: Vec<(String, String)> = detections
        .iter()
        .filter(|detection| detection.source == DetectionSource::PomProperties)
        .map(|detection| {
            (
                archive_of(&detection.path).to_owned(),
                detection
                    .product
                    .rsplit(':')
                    .next()
                    .unwrap_or(&detection.product)
                    .to_ascii_lowercase(),
            )
        })
        .collect();
    detections.retain(|detection| {
        detection.source != DetectionSource::JarManifest
            || !maven.iter().any(|(archive, artifact)| {
                archive == archive_of(&detection.path)
                    && artifact == &detection.product.to_ascii_lowercase()
            })
    });
}

/// The container a member was extracted from: everything before its last `!`.
fn archive_of(path: &str) -> &str {
    path.rsplit_once('!').map_or(path, |(archive, _)| archive)
}

/// Cap on Maven artifacts read from one member list, so a crafted archive
/// cannot flood the detection list — or the one-request-per-package OSV
/// enrichment loop — with pom.properties members.
const MAX_MAVEN_ARTIFACTS: usize = 2_000;

/// `META-INF/maven/<group>/<artifact>/pom.properties` — the coordinates a
/// Maven- or Gradle-built JAR embeds beside its classes. The layout is the
/// contract: shallower pom.properties files are not Maven coordinates.
fn is_pom_properties_path(path: &str) -> bool {
    let mut segments = path.rsplit('/');
    if segments.next() != Some("pom.properties") {
        return false;
    }
    if segments.next().is_none() || segments.next().is_none() {
        return false;
    }
    segments.next() == Some("maven")
}

/// `META-INF/MANIFEST.MF` at the root of a JAR.
fn is_manifest_path(path: &str) -> bool {
    path.ends_with("META-INF/MANIFEST.MF")
}

/// The identity a JAR's manifest declares: (name, version). The name
/// prefers the build title (`Implementation-Title`), falling back to the
/// OSGi symbolic name and the Java module name. A manifest never carries
/// Maven `group:artifact` coordinates, so callers report this identity as
/// inventory only — never as an advisory query, which would guess.
fn parse_manifest_identity(bytes: &[u8]) -> Option<(String, String)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut title = None;
    let mut symbolic_name = None;
    let mut module_name = None;
    let mut version = None;
    // Manifest headers fold continuation lines starting with a single
    // space onto the previous value.
    let mut folded = String::new();
    for line in text.lines() {
        if let Some(continuation) = line.strip_prefix(' ') {
            folded.push_str(continuation.trim_end());
            continue;
        }
        if let Some((key, value)) = folded.split_once(':') {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            match key.trim() {
                "Implementation-Title" | "Bundle-Name" => title = Some(value.to_string()),
                "Bundle-SymbolicName" => {
                    // `symbolic-name; directive=…` — take the name before `;`.
                    symbolic_name = Some(value.split(';').next().unwrap_or(value).to_string());
                }
                "Automatic-Module-Name" => module_name = Some(value.to_string()),
                "Implementation-Version" | "Bundle-Version" => version = Some(value.to_string()),
                _ => {}
            }
        }
        folded = line.to_string();
    }
    // The final folded line never loops back through the parser.
    if let Some((key, value)) = folded.split_once(':') {
        let value = value.trim();
        match key.trim() {
            "Implementation-Title" | "Bundle-Name" if !value.is_empty() => {
                title = Some(value.to_string())
            }
            "Bundle-SymbolicName" if !value.is_empty() => {
                symbolic_name = Some(value.split(';').next().unwrap_or(value).to_string())
            }
            "Automatic-Module-Name" if !value.is_empty() => module_name = Some(value.to_string()),
            "Implementation-Version" | "Bundle-Version" if !value.is_empty() => {
                version = Some(value.to_string())
            }
            _ => {}
        }
    }
    let name = title
        .or(symbolic_name)
        .or(module_name)
        .filter(|name| !name.is_empty() && name.len() <= 200)?;
    let version = version.filter(|version| !version.is_empty() && version.len() <= 64)?;
    Some((name, version))
}

/// group, artifact, version — only when all three are present, because an
/// advisory query needs every coordinate.
fn parse_pom_properties(bytes: &[u8]) -> Option<(String, String, String)> {
    let text = std::str::from_utf8(bytes).ok()?;
    let mut group = None;
    let mut artifact = None;
    let mut version = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "groupId" => group = Some(value.to_string()),
            "artifactId" => artifact = Some(value.to_string()),
            "version" => version = Some(value.to_string()),
            _ => {}
        }
    }
    Some((group?, artifact?, version?))
}

/// Build a spec-compliant Package URL (PURL) from a detection when provenance
/// supplies a known ecosystem and version.
pub(crate) fn detection_purl(ecosystem: Option<&str>, name: &str, version: &str) -> Option<String> {
    let eco = ecosystem?;
    if name.is_empty() || version.is_empty() {
        return None;
    }
    let eco_base = eco.split(':').next().unwrap_or(eco);
    match eco_base {
        "crates.io" => Some(format!("pkg:cargo/{name}@{version}")),
        "Go" => Some(format!("pkg:golang/{name}@{version}")),
        "Maven" => {
            if let Some((group, artifact)) = name.split_once(':') {
                Some(format!("pkg:maven/{group}/{artifact}@{version}"))
            } else {
                Some(format!("pkg:maven/{name}@{version}"))
            }
        }
        "PyPI" => Some(format!("pkg:pypi/{name}@{version}")),
        "npm" => Some(format!("pkg:npm/{}@{version}", name.replace('@', "%40"))),
        "Debian" | "Ubuntu" => Some(format!(
            "pkg:deb/{}/{name}@{version}",
            eco_base.to_ascii_lowercase()
        )),
        "Alpine" => Some(format!("pkg:apk/alpine/{name}@{version}")),
        "Red Hat" | "Rocky Linux" | "AlmaLinux" | "openSUSE" | "Azure Linux" | "openEuler" => {
            let ns = eco_base.to_ascii_lowercase().replace(' ', "-");
            Some(format!("pkg:rpm/{ns}/{name}@{version}"))
        }
        _ => None,
    }
}

pub fn fold(detections: Vec<Detection>) -> Vec<BinaryComponent> {
    let mut grouped: BTreeMap<(String, String), (BinaryComponent, DetectionSource)> =
        BTreeMap::new();

    for detection in detections {
        let version = detection.version.clone().unwrap_or_default();
        let purl = detection_purl(
            detection.ecosystem.as_deref(),
            detection
                .package_name
                .as_deref()
                .unwrap_or(&detection.product),
            &version,
        );
        let key = (detection.product.to_ascii_lowercase(), version.clone());
        match grouped.get_mut(&key) {
            None => {
                grouped.insert(
                    key,
                    (
                        BinaryComponent {
                            vendor: detection.vendor,
                            product: detection.product,
                            version,
                            ecosystem: detection.ecosystem,
                            purl,
                            paths: vec![detection.path],
                            vulnerabilities: Vec::new(),
                            detected_by: vec![NATIVE.to_string()],
                        },
                        detection.source,
                    ),
                );
            }
            Some((component, best)) => {
                if !component.paths.contains(&detection.path) {
                    component.paths.push(detection.path);
                }
                // A signature knows the vendor; the package note does not.
                if component.vendor.is_empty() && !detection.vendor.is_empty() {
                    component.vendor = detection.vendor;
                }
                if component.ecosystem.is_none() {
                    component.ecosystem = detection.ecosystem;
                }
                if component.purl.is_none() {
                    component.purl = purl;
                }
                if detection.source > *best {
                    *best = detection.source;
                }
            }
        }
    }

    let mut components: Vec<BinaryComponent> = grouped
        .into_values()
        .map(|(component, _)| component)
        .collect();
    components.sort_by(|a, b| a.product.cmp(&b.product).then(a.version.cmp(&b.version)));
    components
}

/// A completed native scan, plus what would need asking to enrich it.
#[derive(Debug)]
pub struct NativeScan {
    pub result: BinaryScanResult,
    /// One entry per component that can be looked up, carrying both version
    /// forms and the ecosystem — see [`super::enrich`].
    pub queries: Vec<super::enrich::ComponentQuery>,
    /// What the scan could not examine. A run with any of it is not complete.
    pub coverage: ScanCoverage,
    /// Which components no advisory source can be asked about, counted
    /// whether or not anything else could be.
    pub advisory: super::enrich::AdvisoryCoverage,
    /// What extraction did, when it did anything: budgets hit, members
    /// skipped. Honest coverage statements, not decoration.
    pub notes: Vec<String>,
}

impl NativeScan {
    fn finish(
        target: String,
        detections: Vec<Detection>,
        notes: ScanNotes,
        started: std::time::Instant,
        on_progress: &dyn Fn(String),
    ) -> Self {
        let queries = super::enrich::queries_from(&detections);
        let components = fold(detections);
        on_progress(format!("{} components detected", components.len()));
        Self {
            advisory: super::enrich::advisory_coverage(&components, &queries),
            coverage: notes.coverage,
            notes: notes.lines,
            queries,
            result: BinaryScanResult {
                target,
                summary: BinaryScanSummary {
                    components: components.len(),
                    ..BinaryScanSummary::default()
                },
                components,
                database_last_updated: None,
                duration_ms: started.elapsed().as_millis() as u64,
                scanners: vec![NATIVE.to_string()],
                semantic_analysis: None,
                apk_issues: notes.apk_issues,
            },
        }
    }
}

/// Say which components no advisory source can be asked about. Emitted
/// before any lookup, in every mode, so an inventory that cannot be queried
/// never reads as an inventory without vulnerabilities.
pub fn advisory_coverage_notes(coverage: &super::enrich::AdvisoryCoverage) -> Vec<String> {
    let mut notes = Vec::new();
    if coverage.versionless > 0 {
        notes.push(format!(
            "{} component(s) carry no version, so there is no advisory lookup for them; their vulnerabilities are not evaluated",
            coverage.versionless
        ));
    }
    if coverage.unqueryable > 0 {
        notes.push(format!(
            "{} component(s) carry a version but name neither a CPE vendor nor an OSV ecosystem, so no advisory source can be asked about them; their vulnerabilities are not evaluated",
            coverage.unqueryable
        ));
    }
    notes
}

/// Scan a file or directory.
pub fn scan(
    root: &Path,
    cancel: Arc<AtomicBool>,
    on_progress: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<NativeScan, String> {
    let started = std::time::Instant::now();
    let mut files = candidates_with_budget(root, MAX_BINARY_FILES, MAX_BINARY_BYTES, &cancel)?;
    // A directory walk lists files in the operating system's order. Notes
    // follow files, and two scans of one tree must not differ.
    files.sort();
    on_progress(format!("{} files to examine", files.len()));
    let (units, mut notes) = scan_units(&files);
    let layer_blobs: usize = units
        .iter()
        .filter_map(|unit| match unit {
            ScanUnit::Image { layers, .. } => Some(layers.len()),
            ScanUnit::File(_) => None,
        })
        .sum();
    if layer_blobs > 0 {
        on_progress(format!("{layer_blobs} OCI layout layer blob(s) recognized"));
    }
    // Read before the tree is split across workers: a database and its
    // os-release are rarely scanned by the same one.
    let trees = tree_metadata(root, &files, &mut notes);

    let signatures: &SignatureSet = &SIGNATURES;
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(NATIVE_WORKERS)
        .thread_name(|index| format!("oxaudit-binscan-{index}"))
        .build()
        .map_err(|error| format!("cannot prepare binary scan workers: {error}"))?;
    let scans: Vec<(Vec<Detection>, ScanNotes)> = pool.install(|| {
        units
            .par_iter()
            .map(|unit| scan_unit(unit, &trees, signatures, &cancel, on_progress.as_ref()))
            .collect()
    });

    if cancel.load(Ordering::Relaxed) {
        return Err("scan cancelled".into());
    }

    let mut detections = Vec::new();
    for (found, unit_notes) in scans {
        detections.extend(found);
        notes.absorb(unit_notes);
    }
    Ok(NativeScan::finish(
        root.to_string_lossy().into_owned(),
        detections,
        notes,
        started,
        on_progress.as_ref(),
    ))
}

/// What one worker scans on its own.
enum ScanUnit {
    File(PathBuf),
    /// The layers of one image an OCI layout names, bottom first. `display`
    /// is what every member path starts with.
    Image {
        display: String,
        layers: Vec<(String, PathBuf)>,
    },
}

/// An OCI layer's alias is `<image>!layer-0003`: the image every member path
/// starts with, and the layer's own name.
fn split_alias(alias: &str) -> (String, String) {
    match alias.rsplit_once('!') {
        Some((image, layer)) => (image.to_owned(), layer.to_owned()),
        None => (alias.to_owned(), alias.to_owned()),
    }
}

/// Split the files into what can be scanned on its own: a file, or the
/// layers of one image an OCI layout names — they have to be read together
/// and in order, so they are one unit, and a blob two images share is read
/// once for each: its place in the layers, and what it hides, differs.
fn scan_units(files: &[PathBuf]) -> (Vec<ScanUnit>, ScanNotes) {
    let mut notes = ScanNotes::default();
    let mut units: Vec<ScanUnit> = Vec::new();
    let mut layered: HashMap<PathBuf, ()> = HashMap::new();
    for root in oci_roots(files) {
        match oxaudit_archive::oci::read_layout(&root) {
            Ok(layout) => {
                // A skipped manifest or layer leaves an image this scan
                // cannot put in order.
                if !layout.notes.is_empty() {
                    notes.coverage.unordered_images += 1;
                }
                for note in &layout.notes {
                    notes.push(format!("{}: {note}", root.display()));
                }
                for image in &layout.images {
                    let Some(first) = image.layers.first() else {
                        continue;
                    };
                    let (display, _) = split_alias(&first.alias);
                    let layers: Vec<(String, PathBuf)> = image
                        .layers
                        .iter()
                        .map(|layer| (split_alias(&layer.alias).1, layer.blob_path.clone()))
                        .collect();
                    for (_, path) in &layers {
                        layered.insert(path.clone(), ());
                    }
                    units.push(ScanUnit::Image { display, layers });
                }
            }
            Err(error) => {
                notes.coverage.unordered_images += 1;
                notes.push(format!(
                    "{}: not scanned as an OCI layout: {error}",
                    root.display()
                ));
            }
        }
    }
    units.extend(
        files
            .iter()
            .filter(|file| !layered.contains_key(*file))
            .map(|file| ScanUnit::File(file.clone())),
    );
    (units, notes)
}

/// The OCI image layouts among a scan's files, each once. A layout is found
/// by walking each file's ancestors for the two-marker test — cached per
/// directory so a tree of blobs costs one check per directory, not per file.
fn oci_roots(files: &[PathBuf]) -> Vec<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut checked: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
    for file in files {
        let mut directory = file.parent().map(Path::to_path_buf);
        while let Some(current) = directory {
            let found = match checked.get(&current) {
                Some(found) => found.clone(),
                None => {
                    let found = oxaudit_archive::oci::is_layout(&current).then(|| current.clone());
                    checked.insert(current.clone(), found.clone());
                    found
                }
            };
            if let Some(root) = found {
                if !roots.contains(&root) {
                    roots.push(root);
                }
                break;
            }
            directory = current.parent().map(Path::to_path_buf);
        }
    }
    roots.sort();
    roots
}

/// Scan one unit: a file on its own, or an image's layers in order. What the
/// unit could not examine is said in its notes and counted in its coverage.
fn scan_unit(
    unit: &ScanUnit,
    trees: &TreeMetadata,
    signatures: &SignatureSet,
    cancel: &AtomicBool,
    on_progress: &(dyn Fn(String) + Send + Sync),
) -> (Vec<Detection>, ScanNotes) {
    let mut notes = ScanNotes::default();
    let mut distro = None;
    let mut detections = match unit {
        ScanUnit::Image { display, layers } => {
            match scan_layer_stack(
                display,
                layers,
                "OCI layer",
                &mut notes,
                cancel,
                on_progress,
            ) {
                Ok((detections, image)) => {
                    distro = image;
                    detections
                }
                Err(error) => {
                    notes.coverage.unexamined_content += 1;
                    notes.push(error);
                    Vec::new()
                }
            }
        }
        ScanUnit::File(path) => {
            if let Some(filesystem) = trees.databases.get(path) {
                if let Some(os_packages::OsReleaseMatch::Distro(identity)) =
                    trees.identities.get(filesystem)
                {
                    distro = Some(identity.clone());
                }
                scan_tree_database(path, &mut distro, &mut notes, cancel)
            } else {
                match std::fs::File::open(path) {
                    Ok(file) => scan_reader_in_context(
                        file,
                        path,
                        None,
                        signatures,
                        &mut notes,
                        &mut distro,
                        cancel,
                    ),
                    Err(error) => {
                        notes.coverage.unexamined_content += 1;
                        notes.push(format!(
                            "{}: cannot open file; not scanned: {error}",
                            path.display()
                        ));
                        Vec::new()
                    }
                }
            }
        }
    };
    finish_metadata(&mut detections, &distro, &mut notes);
    (detections, notes)
}

/// A package database that sits in a directory tree, read as the same file
/// is read as an archive member: under the same cap, by the same rules,
/// against the identity of the filesystem it belongs to.
fn scan_tree_database(
    path: &Path,
    distro: &mut Option<DistroIdentity>,
    notes: &mut ScanNotes,
    cancel: &AtomicBool,
) -> Vec<Detection> {
    let mut detections = Vec::new();
    let display = path.to_string_lossy().into_owned();
    // A database that cannot be opened or read is not a system without
    // packages: it is one inventory read only in part, and named.
    let could_not_read = |notes: &mut ScanNotes, error: &std::io::Error| {
        notes.coverage.partial_inventories += 1;
        notes.push(format!(
            "package database {display} could not be read: {error}"
        ));
    };
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => {
            could_not_read(notes, &error);
            return detections;
        }
    };
    let Some(capped) = read_for_scan_with(file, notes, cancel, could_not_read) else {
        return detections;
    };
    // The first part of a database is one inventory read in part, counted
    // where the database's own limits are.
    if capped.truncated {
        notes.push(format!(
            "{display}: package database is larger than the {}-byte read cap; only its first part was read",
            strings::MAX_FILE_BYTES
        ));
    }
    // The metadata rules are written for the `/`-separated form every
    // archive member has. A native Windows path joins the same components
    // with `\`, and under it no rule names a database.
    scan_os_metadata(
        &tree_rule_path(path),
        &capped.bytes,
        !capped.truncated,
        notes,
        distro,
        &mut detections,
    );
    detections
}

/// The spelling of a tree file's path the package-metadata rules match. On
/// Windows a native path is `var\lib\dpkg\status`; elsewhere `\` is an
/// ordinary filename character, so the native spelling is kept.
fn tree_rule_path(path: &Path) -> String {
    let native = path.to_string_lossy().into_owned();
    #[cfg(windows)]
    {
        native.replace('\\', "/")
    }
    #[cfg(not(windows))]
    {
        native
    }
}

/// Scan an image's layers bottom first, as the files a registry pull or an
/// OCI layout leaves behind. Their order is known up front, so the merged
/// view is exact. `what` names the files in an error.
fn scan_layer_stack(
    display: &str,
    layers: &[(String, PathBuf)],
    what: &str,
    notes: &mut ScanNotes,
    cancel: &AtomicBool,
    on_progress: &(dyn Fn(String) + Send + Sync),
) -> Result<(Vec<Detection>, Option<DistroIdentity>), String> {
    let signatures: &SignatureSet = &SIGNATURES;
    notes.layers.stacks = Some(vec![layers
        .iter()
        .map(|(name, _)| layer_name(name))
        .collect()]);
    let mut detections = Vec::new();
    let mut distro = None;
    for (index, (name, path)) in layers.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return Err("scan cancelled".into());
        }
        on_progress(format!("scanning layer {}/{}", index + 1, layers.len()));
        let mut file = std::fs::File::open(path)
            .map_err(|error| format!("cannot open {what} {name}: {error}"))?;
        let chain = format!("{display}!{name}");
        detections.extend(scan_layer_reader(
            &mut file,
            path,
            &chain,
            signatures,
            notes,
            &mut distro,
            cancel,
        ));
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("scan cancelled".into());
    }
    Ok((detections, distro))
}

#[allow(clippy::too_many_arguments)]
fn scan_layer_reader(
    mut reader: &mut dyn std::io::Read,
    path: &Path,
    chain: &str,
    signatures: &SignatureSet,
    notes: &mut ScanNotes,
    distro: &mut Option<DistroIdentity>,
    cancel: &AtomicBool,
) -> Vec<Detection> {
    use std::io::Read;
    let mut prefix = Vec::with_capacity(PROBE_BYTES);
    if let Err(error) = (&mut reader)
        .take(PROBE_BYTES as u64)
        .read_to_end(&mut prefix)
    {
        notes.coverage.unexamined_content += 1;
        notes.push(format!("{chain}: cannot read layer; not scanned: {error}"));
        return Vec::new();
    }
    let kind = match filetype::classify(&prefix) {
        Classification::Archive(
            kind @ (filetype::ArchiveKind::Tar
            | filetype::ArchiveKind::Gzip
            | filetype::ArchiveKind::Bzip2
            | filetype::ArchiveKind::Xz
            | filetype::ArchiveKind::Zstd),
        ) => kind,
        _ => {
            return scan_reader_in_context(
                prefix.as_slice().chain(reader),
                path,
                Some(chain),
                signatures,
                notes,
                distro,
                cancel,
            )
        }
    };
    let reservation = match native_allowance().acquire(NATIVE_WORKSPACE_BYTES, cancel) {
        Ok(reservation) => reservation,
        Err(error) => {
            notes.push(error);
            return Vec::new();
        }
    };
    let mut detections = Vec::new();
    let mut maven_artifacts = 0;
    let mut maven_bounded = false;
    let mut visitor = |member: extract::ExtractedMember| {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        scan_member(
            &member,
            signatures,
            notes,
            distro,
            &mut detections,
            &mut maven_artifacts,
            &mut maven_bounded,
            member.depth,
            cancel,
        );
        !cancel.load(Ordering::Relaxed)
    };
    let stats = extract::extract_layer_visit(
        chain,
        &mut prefix.as_slice().chain(reader),
        kind,
        &extract::ExtractBudget::default(),
        cancel,
        &mut visitor,
    );
    drop(reservation);
    notes.extraction(chain, &stats);
    if stats.entries == 0 {
        notes.push(format!(
            "{chain}: no layer members were extracted; member coverage is unavailable"
        ));
    }
    annotate_packages(&mut detections, distro);
    supersede_manifest_identities(&mut detections);
    detections
}

/// Scan verified registry layers from owned spool files, in manifest order.
/// Tar and compressed tar layers stream without a whole-layer buffer, under
/// the same process-wide native payload allowance used by directory scans.
/// The caller owns spool cleanup.
pub fn scan_image_layer_files(
    display: &str,
    layers: &[(String, std::path::PathBuf)],
    cancel: &Arc<AtomicBool>,
    on_progress: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<NativeScan, String> {
    let started = std::time::Instant::now();
    let mut notes = ScanNotes::default();
    let (mut detections, distro) = scan_layer_stack(
        display,
        layers,
        "registry layer",
        &mut notes,
        cancel,
        on_progress.as_ref(),
    )?;
    finish_metadata(&mut detections, &distro, &mut notes);
    Ok(NativeScan::finish(
        display.to_string(),
        detections,
        notes,
        started,
        on_progress.as_ref(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_native_allowance_waits_until_a_retained_workspace_is_released() {
        let allowance = Arc::new(NativeAllowance::new(64));
        let cancel = Arc::new(AtomicBool::new(false));
        let first = allowance.acquire(64, &cancel).unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let worker_allowance = allowance.clone();
        let worker_cancel = cancel.clone();
        let worker = std::thread::spawn(move || {
            let _permit = worker_allowance.acquire(64, &worker_cancel).unwrap();
            send.send(()).unwrap();
        });
        assert!(
            receive
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "a second workspace must wait while the allowance is exhausted"
        );
        drop(first);
        receive
            .recv_timeout(std::time::Duration::from_secs(1))
            .unwrap();
        worker.join().unwrap();
        assert_eq!(*allowance.retained.lock().unwrap(), 0);
    }

    #[test]
    fn cancellation_while_waiting_for_native_memory_releases_no_unowned_bytes() {
        let allowance = Arc::new(NativeAllowance::new(64));
        let cancel = Arc::new(AtomicBool::new(false));
        let first = allowance.acquire(64, &cancel).unwrap();
        let worker_allowance = allowance.clone();
        let worker_cancel = cancel.clone();
        let worker =
            std::thread::spawn(move || worker_allowance.acquire(64, &worker_cancel).err().unwrap());
        cancel.store(true, Ordering::Relaxed);
        assert!(worker.join().unwrap().contains("cancelled"));
        assert_eq!(*allowance.retained.lock().unwrap(), 64);
        drop(first);
        assert_eq!(*allowance.retained.lock().unwrap(), 0);
    }

    #[test]
    fn a_spooled_tar_layer_detects_members_beyond_the_file_prefix_cap() {
        use std::io::{Seek, SeekFrom, Write};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("large.tar");
        let mut file = std::fs::File::create(&path).unwrap();
        let size = strings::MAX_FILE_BYTES as u64 + 512;
        let mut header = tar::Header::new_gnu();
        header.set_path("oversized.bin").unwrap();
        header.set_mode(0o755);
        header.set_size(size);
        header.set_cksum();
        file.write_all(header.as_bytes()).unwrap();
        file.seek(SeekFrom::Current(size as i64)).unwrap();
        let banner = b"\x7fELF\x02\x01\x01\0BusyBox is a multi-call binary\0BusyBox v1.38.0\0";
        header.set_path("bin/busybox").unwrap();
        header.set_size(banner.len() as u64);
        header.set_cksum();
        file.write_all(header.as_bytes()).unwrap();
        file.write_all(banner).unwrap();
        file.write_all(&vec![0; 512 - banner.len() + 1024]).unwrap();
        drop(file);
        let scanned = scan_image_layer_files(
            "image",
            &[("layer-0000.tar".into(), path)],
            &Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .unwrap();
        assert!(scanned
            .result
            .components
            .iter()
            .any(|c| c.product == "busybox" && c.version == "1.38.0"));
        assert!(scanned
            .notes
            .iter()
            .any(|note| note.contains("per-member cap")));
        assert!(scanned.notes.iter().all(|note| !note.contains("prefix")));
    }

    #[test]
    fn spooled_layers_preserve_aliases_and_late_distribution_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let packages = directory.path().join("packages.tar");
        let identity = directory.path().join("identity.tar");
        std::fs::write(
            &packages,
            tar_with(
                "var/lib/dpkg/status",
                b"Package: libc6\nVersion: 2.36-9+deb12u3\nStatus: install ok installed\n",
            ),
        )
        .unwrap();
        std::fs::write(
            &identity,
            tar_with("etc/os-release", b"ID=debian\nVERSION_ID=12\n"),
        )
        .unwrap();
        let scanned = scan_image_layer_files(
            "image@immutable",
            &[
                ("layer-0000.tar".into(), packages),
                ("layer-0001.tar".into(), identity),
            ],
            &Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .unwrap();
        let package = scanned
            .queries
            .iter()
            .find(|q| q.product == "libc6")
            .unwrap();
        assert_eq!(package.ecosystem.as_deref(), Some("Debian:12"));
        assert!(
            scanned.result.components[0].paths[0].starts_with("image@immutable!layer-0000.tar!/")
        );
        assert!(scanned
            .notes
            .iter()
            .all(|note| !note.contains("no distribution identity")));
    }

    #[test]
    fn a_missing_spooled_layer_prevents_a_successful_empty_scan() {
        let directory = tempfile::tempdir().unwrap();
        let result = scan_image_layer_files(
            "image",
            &[("layer-0000.tar".into(), directory.path().join("missing"))],
            &Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        );
        assert!(result.unwrap_err().contains("cannot open registry layer"));
    }

    #[test]
    fn a_shared_layer_used_only_by_a_later_image_does_not_panic_on_removal() {
        let mut book = LayerBook {
            files: BTreeMap::new(),
            whiteouts: BTreeMap::new(),
            os_releases: Vec::new(),
            manifest: RootManifest::default(),
            legacy: false,
            oci_layout: false,
            oci_index: false,
            oci_index_bytes: None,
            oci_json_blobs: HashMap::new(),
            oci_stacks: None,
            stacks: None,
            keys: HashMap::new(),
            container: String::new(),
        };
        book.whiteouts
            .insert("upper".into(), vec![("etc/foo".into(), false)]);
        // The shared layer is listed only by the second image, so `fate`
        // compacts the removal list to a single entry while the global "first
        // using" index is 1. Reading the compacted list with the global index
        // used to panic.
        let stacks = vec![
            vec!["base".to_string()],
            vec!["shared".to_string(), "upper".to_string()],
        ];
        assert_eq!(
            book.fate(&stacks, "shared", "etc/foo"),
            Fate::Removed(Removal::Deleted)
        );
    }

    #[test]
    fn text_files_are_skipped_after_reading_only_the_classification_prefix() {
        let mut reader = std::io::Cursor::new(vec![b'A'; 64 * 1024]);
        let mut notes = Vec::new();
        let detections = scan_reader_as(
            &mut reader,
            Path::new("README.txt"),
            None,
            &SIGNATURES,
            &mut notes,
        );
        assert!(detections.is_empty());
        assert!(notes.is_empty());
        assert_eq!(reader.position(), PROBE_BYTES as u64);
    }

    #[test]
    fn a_binary_banner_after_the_classification_prefix_is_still_detected() {
        let mut bytes = vec![0; PROBE_BYTES + 200];
        bytes.extend_from_slice(b"BusyBox is a multi-call binary\0BusyBox v1.38.0\0");
        let size = bytes.len();
        let mut reader = std::io::Cursor::new(bytes);
        let detections = scan_reader_as(
            &mut reader,
            Path::new("vendord"),
            None,
            &SIGNATURES,
            &mut Vec::new(),
        );
        assert!(detections
            .iter()
            .any(|detection| detection.product == "busybox"
                && detection.version.as_deref() == Some("1.38.0")));
        assert_eq!(reader.position(), size as u64);
    }

    #[test]
    fn a_file_that_cannot_be_opened_has_a_coverage_note() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.bin");
        let mut notes = Vec::new();
        assert!(scan_file(&path, &SIGNATURES, &mut notes).is_empty());
        assert!(notes
            .iter()
            .any(|note| note.contains("cannot open") && note.contains("missing.bin")));
    }

    #[test]
    fn a_file_read_error_has_a_coverage_note() {
        struct Unreadable;
        impl std::io::Read for Unreadable {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("unreadable fixture"))
            }
        }
        let mut notes = Vec::new();
        assert!(scan_reader_as(
            Unreadable,
            Path::new("broken.bin"),
            None,
            &SIGNATURES,
            &mut notes
        )
        .is_empty());
        assert!(notes
            .iter()
            .any(|note| note.contains("cannot read") && note.contains("broken.bin")));
    }

    #[test]
    fn a_truncated_file_reports_coverage_even_when_no_component_was_detected() {
        let mut notes = Vec::new();
        let detections = scan_buffer(
            "/fw.bin",
            "fw.bin",
            &[0; 8],
            true,
            &SIGNATURES,
            &mut notes,
            &mut None,
        );
        assert!(detections.is_empty());
        assert!(notes
            .iter()
            .any(|note| note.contains("prefix") && note.contains("/fw.bin")));
    }

    #[test]
    fn an_embedded_magic_search_stop_reaches_the_scan_notes() {
        let mut bytes = vec![0; 4];
        for _ in 0..100 {
            bytes.extend_from_slice(b"hsqs");
        }
        let mut notes = Vec::new();
        scan_buffer(
            "/fw.bin",
            "fw.bin",
            &bytes,
            false,
            &SIGNATURES,
            &mut notes,
            &mut None,
        );
        assert!(notes.iter().any(|note| note.contains("magic search")));
    }

    #[test]
    fn an_archive_that_cannot_be_extracted_reports_the_raw_fallback() {
        let mut notes = Vec::new();
        scan_buffer(
            "/broken.zip",
            "broken.zip",
            b"PK\x03\x04broken",
            false,
            &SIGNATURES,
            &mut notes,
            &mut None,
        );
        assert!(notes
            .iter()
            .any(|note| note.contains("no members") && note.contains("raw")));
    }

    #[test]
    fn a_missing_scan_root_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        let result = scan(&missing, Arc::new(AtomicBool::new(false)), Arc::new(|_| {}));
        assert!(
            result.is_err(),
            "an inaccessible target must not appear to have no components"
        );
    }

    #[test]
    fn cancellation_during_the_last_image_layer_prevents_success() {
        let cancel = Arc::new(AtomicBool::new(false));
        let progress_cancel = Arc::clone(&cancel);
        let directory = tempfile::tempdir().expect("spool");
        let layers = spooled_layers(&directory, &[("layer-0000.tar", &[0; 8])]);
        let result = scan_image_layer_files(
            "image",
            &layers,
            &cancel,
            Arc::new(move |_| {
                progress_cancel.store(true, Ordering::Relaxed);
            }),
        );
        assert!(result.unwrap_err().contains("cancelled"));
    }

    /// A whole on-disk OCI layout — marker, index, manifest, one tar layer
    /// carrying a detectable busybox banner — scanned as a tree: the layer's
    /// members must surface under the image's ordered alias, not the blob's
    /// 64-character hash filename.
    #[test]
    fn an_oci_layout_directory_scans_as_named_image_layers() {
        use sha2::{Digest, Sha256};
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().join("router-image");
        std::fs::create_dir_all(root.join("blobs/sha256")).expect("blobs");

        // A real busybox is an ELF, and text members are deliberately
        // skipped — a banner in a README is not evidence. The fixture
        // mirrors the real shape: ELF magic around the banner.
        let mut tool = Vec::new();
        tool.extend_from_slice(b"\x7fELF\x02\x01\x01\x00");
        tool.extend_from_slice(&[0_u8; 16]);
        tool.extend_from_slice(b"BusyBox v1.36.1 (2024-01-01 00:00:00 UTC) multi-call binary.\n");
        tool.extend_from_slice(&[0x5a, 0x00, 0xff, 0x00]);
        let banner = &tool;
        let mut tar_bytes = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_bytes);
            let mut header = tar::Header::new_gnu();
            header.set_size(banner.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "bin/busybox", std::io::Cursor::new(banner))
                .expect("layer member");
            builder.finish().expect("layer done");
        }
        let sha = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
        let layer_digest = sha(&tar_bytes);
        std::fs::write(
            root.join(format!("blobs/sha256/{layer_digest}")),
            &tar_bytes,
        )
        .expect("layer");
        let manifest = format!(
            r#"{{"schemaVersion":2,"layers":[{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:{layer_digest}"}}]}}"#
        );
        let manifest_digest = sha(manifest.as_bytes());
        std::fs::write(
            root.join(format!("blobs/sha256/{manifest_digest}")),
            &manifest,
        )
        .expect("manifest");
        std::fs::write(root.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#)
            .expect("marker");
        std::fs::write(
            root.join("index.json"),
            format!(
                r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{manifest_digest}"}}]}}"#
            ),
        )
        .expect("index");

        let scanned = scan_dir(&root);
        let busybox = scanned
            .result
            .components
            .iter()
            .find(|component| component.product == "busybox")
            .expect("busybox detected through the layout");
        assert_eq!(busybox.version, "1.36.1");
        let path = busybox.paths.first().expect("a path");
        assert!(
            path.contains("router-image@"),
            "the finding names the image, not the hash: {path}"
        );
        assert!(path.contains("!layer-0000!/bin/busybox"), "{path}");
        assert!(scanned.coverage.is_complete(), "{:?}", scanned.notes);
    }
    fn detection(
        product: &str,
        version: Option<&str>,
        path: &str,
        source: DetectionSource,
    ) -> Detection {
        Detection {
            vendor: String::new(),
            product: product.to_string(),
            version: version.map(str::to_string),
            raw_version: version.map(str::to_string),
            ecosystem: None,
            package_name: None,
            source_package: None,
            path: path.to_string(),
            source,
            truncated: false,
        }
    }

    #[test]
    fn one_component_gathers_every_file_it_was_seen_in() {
        let folded = fold(vec![
            detection(
                "openssl",
                Some("3.0.2"),
                "/fw/lib/libcrypto.so.3",
                DetectionSource::Filename,
            ),
            detection(
                "openssl",
                Some("3.0.2"),
                "/fw/bin/vendord",
                DetectionSource::Content,
            ),
        ]);
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].paths.len(), 2);
    }

    #[test]
    fn a_versionless_detection_does_not_hide_behind_a_versioned_one() {
        // "there is an OpenSSL here and I cannot tell which" is a finding in
        // its own right; folding it into the known version would erase it.
        let folded = fold(vec![
            detection(
                "openssl",
                Some("3.0.2"),
                "/fw/lib/libcrypto.so.3",
                DetectionSource::Content,
            ),
            detection("openssl", None, "/fw/bin/blob", DetectionSource::Content),
        ]);
        assert_eq!(folded.len(), 2);
        assert!(folded.iter().any(|c| c.version.is_empty()));
    }

    #[test]
    fn the_same_path_is_not_recorded_twice() {
        // Both detectors firing on one file is the normal case, not an error.
        let folded = fold(vec![
            detection(
                "zlib",
                Some("1.3.1"),
                "/fw/lib/libz.so.1",
                DetectionSource::PackageNote,
            ),
            detection(
                "zlib",
                Some("1.3.1"),
                "/fw/lib/libz.so.1",
                DetectionSource::Content,
            ),
        ]);
        assert_eq!(folded[0].paths, vec!["/fw/lib/libz.so.1"]);
    }

    #[test]
    fn a_vendor_from_a_signature_fills_in_what_the_package_note_lacks() {
        let mut from_signature = detection(
            "openssl",
            Some("3.0.2"),
            "/fw/lib/libcrypto.so.3",
            DetectionSource::Content,
        );
        from_signature.vendor = "openssl".into();
        let from_note = detection(
            "openssl",
            Some("3.0.2"),
            "/fw/lib/libcrypto.so.3",
            DetectionSource::PackageNote,
        );

        // Order must not matter: the note is read first in a real scan.
        let folded = fold(vec![from_note, from_signature]);
        assert_eq!(folded.len(), 1);
        assert_eq!(folded[0].vendor, "openssl");
    }

    const GO_MODINFO: &str = "path\texample.com/app\nmod\texample.com/app\t(devel)\t\ndep\tgolang.org/x/net\tv0.17.0\th1:a=\ndep\tgithub.com/docker/docker\tv24.0.7+incompatible\th1:b=\n";

    fn go_binary() -> Vec<u8> {
        // Already ELF-prefixed, with the blob 16-byte aligned.
        oxaudit_parsers::go_buildinfo::encode_for_tests("go1.22.4", GO_MODINFO)
    }

    fn go_rows(detections: &[Detection]) -> Vec<(String, String, String)> {
        let mut rows: Vec<(String, String, String)> = detections
            .iter()
            .filter(|d| d.source == DetectionSource::GoBuildInfo)
            .map(|d| {
                (
                    d.package_name.clone().unwrap_or_default(),
                    d.raw_version.clone().unwrap_or_default(),
                    d.ecosystem.clone().unwrap_or_default(),
                )
            })
            .collect();
        rows.sort();
        rows
    }

    #[test]
    fn go_binaries_yield_stdlib_and_module_detections() {
        let mut notes = Vec::new();
        let detections = scan_buffer(
            "bin/app",
            "app",
            &go_binary(),
            false,
            &SIGNATURES,
            &mut notes,
            &mut None,
        );
        assert_eq!(
            go_rows(&detections),
            [
                (
                    "github.com/docker/docker".to_string(),
                    "24.0.7+incompatible".to_string(),
                    "Go".to_string()
                ),
                (
                    "golang.org/x/net".to_string(),
                    "0.17.0".to_string(),
                    "Go".to_string()
                ),
                ("stdlib".to_string(), "1.22.4".to_string(), "Go".to_string()),
            ]
        );
    }

    #[test]
    fn a_tagged_main_module_is_reported_and_devel_or_dirty_ones_are_not() {
        let detect = |main: &str| {
            let binary = oxaudit_parsers::go_buildinfo::encode_for_tests(
                "go1.22.4",
                &format!("path\tgithub.com/acme/tool/cmd/tool\nmod\t{main}\th1:m=\n"),
            );
            let mut notes = Vec::new();
            let detections = scan_buffer(
                "bin/tool",
                "tool",
                &binary,
                false,
                &SIGNATURES,
                &mut notes,
                &mut None,
            );
            go_rows(&detections)
                .into_iter()
                .filter(|(name, _, _)| name != "stdlib")
                .collect::<Vec<_>>()
        };
        assert_eq!(
            detect("github.com/acme/tool\tv1.7.3"),
            [(
                "github.com/acme/tool".to_string(),
                "1.7.3".to_string(),
                "Go".to_string()
            )]
        );
        assert!(detect("github.com/acme/tool\t(devel)").is_empty());
        assert!(
            detect("github.com/acme/tool\tv0.0.0-20260101000000-abcdef123456+dirty").is_empty()
        );
    }

    #[test]
    fn a_package_note_and_go_build_info_coexist_in_one_elf() {
        let mut binary = oxaudit_parsers::package_note::encode_elf_with_note_for_tests(
            b"FDO",
            0xcafe1a7e,
            br#"{"type":"deb","os":"Debian","name":"containerd","version":"1.7.3-1","architecture":"amd64"}"#,
        );
        while !binary.len().is_multiple_of(16) {
            binary.push(0);
        }
        // The blob builder carries its own 16-byte prefix; keep alignment.
        binary.extend_from_slice(&go_binary());
        let mut notes = Vec::new();
        let detections = scan_buffer(
            "bin/containerd",
            "containerd",
            &binary,
            false,
            &SIGNATURES,
            &mut notes,
            &mut None,
        );
        assert!(detections
            .iter()
            .any(|d| d.source == DetectionSource::PackageNote));
        assert!(go_rows(&detections)
            .iter()
            .any(|(name, _, _)| name == "stdlib"));
    }

    #[test]
    fn the_standard_library_component_is_named_go_stdlib() {
        let mut notes = Vec::new();
        let detections = scan_buffer(
            "bin/app",
            "app",
            &go_binary(),
            false,
            &SIGNATURES,
            &mut notes,
            &mut None,
        );
        let stdlib = detections
            .iter()
            .find(|d| d.package_name.as_deref() == Some("stdlib"))
            .expect("stdlib detection");
        assert_eq!(stdlib.product, "go-stdlib");
    }

    #[test]
    fn a_go_binary_inside_an_image_layer_is_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let layer = tar_with("usr/local/bin/app", &go_binary());
        std::fs::write(dir.path().join("image.tar"), tar_with("layer.tar", &layer))
            .expect("write image");
        let scanned = scan_dir(dir.path());
        let stdlib = scanned
            .queries
            .iter()
            .find(|q| q.osv_name.as_deref() == Some("stdlib"))
            .expect("stdlib is a component query");
        assert_eq!(stdlib.ecosystem.as_deref(), Some("Go"));
        assert_eq!(stdlib.raw_version, "1.22.4");
    }

    #[test]
    fn pre_1_18_go_binaries_are_noted() {
        let mut binary = go_binary();
        let magic = b"\xff Go buildinf:";
        let at = binary
            .windows(magic.len())
            .position(|w| w == magic)
            .unwrap();
        binary[at + magic.len() + 1] = 0;
        let mut notes = Vec::new();
        let detections = scan_buffer(
            "bin/old",
            "old",
            &binary,
            false,
            &SIGNATURES,
            &mut notes,
            &mut None,
        );
        assert!(go_rows(&detections).is_empty());
        assert!(
            notes
                .iter()
                .any(|note| note.contains("bin/old") && note.contains("pre-1.18")),
            "{notes:?}"
        );
    }

    #[test]
    fn declared_metadata_outranks_an_inferred_string() {
        assert!(DetectionSource::PackageNote > DetectionSource::Filename);
        assert!(DetectionSource::Filename > DetectionSource::Content);
    }

    #[test]
    fn scanning_a_directory_of_text_finds_nothing() {
        // A source tree is full of version numbers in changelogs. Reporting
        // them as components would make the scanner useless on real projects.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("CHANGELOG.md"),
            "## 3.0.2\nUpgraded to OpenSSL 3.0.2 and zlib 1.3.1.\n",
        )
        .expect("write");

        let result = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan")
        .result;
        assert!(
            result.components.is_empty(),
            "text matched as a component: {:?}",
            result.components
        );
    }

    #[test]
    fn a_binary_carrying_a_known_banner_is_detected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("vendord");
        // A NUL-bearing blob so the file reads as binary, with the banner a
        // real busybox carries.
        let mut bytes = vec![0u8, 0, 0, 0];
        bytes.extend_from_slice(b"BusyBox is a multi-call binary\0BusyBox v1.38.0 (2026-05-13)\0");
        std::fs::write(&path, &bytes).expect("write");

        let result = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan")
        .result;
        assert_eq!(result.components.len(), 1);
        assert_eq!(result.components[0].product, "busybox");
        assert_eq!(result.components[0].version, "1.38.0");
        assert_eq!(result.components[0].detected_by, vec![NATIVE]);
    }

    #[test]
    fn a_firmware_archive_is_scanned_through_its_members() {
        // The gap this closes: a vendor firmware image is one opaque file,
        // and the components inside it used to be invisible.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut member = vec![0u8, 0, 0, 0];
        member.extend_from_slice(b"BusyBox is a multi-call binary\0BusyBox v1.38.0 (2026-05-13)\0");
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(member.len() as u64);
        header.set_cksum();
        builder
            .append_data(&mut header, "bin/busybox", member.as_slice())
            .expect("tar member");
        let tar = builder.into_inner().expect("tar bytes");
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut encoder, &tar).expect("gzip");
        let gz = encoder.finish().expect("gzip bytes");
        std::fs::write(dir.path().join("fw.tar.gz"), &gz).expect("write archive");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        assert_eq!(scanned.result.components.len(), 1);
        assert_eq!(scanned.result.components[0].product, "busybox");
        assert_eq!(scanned.result.components[0].version, "1.38.0");
        // The finding names the member, not the container.
        assert_eq!(
            scanned.result.components[0].paths,
            vec!["fw.tar!/bin/busybox".to_string()]
        );
        // Extraction did something worth saying.
        assert!(
            scanned
                .notes
                .iter()
                .any(|note| note.contains("extracted 1 member")),
            "{:?}",
            scanned.notes
        );
    }

    #[test]
    fn a_saved_container_image_finds_components_in_its_layers() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut member = vec![0u8, 0, 0, 0];
        member.extend_from_slice(b"BusyBox is a multi-call binary\0BusyBox v1.36.1 (2024-01-01)\0");
        let mut layer_builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(member.len() as u64);
        header.set_cksum();
        layer_builder
            .append_data(&mut header, "bin/busybox", member.as_slice())
            .expect("layer member");
        let layer = layer_builder.into_inner().expect("layer tar");
        let mut image_builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(layer.len() as u64);
        header.set_cksum();
        image_builder
            .append_data(&mut header, "layer.tar", layer.as_slice())
            .expect("image member");
        let image = image_builder.into_inner().expect("image tar");
        std::fs::write(dir.path().join("image.tar"), &image).expect("write image");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        assert_eq!(scanned.result.components.len(), 1);
        assert_eq!(
            scanned.result.components[0].paths,
            vec!["image.tar!/layer.tar!/bin/busybox".to_string()]
        );
    }

    #[test]
    fn a_raw_firmware_blob_finds_components_in_its_embedded_squashfs() {
        // The Archer-C7 shape this scanner used to score zero on: junk
        // first, squashfs at an erase-block boundary.
        let dir = tempfile::tempdir().expect("tempdir");
        let mut member = vec![0u8, 0, 0, 0];
        member.extend_from_slice(b"BusyBox is a multi-call binary\0BusyBox v1.33.2\0");
        let mut writer = backhand::FilesystemWriter::default();
        writer.set_compressor(
            backhand::FilesystemCompressor::new(backhand::v4::compressor::Compressor::Gzip, None)
                .expect("gzip compressor"),
        );
        let header = backhand::NodeHeader {
            permissions: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
        };
        writer
            .push_dir_all(std::path::Path::new("/bin"), header)
            .expect("dir");
        writer
            .push_file(
                member.as_slice(),
                std::path::Path::new("/bin/busybox"),
                header,
            )
            .expect("member");
        let mut image = Vec::new();
        writer
            .write(&mut std::io::Cursor::new(&mut image))
            .expect("squashfs");
        let mut blob = vec![0x00u8; 8192];
        blob.extend_from_slice(&image);
        std::fs::write(dir.path().join("vendor-firmware.bin"), &blob).expect("write");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        assert_eq!(scanned.result.components.len(), 1);
        assert_eq!(scanned.result.components[0].product, "busybox");
        assert_eq!(scanned.result.components[0].version, "1.33.2");
        assert_eq!(
            scanned.result.components[0].paths,
            vec!["vendor-firmware.bin!sqfs@0x2000!/bin/busybox".to_string()]
        );
    }

    #[test]
    fn a_cramfs_image_finds_components_through_its_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let image = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/crates/oxaudit-archive/tests/fixtures/rootfs.cramfs"
        ))
        .expect("fixture");
        std::fs::write(dir.path().join("vendorfs"), &image).expect("write");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        assert_eq!(scanned.result.components.len(), 1);
        assert_eq!(scanned.result.components[0].product, "busybox");
        assert_eq!(scanned.result.components[0].version, "1.36.1");
        assert_eq!(
            scanned.result.components[0].paths,
            vec!["vendorfs!/bin/busybox".to_string()]
        );
    }

    #[test]
    fn a_cancelled_scan_reports_cancellation_rather_than_an_empty_result() {
        // Returning Ok with no components would be indistinguishable from a
        // clean scan, which is the worst possible outcome for a security tool.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("blob"), b"\0\0\0\0BusyBox v1.38.0\0").expect("write");

        let error = scan(
            dir.path(),
            Arc::new(AtomicBool::new(true)),
            Arc::new(|_| {}),
        )
        .expect_err("must not report success");
        assert!(error.contains("cancelled"), "{error}");
    }

    #[test]
    fn binary_inventory_rejects_file_and_byte_overflow() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("one.bin"), b"1234").expect("fixture");
        std::fs::write(dir.path().join("two.bin"), b"5678").expect("fixture");
        let cancel = AtomicBool::new(false);

        let file_error = candidates_with_budget(dir.path(), 1, 1024, &cancel)
            .expect_err("file inventory overflow");
        assert!(file_error.contains("1 files"), "{file_error}");
        assert!(file_error.contains("smaller subdirectory"), "{file_error}");

        let byte_error = candidates_with_budget(dir.path(), 10, 7, &cancel)
            .expect_err("byte inventory overflow");
        assert!(byte_error.contains("7 bytes"), "{byte_error}");
        assert!(byte_error.contains("ignore"), "{byte_error}");
    }

    fn tar_with(path: &str, body: &[u8]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_cksum();
        builder
            .append_data(&mut header, path, body)
            .expect("tar member");
        builder.into_inner().expect("tar bytes")
    }

    /// Write the hostile spelling directly: `append_data` rejects `..`.
    fn tar_with_raw_name(path: &str, body: &[u8]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.as_mut_bytes()[..path.len()].copy_from_slice(path.as_bytes());
        header.set_cksum();
        builder.append(&header, body).expect("raw tar member");
        builder.into_inner().expect("tar bytes")
    }

    #[test]
    fn package_databases_inside_an_image_are_matched_to_their_distribution() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A saved Docker/OCI image is a tar of layer tars; the package
        // database and os-release ride along like any other member.
        let layer = {
            let mut builder = tar::Builder::new(Vec::new());
            let mut add = |path: &str, body: &[u8]| {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, body)
                    .expect("layer member");
            };
            add(
                "etc/os-release",
                b"PRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\nID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
            );
            add(
                "var/lib/dpkg/status",
                b"Package: libc6\nSource: glibc (2.36-9+deb12u3)\nVersion: 2.36-9+deb12u3+b1\nStatus: install ok installed\n\nPackage: leftbehind\nVersion: 1.0-1\nStatus: deinstall ok config-files\n",
            );
            add("bin/busybox", b"\0\0BusyBox v1.38.0\0");
            builder.into_inner().expect("layer tar")
        };
        let image = tar_with("layer.tar", &layer);
        std::fs::write(dir.path().join("image.tar"), &image).expect("write image");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");

        let products: Vec<&str> = scanned
            .result
            .components
            .iter()
            .map(|c| c.product.as_str())
            .collect();
        assert!(products.contains(&"libc6"), "{products:?}");
        assert!(
            !products.contains(&"leftbehind"),
            "a deinstalled leftover is not inventory: {products:?}"
        );
        assert!(products.contains(&"busybox"), "{products:?}");

        let query = scanned
            .queries
            .iter()
            .find(|q| q.product == "libc6")
            .expect("libc6 is askable");
        assert_eq!(query.ecosystem.as_deref(), Some("Debian:12"));
        // OSV files Debian advisories under the source package, at the source
        // version: a binNMU's `+b1` is a rebuild, not a different release.
        assert_eq!(query.osv_name.as_deref(), Some("glibc"));
        assert_eq!(query.raw_version, "2.36-9+deb12u3");
        // The component keeps the installed binary's own name and version.
        assert_eq!(query.version, "2.36-9+deb12u3+b1");
    }

    #[test]
    fn alpine_images_read_the_apk_database() {
        let dir = tempfile::tempdir().expect("tempdir");
        let members: Vec<(&str, Vec<u8>)> = vec![
            (
                "etc/os-release",
                b"NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n".to_vec(),
            ),
            (
                "lib/apk/db/installed",
                b"P:musl\nV:1.2.5-r0\n\nP:busybox\nV:1.36.1-r7\n".to_vec(),
            ),
        ];
        let mut builder = tar::Builder::new(Vec::new());
        for (path, body) in &members {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, path, body.as_slice())
                .expect("member");
        }
        std::fs::write(
            dir.path().join("alpine.tar"),
            builder.into_inner().expect("tar"),
        )
        .expect("write");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");

        let musl = scanned
            .queries
            .iter()
            .find(|q| q.product == "musl")
            .expect("musl is askable");
        assert_eq!(musl.ecosystem.as_deref(), Some("Alpine:v3.20"));
        assert_eq!(musl.raw_version, "1.2.5-r0");
    }

    /// A saved image whose one layer holds these members.
    fn rpm_image(dir: &std::path::Path, os_release: &[u8], members: &[(&str, Vec<u8>)]) {
        let layer = {
            let mut builder = tar::Builder::new(Vec::new());
            let mut add = |path: &str, body: &[u8]| {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_cksum();
                builder
                    .append_data(&mut header, path, body)
                    .expect("layer member");
            };
            add("etc/os-release", os_release);
            for (path, body) in members {
                add(path, body);
            }
            builder.into_inner().expect("layer tar")
        };
        std::fs::write(dir.join("image.tar"), tar_with("layer.tar", &layer)).expect("write image");
    }

    fn openssl_rpmdb() -> Vec<u8> {
        use super::super::rpmdb::tests::{package, rpmdb_sqlite};
        use oxaudit_parsers::rpm_header::encode_header_blob;
        rpmdb_sqlite(&[
            encode_header_blob(&package(
                "openssl-libs",
                Some(1),
                "3.0.1",
                "1.el9",
                "openssl-3.0.1-1.el9.src.rpm",
            )),
            encode_header_blob(&package(
                "bash",
                None,
                "5.1.8",
                "9.el9",
                "bash-5.1.8-9.el9.src.rpm",
            )),
        ])
    }

    fn scan_dir(dir: &std::path::Path) -> NativeScan {
        scan(dir, Arc::new(AtomicBool::new(false)), Arc::new(|_| {})).expect("scan")
    }

    fn zlib_binary() -> Vec<u8> {
        let mut bytes = b"\x7fELF\x02\x01\x01\x00".to_vec();
        bytes.extend_from_slice(&[0; 16]);
        bytes.extend_from_slice(b"inflate 1.2.11 Copyright 1995-2012 Mark Adler\0");
        bytes
    }

    fn ar_with(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut bytes = b"!<arch>\n".to_vec();
        for (name, body) in members {
            let header = format!(
                "{name:<16}{0:<12}{0:<6}{0:<6}{0:<8}{1:<10}`\n",
                0,
                body.len()
            );
            bytes.extend_from_slice(header.as_bytes());
            bytes.extend_from_slice(body);
            if body.len() % 2 == 1 {
                bytes.push(b'\n');
            }
        }
        bytes
    }

    #[test]
    fn a_traversal_named_member_is_scanned_under_its_sanitized_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            dir.path().join("image.tar"),
            tar_with_raw_name("../../usr/lib/libz.so.1.2.11", &zlib_binary()),
        )
        .expect("write image");

        let scanned = scan_dir(dir.path());

        let zlib = scanned
            .result
            .components
            .iter()
            .find(|component| component.product == "zlib")
            .expect("zlib inside the traversal-named member");
        assert_eq!(zlib.version, "1.2.11");
        assert!(zlib.paths[0].ends_with("image.tar!/usr/lib/libz.so.1.2.11"));
        assert!(!zlib.paths[0].contains(".."));
        assert!(scanned.coverage.is_complete(), "{:?}", scanned.notes);
    }

    #[test]
    fn a_malformed_ar_keeps_readable_components_and_reports_the_unread_rest() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut archive = ar_with(&[
            ("libz.so.1", zlib_binary()),
            ("broken.o", b"not read".to_vec()),
            ("later.o", b"also not read".to_vec()),
        ]);
        let broken_offset = ar_with(&[("libz.so.1", zlib_binary())]).len();
        archive[broken_offset + 48..broken_offset + 58].copy_from_slice(b"twenty    ");
        std::fs::write(dir.path().join("broken.a"), archive).expect("write archive");

        let scanned = scan_dir(dir.path());

        let zlib = scanned
            .result
            .components
            .iter()
            .find(|component| component.product == "zlib")
            .expect("the member before the bad header remains evidence");
        assert_eq!(zlib.version, "1.2.11");
        assert_eq!(scanned.coverage.unexamined_content, 1);
        assert!(!scanned.coverage.is_complete());
        assert!(
            scanned.notes.iter().any(|note| {
                note.contains("broken.o")
                    && note.contains(&format!("offset {broken_offset}"))
                    && note.contains("all later members were not read")
            }),
            "{:?}",
            scanned.notes
        );
    }

    #[test]
    fn rocky_images_are_queried_by_source_rpm_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        rpm_image(
            dir.path(),
            b"NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.4\"\n",
            &[("usr/lib/sysimage/rpm/rpmdb.sqlite", openssl_rpmdb())],
        );
        let scanned = scan_dir(dir.path());
        let query = scanned
            .queries
            .iter()
            .find(|q| q.product == "openssl-libs")
            .expect("openssl-libs is a component query");
        assert_eq!(query.ecosystem.as_deref(), Some("Rocky Linux:9"));
        assert_eq!(query.osv_name.as_deref(), Some("openssl"));
        assert_eq!(query.raw_version, "1:3.0.1-1.el9");
        assert!(scanned
            .result
            .components
            .iter()
            .any(|c| c.product == "bash"));
    }

    #[test]
    fn rhel_images_query_both_streams_by_binary_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        rpm_image(
            dir.path(),
            b"ID=\"rhel\"\nVERSION_ID=\"9.4\"\n",
            &[("var/lib/rpm/rpmdb.sqlite", openssl_rpmdb())],
        );
        let scanned = scan_dir(dir.path());
        let lookups = super::super::enrich::osv_lookups(&scanned.queries);
        let mut openssl: Vec<(&str, &str)> = lookups
            .iter()
            .filter(|(dependency, _)| dependency.name == "openssl-libs")
            .map(|(dependency, _)| (dependency.ecosystem.as_str(), dependency.version.as_str()))
            .collect();
        openssl.sort();
        assert_eq!(
            openssl,
            [
                ("Red Hat:enterprise_linux:9::appstream", "1:3.0.1-1.el9"),
                ("Red Hat:enterprise_linux:9::baseos", "1:3.0.1-1.el9"),
                ("Red Hat:enterprise_linux:9::crb", "1:3.0.1-1.el9"),
            ]
        );
    }

    #[test]
    fn rhel8_style_bdb_package_databases_are_read() {
        use super::super::rpmdb::tests::package;
        use oxaudit_parsers::rpm_header::encode_header_blob;
        let dir = tempfile::tempdir().expect("tempdir");
        let packages =
            oxaudit_parsers::bdb_hash::encode_for_tests(&[encode_header_blob(&package(
                "openssl-libs",
                Some(1),
                "1.1.1k",
                "7.el8_6",
                "openssl-1.1.1k-7.el8_6.src.rpm",
            ))]);
        rpm_image(
            dir.path(),
            b"ID=\"rocky\"\nVERSION_ID=\"8.10\"\n",
            &[("var/lib/rpm/Packages", packages)],
        );
        let scanned = scan_dir(dir.path());
        let query = scanned
            .queries
            .iter()
            .find(|q| q.product == "openssl-libs")
            .expect("openssl-libs from the Berkeley DB database");
        assert_eq!(query.ecosystem.as_deref(), Some("Rocky Linux:8"));
        assert_eq!(query.osv_name.as_deref(), Some("openssl"));
        assert_eq!(query.raw_version, "1:1.1.1k-7.el8_6");
    }

    #[test]
    fn an_ndb_rpm_database_is_named_not_silently_skipped() {
        // openSUSE Leap 15.3+ and SLE 15 SP3+ keep rpm's database in NDB,
        // which is not read; the run must say so, not look clean.
        let dir = tempfile::tempdir().expect("tempdir");
        rpm_image(
            dir.path(),
            b"ID=\"opensuse-leap\"\nVERSION_ID=\"15.6\"\n",
            &[("usr/lib/sysimage/rpm/Packages.db", vec![0u8; 512])],
        );
        let scanned = scan_dir(dir.path());
        assert!(
            scanned
                .notes
                .iter()
                .any(|note| note.contains("Packages.db") && note.contains("could not be read")),
            "{:?}",
            scanned.notes
        );
        assert!(scanned.coverage.partial_inventories > 0);
    }

    #[test]
    fn an_uncheckpointed_wal_is_noted() {
        let dir = tempfile::tempdir().expect("tempdir");
        rpm_image(
            dir.path(),
            b"ID=\"rocky\"\nVERSION_ID=\"9.4\"\n",
            &[
                ("var/lib/rpm/rpmdb.sqlite", openssl_rpmdb()),
                ("var/lib/rpm/rpmdb.sqlite-wal", vec![1u8; 64]),
            ],
        );
        let scanned = scan_dir(dir.path());
        assert!(
            scanned
                .notes
                .iter()
                .any(|note| note.contains("uncheckpointed write-ahead log")),
            "{:?}",
            scanned.notes
        );
        // An empty log is the normal checkpointed state and says nothing.
        let quiet = tempfile::tempdir().expect("tempdir");
        rpm_image(
            quiet.path(),
            b"ID=\"rocky\"\nVERSION_ID=\"9.4\"\n",
            &[
                ("var/lib/rpm/rpmdb.sqlite", openssl_rpmdb()),
                ("var/lib/rpm/rpmdb.sqlite-wal", Vec::new()),
            ],
        );
        assert!(!scan_dir(quiet.path())
            .notes
            .iter()
            .any(|note| note.contains("write-ahead log")));
    }

    #[test]
    fn an_unreadable_rpm_database_is_a_note() {
        let dir = tempfile::tempdir().expect("tempdir");
        rpm_image(
            dir.path(),
            b"ID=\"rocky\"\nVERSION_ID=\"9.4\"\n",
            &[("var/lib/rpm/rpmdb.sqlite", b"SQLite format 3\0not a database at all, just bytes padded out to a header length..........................................".to_vec())],
        );
        let scanned = scan_dir(dir.path());
        assert!(
            scanned
                .notes
                .iter()
                .any(|note| note.contains("rpm database") && note.contains("could not be read")),
            "{:?}",
            scanned.notes
        );
    }

    fn dpkg_layer(version: &str) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |path: &str, body: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, path, body)
                .expect("layer member");
        };
        add(
            "etc/os-release",
            b"ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
        );
        add(
            "var/lib/dpkg/status",
            format!("Package: libssl3\nSource: openssl\nVersion: {version}\nStatus: install ok installed\n").as_bytes(),
        );
        builder.into_inner().expect("layer tar")
    }

    fn libssl_versions(scanned: &NativeScan) -> Vec<String> {
        let mut versions: Vec<String> = scanned
            .result
            .components
            .iter()
            .filter(|c| c.product == "libssl3")
            .map(|c| c.version.clone())
            .collect();
        versions.sort();
        versions
    }

    #[test]
    fn a_later_layer_package_database_supersedes_an_earlier_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        // The manifest lists the bottom layer first; the tar stores the top
        // layer first, so only the manifest can say which is newer.
        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |path: &str, body: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, path, body)
                .expect("image member");
        };
        add("top/layer.tar", &dpkg_layer("3.0.11-1~deb12u2"));
        add("bottom/layer.tar", &dpkg_layer("3.0.9-1"));
        add("manifest.json", br#"[{"Config":"c.json","RepoTags":["x:1"],"Layers":["bottom/layer.tar","top/layer.tar"]}]"#);
        std::fs::write(dir.path().join("image.tar"), builder.into_inner().unwrap()).unwrap();
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2"]);
        assert!(
            scanned.notes.iter().any(
                |note| note.contains("a later layer replaced their file (var/lib/dpkg/status)")
            ),
            "{:?}",
            scanned.notes
        );
    }

    fn image_tar(members: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, body) in members {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, path, body.as_slice())
                .expect("image member");
        }
        builder.into_inner().expect("image tar")
    }

    #[test]
    fn a_gzipped_saved_image_is_layer_ordered_too() {
        use std::io::Write as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let image = image_tar(&[
            ("top/layer.tar", dpkg_layer("3.0.11-1~deb12u2")),
            ("bottom/layer.tar", dpkg_layer("3.0.9-1")),
            ("manifest.json", br#"[{"Config":"c.json","RepoTags":["x:1"],"Layers":["bottom/layer.tar","top/layer.tar"]}]"#.to_vec()),
        ]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&image).unwrap();
        std::fs::write(dir.path().join("image.tar.gz"), gz.finish().unwrap()).unwrap();
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2"]);
    }

    #[test]
    fn a_shared_layer_is_kept_while_any_image_still_uses_its_database() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Image a rewrites the database; image b, sharing the base, does not.
        let image = image_tar(&[
            ("base/layer.tar", dpkg_layer("3.0.9-1")),
            ("upa/layer.tar", dpkg_layer("3.0.11-1~deb12u2")),
            ("upb/layer.tar", tar_with("app/readme.txt", b"hello")),
            ("manifest.json", br#"[{"Config":"a.json","RepoTags":["a:1"],"Layers":["base/layer.tar","upa/layer.tar"]},{"Config":"b.json","RepoTags":["b:1"],"Layers":["base/layer.tar","upb/layer.tar"]}]"#.to_vec()),
        ]);
        std::fs::write(dir.path().join("two.tar"), image).unwrap();
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2", "3.0.9-1"]);

        // When both images rewrite it, the shared base copy is replaced.
        let image = image_tar(&[
            ("base/layer.tar", dpkg_layer("3.0.9-1")),
            ("upa/layer.tar", dpkg_layer("3.0.11-1~deb12u2")),
            ("upb/layer.tar", dpkg_layer("3.0.11-1~deb12u2")),
            ("manifest.json", br#"[{"Config":"a.json","RepoTags":["a:1"],"Layers":["base/layer.tar","upa/layer.tar"]},{"Config":"b.json","RepoTags":["b:1"],"Layers":["base/layer.tar","upb/layer.tar"]}]"#.to_vec()),
        ]);
        std::fs::write(dir.path().join("two.tar"), image).unwrap();
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2"]);
    }

    #[test]
    fn a_chroot_database_in_a_later_layer_does_not_supersede_the_os() {
        let dir = tempfile::tempdir().expect("tempdir");
        let chroot = tar_with(
            "srv/sysroot/var/lib/dpkg/status",
            b"Package: gcc-12-base\nVersion: 12.2.0-14\nStatus: install ok installed\n",
        );
        let mut builder = tar::Builder::new(Vec::new());
        let mut add = |path: &str, body: &[u8]| {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, path, body)
                .expect("image member");
        };
        add("bottom/layer.tar", &dpkg_layer("3.0.9-1"));
        add("top/layer.tar", &chroot);
        add("manifest.json", br#"[{"Config":"c.json","RepoTags":["x:1"],"Layers":["bottom/layer.tar","top/layer.tar"]}]"#);
        std::fs::write(dir.path().join("image.tar"), builder.into_inner().unwrap()).unwrap();
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.9-1"]);
        assert!(scanned
            .result
            .components
            .iter()
            .any(|c| c.product == "gcc-12-base"));
        assert!(
            !scanned
                .notes
                .iter()
                .any(|note| note.contains("superseded by a later layer")),
            "{:?}",
            scanned.notes
        );
    }

    /// Spool layers as the files a registry pull leaves behind.
    fn spooled_layers(
        directory: &tempfile::TempDir,
        layers: &[(&str, &[u8])],
    ) -> Vec<(String, std::path::PathBuf)> {
        layers
            .iter()
            .map(|(name, bytes)| {
                let path = directory.path().join(name);
                std::fs::write(&path, bytes).expect("spool layer");
                (name.to_string(), path)
            })
            .collect()
    }

    #[test]
    fn registry_layers_supersede_in_pull_order() {
        let directory = tempfile::tempdir().expect("spool");
        let layers = spooled_layers(
            &directory,
            &[
                ("layer-0000.tar", dpkg_layer("3.0.9-1").as_slice()),
                ("layer-0001.tar", dpkg_layer("3.0.11-1~deb12u2").as_slice()),
            ],
        );
        let scanned = scan_image_layer_files(
            "registry.example/app:1",
            &layers,
            &Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2"]);
    }

    #[test]
    fn compressed_registry_layers_supersede_in_pull_order() {
        use std::io::Write as _;
        let gzip = |bytes: &[u8]| {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(bytes).unwrap();
            gz.finish().unwrap()
        };
        let directory = tempfile::tempdir().expect("spool");
        let layers = spooled_layers(
            &directory,
            &[
                ("layer-0000.tar.gz", &gzip(&dpkg_layer("3.0.9-1"))),
                ("layer-0001.tar.gz", &gzip(&dpkg_layer("3.0.11-1~deb12u2"))),
            ],
        );
        let scanned = scan_image_layer_files(
            "registry.example/app:1",
            &layers,
            &Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2"]);
    }

    #[test]
    fn a_layer_listed_twice_counts_at_its_topmost_place() {
        let dir = tempfile::tempdir().expect("tempdir");
        // The merged filesystem shows the last copy: base's database wins.
        let image = image_tar(&[
            ("base/layer.tar", dpkg_layer("3.0.9-1")),
            ("mid/layer.tar", dpkg_layer("3.0.11-1~deb12u2")),
            ("manifest.json", br#"[{"Config":"c.json","Layers":["base/layer.tar","mid/layer.tar","base/layer.tar"]}]"#.to_vec()),
        ]);
        std::fs::write(dir.path().join("repeat.tar"), image).unwrap();
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.9-1"]);
    }

    #[test]
    fn a_dot_slash_manifest_is_read() {
        let dir = tempfile::tempdir().expect("tempdir");
        // `tar -C dir .` stores `./` names; the tar builder would drop the
        // `./`, so the names are written into the headers directly.
        let mut builder = tar::Builder::new(Vec::new());
        for (path, body) in [
            ("./top/layer.tar", dpkg_layer("3.0.11-1~deb12u2")),
            ("./bottom/layer.tar", dpkg_layer("3.0.9-1")),
            (
                "./manifest.json",
                br#"[{"Config":"c.json","Layers":["bottom/layer.tar","top/layer.tar"]}]"#.to_vec(),
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.as_gnu_mut().unwrap().name[..path.len()].copy_from_slice(path.as_bytes());
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_entry_type(tar::EntryType::Regular);
            header.set_cksum();
            builder.append(&header, body.as_slice()).unwrap();
        }
        let image = builder.into_inner().unwrap();
        assert!(image.windows(15).any(|w| w == b"./manifest.json"));
        std::fs::write(dir.path().join("retarred.tar"), image).unwrap();
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2"]);
    }

    #[test]
    fn a_directory_scan_without_layers_is_unchanged() {
        let dir = tempfile::tempdir().expect("tempdir");
        for (name, version) in [("a", "3.0.9-1"), ("b", "3.0.11-1~deb12u2")] {
            std::fs::write(dir.path().join(format!("{name}.tar")), dpkg_layer(version)).unwrap();
        }
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2", "3.0.9-1"]);
    }

    #[test]
    fn package_databases_without_a_distribution_identity_say_so() {
        let dir = tempfile::tempdir().expect("tempdir");
        let image = tar_with(
            "var/lib/dpkg/status",
            b"Package: libc6\nVersion: 2.36-9+deb12u3\nStatus: install ok installed\n",
        );
        std::fs::write(dir.path().join("mystery.tar"), &image).expect("write");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");

        // The inventory is real and reported…
        assert!(scanned
            .result
            .components
            .iter()
            .any(|c| c.product == "libc6"));
        // …but it cannot be asked about, and the run says why.
        let query = scanned
            .queries
            .iter()
            .find(|q| q.product == "libc6")
            .expect("still askable as a component query");
        assert_eq!(query.ecosystem, None);
        assert!(scanned
            .notes
            .iter()
            .any(|note| note.contains("no distribution identity")));
    }

    #[test]
    fn nested_jars_report_their_maven_coordinates() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A Spring-Boot-shaped fat JAR: the library with its pom.properties
        // is itself a zip member of the outer jar.
        let inner = {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            let properties = b"groupId=org.example\nartifactId=library\nversion=1.2.3\n";
            writer
                .start_file(
                    "META-INF/maven/org.example/library/pom.properties".to_string(),
                    zip::write::SimpleFileOptions::default(),
                )
                .expect("zip member");
            std::io::Write::write_all(&mut writer, properties).expect("properties");
            writer.finish().expect("inner zip").into_inner()
        };
        let outer = {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer
                .start_file(
                    "BOOT-INF/lib/library.jar".to_string(),
                    zip::write::SimpleFileOptions::default(),
                )
                .expect("outer member");
            std::io::Write::write_all(&mut writer, &inner).expect("nested jar");
            writer.finish().expect("outer zip").into_inner()
        };
        std::fs::write(dir.path().join("app.jar"), &outer).expect("write jar");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");

        let component = scanned
            .result
            .components
            .iter()
            .find(|c| c.product == "org.example:library")
            .expect("maven coordinates as a component");
        assert_eq!(component.version, "1.2.3");
        let query = scanned
            .queries
            .iter()
            .find(|q| q.product == "org.example:library")
            .expect("askable as Maven");
        assert_eq!(query.ecosystem.as_deref(), Some("Maven"));
        assert_eq!(query.osv_name.as_deref(), Some("org.example:library"));
    }

    #[test]
    fn incomplete_pom_properties_are_ignored_rather_than_guessed() {
        assert!(is_pom_properties_path(
            "app.jar!/META-INF/maven/org.example/library/pom.properties"
        ));
        assert!(!is_pom_properties_path("META-INF/maven/pom.properties"));
        assert!(!is_pom_properties_path("pom.properties"));
        // Missing any coordinate is not a partial query.
        assert_eq!(parse_pom_properties(b"artifactId=only\n"), None);
        assert_eq!(
            parse_pom_properties(b"groupId=g\nartifactId=a\nversion=1\n"),
            Some(("g".into(), "a".into(), "1".into()))
        );
    }

    #[test]
    fn maven_artifacts_are_answered_from_the_local_database() {
        let db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
        let record = serde_json::json!({
            "id": "CVE-2099-3333",
            "severity": [{ "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
            "affected": [{
                "package": { "ecosystem": "Maven", "name": "org.example:library" },
                "ranges": [{ "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "1.3.0"}] }]
            }]
        });
        let packages = vec![("Maven".to_string(), "org.example:library".to_string())];
        db.insert_record("CVE-2099-3333", None, &record, &packages)
            .unwrap();
        db.finish_update(&["Maven".to_string()], 900, 900).unwrap();

        let queries = vec![super::super::enrich::ComponentQuery {
            key: super::super::enrich::component_key("org.example:library", "1.2.3"),
            vendor: String::new(),
            product: "org.example:library".to_string(),
            version: "1.2.3".to_string(),
            raw_version: "1.2.3".to_string(),
            ecosystem: Some("Maven".to_string()),
            osv_name: Some("org.example:library".to_string()),
        }];
        let enrichment = super::super::enrich::enrich_local(&db, &queries);
        assert!(enrichment.notes.is_empty(), "{:?}", enrichment.notes);
        let found = enrichment
            .found
            .get(&queries[0].key)
            .expect("answered offline");
        assert_eq!(found[0].cve_id, "CVE-2099-3333");
        assert_eq!(found[0].fixed_in.as_deref(), Some("1.3.0"));
    }

    #[test]
    fn manifest_only_jars_report_their_declared_identity_as_inventory() {
        let dir = tempfile::tempdir().expect("tempdir");
        // No pom.properties: a Gradle-built JAR declaring title and version.
        let jar = {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer
                .start_file(
                    "META-INF/MANIFEST.MF".to_string(),
                    zip::write::SimpleFileOptions::default(),
                )
                .expect("member");
            std::io::Write::write_all(
                &mut writer,
                b"Manifest-Version: 1.0\nImplementation-Title: Company Util Lib\nImplementation-Version: 2.4.1\n",
            )
            .expect("manifest");
            writer.finish().expect("jar").into_inner()
        };
        std::fs::write(dir.path().join("util.jar"), &jar).expect("write jar");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        let component = scanned
            .result
            .components
            .iter()
            .find(|c| c.product == "Company Util Lib")
            .expect("manifest identity as inventory");
        assert_eq!(component.version, "2.4.1");
        // No ecosystem: the manifest never names one, so the identity is
        // inventory — present as a component, never answered.
        assert!(scanned
            .queries
            .iter()
            .all(|query| query.product != "Company Util Lib" || query.ecosystem.is_none()));
        assert!(component.vulnerabilities.is_empty());
    }

    #[test]
    fn bundle_identities_and_continuation_lines_parse() {
        assert_eq!(
            parse_manifest_identity(
                b"Bundle-SymbolicName: org.example.lib;singleton:=true\nBundle-Version: 1.4.0\n"
            ),
            Some(("org.example.lib".into(), "1.4.0".into()))
        );
        // Continuation joins by consuming the marker space — the manifest
        // spec's rule, not a lost character.
        assert_eq!(
            parse_manifest_identity(
                b"Implementation-Title: Spring\n Core\nImplementation-Version: 6.1.0\n"
            ),
            Some(("SpringCore".into(), "6.1.0".into()))
        );
        // A name without a version is not a versioned identity.
        assert_eq!(
            parse_manifest_identity(b"Implementation-Title: only-title\n"),
            None
        );
    }

    #[test]
    fn maven_coordinates_supersede_the_same_jars_manifest_identity() {
        let dir = tempfile::tempdir().expect("tempdir");
        let jar = {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer
                .start_file(
                    "META-INF/MANIFEST.MF".to_string(),
                    zip::write::SimpleFileOptions::default(),
                )
                .expect("member");
            std::io::Write::write_all(
                &mut writer,
                b"Implementation-Title: library\nImplementation-Version: 1.2.3\n",
            )
            .expect("manifest");
            writer
                .start_file(
                    "META-INF/maven/org.example/library/pom.properties".to_string(),
                    zip::write::SimpleFileOptions::default(),
                )
                .expect("member");
            std::io::Write::write_all(
                &mut writer,
                b"groupId=org.example\nartifactId=library\nversion=1.2.3\n",
            )
            .expect("properties");
            writer.finish().expect("jar").into_inner()
        };
        std::fs::write(dir.path().join("both.jar"), &jar).expect("write jar");

        let scanned = scan(
            dir.path(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        // One identity, the queryable one.
        assert!(scanned
            .result
            .components
            .iter()
            .any(|c| c.product == "org.example:library"));
        assert!(scanned
            .result
            .components
            .iter()
            .all(|c| c.product != "library" || c.product == "org.example:library"));
    }

    /// A saved image: its layers and the `manifest.json` listing them bottom first.
    fn saved_image(dir: &std::path::Path, layers: &[(&str, Vec<u8>)], manifest: &[u8]) {
        let mut members = layers.to_vec();
        members.push(("manifest.json", manifest.to_vec()));
        std::fs::write(dir.join("image.tar"), image_tar(&members)).unwrap();
    }

    fn two_layer_manifest() -> Vec<u8> {
        br#"[{"Config":"c.json","Layers":["bottom/layer.tar","top/layer.tar"]}]"#.to_vec()
    }

    fn versions(scanned: &NativeScan, product: &str) -> Vec<String> {
        let mut versions: Vec<String> = scanned
            .result
            .components
            .iter()
            .filter(|component| component.product == product)
            .map(|component| component.version.clone())
            .collect();
        versions.sort();
        versions
    }

    fn busybox_layer(version: &str) -> Vec<u8> {
        tar_with(
            "bin/busybox",
            format!("\0\0BusyBox v{version}\0").as_bytes(),
        )
    }

    fn dpkg_status(version: &str) -> Vec<u8> {
        format!("Package: libssl3\nVersion: {version}\nStatus: install ok installed\n").into_bytes()
    }

    fn libssl_ecosystem(scanned: &NativeScan) -> Option<String> {
        scanned
            .queries
            .iter()
            .find(|query| query.product == "libssl3")
            .and_then(|query| query.ecosystem.clone())
    }

    #[test]
    fn a_whiteout_in_a_later_layer_removes_the_earlier_detection() {
        let dir = tempfile::tempdir().unwrap();
        saved_image(
            dir.path(),
            &[
                ("bottom/layer.tar", busybox_layer("1.36.1")),
                ("top/layer.tar", tar_with("bin/.wh.busybox", b"")),
            ],
            &two_layer_manifest(),
        );
        let scanned = scan_dir(dir.path());
        assert!(
            versions(&scanned, "busybox").is_empty(),
            "{:?}",
            scanned.result.components
        );
        assert!(
            scanned
                .notes
                .iter()
                .any(|note| note.contains("a later layer's whiteout deleted them (bin/busybox)")),
            "{:?}",
            scanned.notes
        );
    }

    #[test]
    fn a_replaced_binary_reports_only_the_topmost_version() {
        let dir = tempfile::tempdir().unwrap();
        saved_image(
            dir.path(),
            &[
                ("bottom/layer.tar", busybox_layer("1.36.1")),
                ("top/layer.tar", busybox_layer("1.38.0")),
            ],
            &two_layer_manifest(),
        );
        let scanned = scan_dir(dir.path());
        assert_eq!(versions(&scanned, "busybox"), ["1.38.0"]);
        assert!(scanned.coverage.is_complete(), "{:?}", scanned.notes);
    }

    #[test]
    fn an_empty_package_database_replaces_a_full_one() {
        let dir = tempfile::tempdir().unwrap();
        saved_image(
            dir.path(),
            &[
                ("bottom/layer.tar", dpkg_layer("3.0.9-1")),
                (
                    "top/layer.tar",
                    tar_with(
                        "var/lib/dpkg/status",
                        b"Package: libssl3\nVersion: 3.0.9-1\nStatus: deinstall ok config-files\n",
                    ),
                ),
            ],
            &two_layer_manifest(),
        );
        let scanned = scan_dir(dir.path());
        assert!(libssl_versions(&scanned).is_empty());
    }

    #[test]
    fn the_topmost_os_release_supplies_the_distribution() {
        let dir = tempfile::tempdir().unwrap();
        let debian = |release: &str| format!("ID=debian\nVERSION_ID={release}\n").into_bytes();
        saved_image(
            dir.path(),
            &[
                (
                    "bottom/layer.tar",
                    image_tar(&[
                        ("etc/os-release", debian("11")),
                        ("var/lib/dpkg/status", dpkg_status("1.2.3")),
                    ]),
                ),
                (
                    "top/layer.tar",
                    image_tar(&[
                        ("etc/os-release", debian("12")),
                        ("var/lib/dpkg/status", dpkg_status("3.0.9-1")),
                    ]),
                ),
            ],
            &two_layer_manifest(),
        );
        let scanned = scan_dir(dir.path());
        assert_eq!(libssl_versions(&scanned), ["3.0.9-1"]);
        assert_eq!(libssl_ecosystem(&scanned).as_deref(), Some("Debian:12"));
    }

    #[test]
    fn registry_layers_honor_whiteouts() {
        let directory = tempfile::tempdir().unwrap();
        let layers = spooled_layers(
            &directory,
            &[
                ("layer-0000.tar", busybox_layer("1.36.1").as_slice()),
                (
                    "layer-0001.tar",
                    tar_with("bin/.wh.busybox", b"").as_slice(),
                ),
            ],
        );
        let scanned = scan_image_layer_files(
            "registry.example/app:1",
            &layers,
            &Arc::new(AtomicBool::new(false)),
            Arc::new(|_| {}),
        )
        .expect("scan");
        assert!(versions(&scanned, "busybox").is_empty());
    }

    #[test]
    fn an_unreadable_saved_image_manifest_leaves_coverage_incomplete() {
        let oversized = vec![b' '; MAX_MANIFEST_BYTES + 1];
        type Members = Vec<(&'static str, Vec<u8>)>;
        let cases: Vec<(Members, &str)> = vec![
            (
                vec![("manifest.json", b"not json".to_vec())],
                "not valid JSON",
            ),
            (
                vec![(
                    "manifest.json",
                    br#"[{"Config":"c.json","RepoTags":["x:1"]}]"#.to_vec(),
                )],
                "has no Layers array",
            ),
            (vec![("manifest.json", oversized)], "over the"),
            // A save from before `manifest.json` existed is still an image.
            (
                vec![("repositories", b"{}".to_vec())],
                "it has no manifest.json",
            ),
        ];
        for (root, reason) in cases {
            let dir = tempfile::tempdir().unwrap();
            let mut members = vec![
                ("bottom/layer.tar", dpkg_layer("3.0.9-1")),
                ("top/layer.tar", dpkg_layer("3.0.11-1~deb12u2")),
            ];
            members.extend(root);
            std::fs::write(dir.path().join("image.tar"), image_tar(&members)).unwrap();
            let scanned = scan_dir(dir.path());
            assert_eq!(scanned.coverage.unordered_images, 1, "{reason}");
            assert!(!scanned.coverage.is_complete(), "{reason}");
            assert!(
                scanned
                    .notes
                    .iter()
                    .any(|note| note.contains("order is unknown") && note.contains(reason)),
                "{reason}: {:?}",
                scanned.notes
            );
            // Without an order nothing can be said to replace anything.
            assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2", "3.0.9-1"]);
        }

        // A valid document that is some other product's manifest is not one.
        let dir = tempfile::tempdir().unwrap();
        saved_image(
            dir.path(),
            &[("bottom/layer.tar", dpkg_layer("3.0.9-1"))],
            br#"{"schemaVersion":1}"#,
        );
        let scanned = scan_dir(dir.path());
        assert_eq!(scanned.coverage.unordered_images, 0, "{:?}", scanned.notes);
    }

    fn write_oci_layout(root: &std::path::Path, layers: &[Vec<u8>]) {
        use sha2::{Digest, Sha256};
        std::fs::create_dir_all(root.join("blobs/sha256")).unwrap();
        let sha = |bytes: &[u8]| hex::encode(Sha256::digest(bytes));
        let mut described = Vec::new();
        for layer in layers {
            let digest = sha(layer);
            std::fs::write(root.join(format!("blobs/sha256/{digest}")), layer).unwrap();
            described.push(format!(
                r#"{{"mediaType":"application/vnd.oci.image.layer.v1.tar","digest":"sha256:{digest}"}}"#
            ));
        }
        let manifest = format!(
            r#"{{"schemaVersion":2,"layers":[{}]}}"#,
            described.join(",")
        );
        let manifest_digest = sha(manifest.as_bytes());
        std::fs::write(
            root.join(format!("blobs/sha256/{manifest_digest}")),
            manifest,
        )
        .unwrap();
        std::fs::write(root.join("oci-layout"), r#"{"imageLayoutVersion":"1.0.0"}"#).unwrap();
        std::fs::write(
            root.join("index.json"),
            format!(
                r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:{manifest_digest}"}}]}}"#
            ),
        )
        .unwrap();
    }

    #[test]
    fn an_oci_layout_reads_its_layers_in_order() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("router-image");
        // The identity only arrives in the top layer, with the newer database.
        write_oci_layout(
            &root,
            &[
                tar_with("var/lib/dpkg/status", &dpkg_status("3.0.9-1")),
                image_tar(&[
                    ("etc/os-release", b"ID=debian\nVERSION_ID=12\n".to_vec()),
                    ("var/lib/dpkg/status", dpkg_status("3.0.11-1~deb12u2")),
                ]),
            ],
        );
        let scanned = scan_dir(&root);
        assert_eq!(libssl_versions(&scanned), ["3.0.11-1~deb12u2"]);
        assert_eq!(libssl_ecosystem(&scanned).as_deref(), Some("Debian:12"));
        assert!(scanned.coverage.is_complete(), "{:?}", scanned.notes);
    }

    #[test]
    fn a_rootfs_directory_reads_its_package_databases() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("etc")).unwrap();
        std::fs::create_dir_all(dir.path().join("var/lib/dpkg")).unwrap();
        std::fs::write(
            dir.path().join("etc/os-release"),
            b"ID=debian\nVERSION_ID=12\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("var/lib/dpkg/status"),
            b"Package: libc6\nVersion: 2.36-9+deb12u3\nStatus: install ok installed\n",
        )
        .unwrap();
        let scanned = scan_dir(dir.path());
        let query = scanned
            .queries
            .iter()
            .find(|query| query.product == "libc6")
            .expect("the database is read as packages");
        assert_eq!(query.ecosystem.as_deref(), Some("Debian:12"));
        assert!(scanned.coverage.is_complete(), "{:?}", scanned.notes);
    }

    #[test]
    fn a_tree_database_without_an_identity_says_so() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var/lib/dpkg")).unwrap();
        std::fs::write(
            dir.path().join("var/lib/dpkg/status"),
            b"Package: libc6\nVersion: 2.36-9+deb12u3\nStatus: install ok installed\n",
        )
        .unwrap();
        let scanned = scan_dir(dir.path());
        assert_eq!(versions(&scanned, "libc6"), ["2.36-9+deb12u3"]);
        assert!(
            scanned
                .notes
                .iter()
                .any(|note| note.contains("carry no distribution identity")),
            "{:?}",
            scanned.notes
        );
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_tree_database_is_a_partial_inventory() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var/lib/dpkg")).unwrap();
        let status = dir.path().join("var/lib/dpkg/status");
        std::fs::write(
            &status,
            b"Package: libc6\nVersion: 2.36-9+deb12u3\nStatus: install ok installed\n",
        )
        .unwrap();
        std::fs::set_permissions(&status, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(
            std::fs::read(&status).is_err(),
            "the fixture needs mode bits that deny the read"
        );
        let scanned = scan_dir(dir.path());
        // Not a system without packages: the tree has a package database
        // nobody read, so the inventory is partial and the scan incomplete.
        assert!(scanned.result.components.is_empty());
        assert!(
            scanned.notes.iter().any(|note| {
                note.contains("var/lib/dpkg/status") && note.contains("could not be read")
            }),
            "{:?}",
            scanned.notes
        );
        assert!(
            scanned.coverage.partial_inventories > 0,
            "{:?}",
            scanned.notes
        );
        assert!(!scanned.coverage.is_complete(), "{:?}", scanned.notes);
    }

    #[test]
    fn a_bounded_database_with_unreadable_records_is_one_partial_inventory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var/lib/dpkg")).unwrap();
        // A record nobody could read, then as many as the bound holds: two
        // limits met by one database, which is one inventory read in part.
        let mut status = String::from("Package: noversion\nStatus: install ok installed\n\n");
        for n in 0..os_packages::MAX_PACKAGES_PER_DATABASE {
            status.push_str(&format!(
                "Package: p{n}\nVersion: 1.0\nStatus: install ok installed\n\n"
            ));
        }
        std::fs::write(dir.path().join("var/lib/dpkg/status"), status).unwrap();
        let scanned = scan_dir(dir.path());
        for said in [
            "1 package record(s) have no usable name or version",
            "is bounded at 10000 packages",
        ] {
            assert!(
                scanned.notes.iter().any(|note| note.contains(said)),
                "{said}: {:?}",
                scanned.notes
            );
        }
        assert_eq!(
            scanned.coverage.partial_inventories, 1,
            "{:?}",
            scanned.notes
        );
    }

    #[test]
    fn an_installed_package_without_a_version_makes_the_inventory_partial() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("var/lib/dpkg")).unwrap();
        std::fs::write(
            dir.path().join("var/lib/dpkg/status"),
            b"Package: libc6\nVersion: 2.36-9+deb12u3\nStatus: install ok installed\n\nPackage: noversion\nStatus: install ok installed\n",
        )
        .unwrap();
        let scanned = scan_dir(dir.path());
        // The package that could be read is still reported; the one that
        // could not is said out loud, once for the database, so the inventory
        // is partial rather than silently a package short.
        assert_eq!(versions(&scanned, "libc6"), ["2.36-9+deb12u3"]);
        assert!(
            scanned
                .notes
                .iter()
                .any(|note| note.contains("var/lib/dpkg/status")
                    && note.contains("1 package record(s) have no usable name or version")),
            "{:?}",
            scanned.notes
        );
        assert_eq!(
            scanned.coverage.partial_inventories, 1,
            "{:?}",
            scanned.notes
        );
        assert!(!scanned.coverage.is_complete(), "{:?}", scanned.notes);
    }

    /// What `cargo_auditable_detections` makes of a `cargo-auditable` payload
    /// carried in the `.dep-v0` section of a minimal ELF.
    fn cargo_auditable_scan(payload: &str) -> (Vec<Detection>, ScanNotes) {
        use std::io::Write;
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(payload.as_bytes()).unwrap();
        let compressed = encoder.finish().unwrap();
        // ELF64, little-endian: a section-name table (section 1) and the
        // zlib-compressed payload in `.dep-v0` (section 2).
        let shstrtab = b"\0.shstrtab\0.dep-v0\0";
        let shstrtab_off = 64;
        let dep_off = shstrtab_off + shstrtab.len();
        let shoff = dep_off + compressed.len();
        let mut elf = vec![0u8; shoff + 3 * 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2;
        elf[5] = 1;
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());
        elf[shstrtab_off..dep_off].copy_from_slice(shstrtab);
        elf[dep_off..shoff].copy_from_slice(&compressed);
        for (index, (name, (offset, len))) in [
            (1u32, (shstrtab_off, shstrtab.len())),
            (11, (dep_off, compressed.len())),
        ]
        .into_iter()
        .enumerate()
        {
            let at = shoff + (index + 1) * 64;
            elf[at..at + 4].copy_from_slice(&name.to_le_bytes());
            elf[at + 24..at + 32].copy_from_slice(&(offset as u64).to_le_bytes());
            elf[at + 32..at + 40].copy_from_slice(&(len as u64).to_le_bytes());
        }
        let mut notes = ScanNotes::default();
        let detections = cargo_auditable_detections("app", &elf, false, &mut notes);
        (detections, notes)
    }

    #[test]
    fn cargo_auditable_entries_without_a_version_make_the_inventory_partial() {
        let (detections, notes) = cargo_auditable_scan(
            r#"{"packages":[{"name":"openssl-sys","version":"0.9.102"},{"name":"regex","version":" "},{"version":"1.0.0"}]}"#,
        );
        // The crate that could be read is still reported; the two that could
        // not are said out loud, and the inventory is partial.
        assert_eq!(detections.len(), 1, "{detections:?}");
        assert_eq!(detections[0].product, "openssl-sys");
        assert!(
            notes.iter().any(|note| note.contains(
                "app: cargo-auditable payload has 2 package record(s) with no usable name or version"
            )),
            "{notes:?}"
        );
        assert_eq!(notes.coverage.partial_inventories, 1, "{notes:?}");
    }

    #[test]
    fn an_oversized_cargo_auditable_payload_is_not_reported_as_a_shorter_list() {
        let packages: Vec<String> = (0..=10_000)
            .map(|i| format!(r#"{{"name":"c{i}","version":"1.0.0"}}"#))
            .collect();
        let (detections, notes) =
            cargo_auditable_scan(&format!(r#"{{"packages":[{}]}}"#, packages.join(",")));
        // Nothing is reported from a list whose end was cut off, and the scan
        // says so instead of passing for complete.
        assert!(detections.is_empty(), "{detections:?}");
        assert!(
            notes
                .iter()
                .any(|note| note.contains("app: cargo-auditable payload lists more than")),
            "{notes:?}"
        );
        assert_eq!(notes.coverage.partial_inventories, 1, "{notes:?}");
    }

    #[test]
    fn a_tree_database_is_named_for_the_rules_with_forward_slashes() {
        // `scan_dir` builds native paths. On Windows those join with `\`,
        // which no package-metadata rule matches, so the rules must see the
        // components joined with `/`.
        let path = Path::new("rootfs")
            .join("var")
            .join("lib")
            .join("dpkg")
            .join("status");
        assert_eq!(tree_rule_path(&path), "rootfs/var/lib/dpkg/status");
        assert!(os_packages::is_dpkg_status_path(&tree_rule_path(&path)));
    }

    fn jar(members: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, body) in members {
            writer
                .start_file(name.to_string(), zip::write::SimpleFileOptions::default())
                .expect("member");
            std::io::Write::write_all(&mut writer, body).expect("member body");
        }
        writer.finish().expect("jar").into_inner()
    }

    #[test]
    fn only_the_same_jars_coordinates_supersede_its_manifest_identity() {
        let dir = tempfile::tempdir().unwrap();
        let manifest = |version: &str| {
            format!("Implementation-Title: core\nImplementation-Version: {version}\n").into_bytes()
        };
        std::fs::write(
            dir.path().join("a.jar"),
            jar(&[
                ("META-INF/MANIFEST.MF", &manifest("1.0")),
                (
                    "META-INF/maven/org.example/core/pom.properties",
                    b"groupId=org.example\nartifactId=core\nversion=1.0\n",
                ),
            ]),
        )
        .unwrap();
        // Another JAR reuses the title `core`; it is that JAR's own inventory.
        std::fs::write(
            dir.path().join("b.jar"),
            jar(&[("META-INF/MANIFEST.MF", &manifest("2.0"))]),
        )
        .unwrap();
        let scanned = scan_dir(dir.path());
        let components = &scanned.result.components;
        assert!(
            components
                .iter()
                .any(|component| component.product == "org.example:core"
                    && component.version == "1.0")
        );
        assert_eq!(versions(&scanned, "core"), ["2.0"]);
    }
}
