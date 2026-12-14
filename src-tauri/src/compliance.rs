use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use oxaudit_compliance::{
    AssessmentMetadata, ComplianceAssessment, ComplianceProfile, EvidenceFile, EvidenceSnapshot,
    FindingEvidence, ReadinessStatus, RunEvidence,
};
use oxaudit_domain::{RunState, Severity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::State;
use uuid::Uuid;
use walkdir::WalkDir;

use crate::findings::project::{project_findings, FindingClass, Standing};
use crate::findings::service::FindingsState;

const MAX_EVIDENCE_FILES: usize = 10_000;
const MAX_HASH_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_HASH_TOTAL_BYTES: u64 = 32 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 8;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunComplianceRequest {
    pub target_path: String,
    pub profile_ids: Vec<String>,
    pub title: String,
    pub organization: String,
    pub assessor: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceReview {
    pub id: String,
    pub assessment_id: String,
    pub control_id: String,
    pub status: ReadinessStatus,
    pub note: String,
    pub author: String,
    pub reviewed_at_ms: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveComplianceReviewRequest {
    pub assessment_id: String,
    pub control_id: String,
    pub status: ReadinessStatus,
    pub note: String,
    pub author: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceAssessmentView {
    pub assessment: ComplianceAssessment,
    pub reviews: Vec<ComplianceReview>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum ComplianceReportFormat {
    Json,
    Csv,
    Markdown,
    Html,
    Pdf,
}

impl ComplianceReportFormat {
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
            Self::Markdown => "md",
            Self::Html => "html",
            Self::Pdf => "pdf",
        }
    }

    pub fn media_type(self) -> &'static str {
        match self {
            Self::Json => "application/json",
            Self::Csv => "text/csv",
            Self::Markdown => "text/markdown",
            Self::Html => "text/html",
            Self::Pdf => "application/pdf",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceReportMetadata {
    pub title: String,
    pub organization: String,
    pub assessor: String,
    pub classification: String,
    pub executive_summary: String,
    pub include_evidence: bool,
    pub include_reviews: bool,
    pub include_references: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceReportRequest {
    pub assessment_id: String,
    pub format: ComplianceReportFormat,
    pub metadata: ComplianceReportMetadata,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteComplianceReportRequest {
    pub assessment_id: String,
    pub format: ComplianceReportFormat,
    pub metadata: ComplianceReportMetadata,
    pub output_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceReportPreview {
    pub format: ComplianceReportFormat,
    pub media_type: String,
    pub suggested_file_name: String,
    pub content: String,
    pub truncated: bool,
    pub bytes: usize,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceReportReceipt {
    pub id: String,
    pub assessment_id: String,
    pub format: ComplianceReportFormat,
    pub output_path: String,
    pub content_sha256: String,
    pub created_at_ms: u64,
    pub metadata: ComplianceReportMetadata,
}

#[tauri::command]
pub fn list_compliance_profiles() -> Result<Vec<ComplianceProfile>, String> {
    oxaudit_compliance::builtin_profiles().map_err(|error| error.to_string())
}

#[tauri::command]
pub fn run_compliance_assessment(
    findings: State<'_, FindingsState>,
    request: RunComplianceRequest,
) -> Result<Vec<ComplianceAssessment>, String> {
    run_compliance_assessment_inner(&findings, request)
}

pub(crate) fn run_compliance_assessment_inner(
    findings: &FindingsState,
    request: RunComplianceRequest,
) -> Result<Vec<ComplianceAssessment>, String> {
    let PreparedComplianceRun {
        root,
        metadata,
        profiles,
    } = prepare_run_request(&request)?;
    let service = findings.service().map_err(|error| error.to_string())?;
    let evidence = collect_evidence(&root, service.repository())?;
    let now = now_ms();
    let mut assessments = Vec::with_capacity(profiles.len());
    for profile in &profiles {
        let assessment = oxaudit_compliance::assess(
            profile,
            &evidence,
            metadata.clone(),
            format!("assessment_{}", Uuid::new_v4()),
            now,
        )
        .map_err(|error| error.to_string())?;
        service
            .repository()
            .compliance_save_assessment(&assessment)
            .map_err(|error| error.to_string())?;
        assessments.push(assessment);
    }
    Ok(assessments)
}

#[tauri::command]
pub fn list_compliance_assessments(
    findings: State<'_, FindingsState>,
    limit: Option<usize>,
) -> Result<Vec<ComplianceAssessment>, String> {
    list_compliance_assessments_inner(&findings, limit)
}

pub(crate) fn list_compliance_assessments_inner(
    findings: &FindingsState,
    limit: Option<usize>,
) -> Result<Vec<ComplianceAssessment>, String> {
    findings
        .service()
        .map_err(|error| error.to_string())?
        .repository()
        .compliance_list_assessments(limit.unwrap_or(50))
        .map_err(|error| error.to_string())
}

#[tauri::command]
pub fn load_compliance_assessment(
    findings: State<'_, FindingsState>,
    assessment_id: String,
) -> Result<ComplianceAssessmentView, String> {
    load_compliance_assessment_inner(&findings, assessment_id)
}

pub(crate) fn load_compliance_assessment_inner(
    findings: &FindingsState,
    assessment_id: String,
) -> Result<ComplianceAssessmentView, String> {
    let repository = findings
        .service()
        .map_err(|error| error.to_string())?
        .repository();
    Ok(ComplianceAssessmentView {
        assessment: repository
            .compliance_load_assessment(&assessment_id)
            .map_err(|error| error.to_string())?,
        reviews: repository
            .compliance_list_reviews(&assessment_id)
            .map_err(|error| error.to_string())?,
    })
}

#[tauri::command]
pub fn save_compliance_review(
    findings: State<'_, FindingsState>,
    request: SaveComplianceReviewRequest,
) -> Result<ComplianceReview, String> {
    save_compliance_review_inner(&findings, request)
}

pub(crate) fn save_compliance_review_inner(
    findings: &FindingsState,
    request: SaveComplianceReviewRequest,
) -> Result<ComplianceReview, String> {
    let repository = findings
        .service()
        .map_err(|error| error.to_string())?
        .repository();
    let assessment = repository
        .compliance_load_assessment(&request.assessment_id)
        .map_err(|error| error.to_string())?;
    if !assessment
        .controls
        .iter()
        .any(|control| control.control_id == request.control_id)
    {
        return Err("the control does not belong to this assessment".into());
    }
    let (note, author) = validate_review_text(&request.note, &request.author)?;
    let review = ComplianceReview {
        id: format!("review_{}", Uuid::new_v4()),
        assessment_id: request.assessment_id,
        control_id: request.control_id,
        status: request.status,
        note,
        author,
        reviewed_at_ms: now_ms(),
    };
    repository
        .compliance_save_review(&review)
        .map_err(|error| error.to_string())?;
    Ok(review)
}

#[tauri::command]
pub fn preview_compliance_report(
    findings: State<'_, FindingsState>,
    request: ComplianceReportRequest,
) -> Result<ComplianceReportPreview, String> {
    preview_compliance_report_inner(&findings, request)
}

pub(crate) fn preview_compliance_report_inner(
    findings: &FindingsState,
    request: ComplianceReportRequest,
) -> Result<ComplianceReportPreview, String> {
    let generated = generate_report(
        findings,
        &request.assessment_id,
        request.format,
        &request.metadata,
    )?;
    const PREVIEW_LIMIT: usize = 1024 * 1024;
    let truncated = generated.bytes.len() > PREVIEW_LIMIT;
    let content = if request.format == ComplianceReportFormat::Pdf {
        format!(
            "Professional PDF ready - {} bytes - {}",
            generated.bytes.len(),
            generated.preview_summary
        )
    } else {
        String::from_utf8_lossy(&generated.bytes[..generated.bytes.len().min(PREVIEW_LIMIT)])
            .into_owned()
    };
    Ok(ComplianceReportPreview {
        format: request.format,
        media_type: request.format.media_type().into(),
        suggested_file_name: report_file_name(&generated.profile_name, request.format),
        content,
        truncated,
        bytes: generated.bytes.len(),
        warnings: generated.warnings,
    })
}

#[tauri::command]
pub fn download_compliance_report(
    findings: State<'_, FindingsState>,
    request: ComplianceReportRequest,
) -> Result<crate::findings_report::ReportDownload, String> {
    download_compliance_report_inner(&findings, request)
}

/// The whole report for a browser to save. Nothing is written on this
/// machine, so no receipt is recorded.
pub(crate) fn download_compliance_report_inner(
    findings: &FindingsState,
    request: ComplianceReportRequest,
) -> Result<crate::findings_report::ReportDownload, String> {
    let generated = generate_report(
        findings,
        &request.assessment_id,
        request.format,
        &request.metadata,
    )?;
    Ok(crate::findings_report::report_download(
        report_file_name(&generated.profile_name, request.format),
        request.format.media_type(),
        &generated.bytes,
        generated.warnings,
    ))
}

fn report_file_name(profile_name: &str, format: ComplianceReportFormat) -> String {
    format!(
        "{}-compliance-report.{}",
        safe_slug(profile_name),
        format.suffix()
    )
}

#[tauri::command]
pub fn write_compliance_report(
    findings: State<'_, FindingsState>,
    request: WriteComplianceReportRequest,
) -> Result<ComplianceReportReceipt, String> {
    write_compliance_report_inner(&findings, request)
}

pub(crate) fn write_compliance_report_inner(
    findings: &FindingsState,
    request: WriteComplianceReportRequest,
) -> Result<ComplianceReportReceipt, String> {
    write_compliance_report_with_warnings(findings, request).map(|(receipt, _)| receipt)
}

/// Write a report and also return what the generator warned about (for
/// example, that no human review decisions are recorded). The desktop shows
/// those warnings from its preview; the CLI has no preview, so it takes them
/// from the write itself.
pub(crate) fn write_compliance_report_with_warnings(
    findings: &FindingsState,
    request: WriteComplianceReportRequest,
) -> Result<(ComplianceReportReceipt, Vec<String>), String> {
    let generated = generate_report(
        findings,
        &request.assessment_id,
        request.format,
        &request.metadata,
    )?;
    let output_path =
        crate::findings_report::write_report_file(&request.output_path, &generated.bytes)?;
    let receipt = ComplianceReportReceipt {
        id: format!("report_{}", Uuid::new_v4()),
        assessment_id: request.assessment_id,
        format: request.format,
        output_path,
        content_sha256: hex::encode(Sha256::digest(&generated.bytes)),
        created_at_ms: now_ms(),
        metadata: request.metadata,
    };
    findings
        .service()
        .map_err(|error| error.to_string())?
        .repository()
        .compliance_save_report(&receipt)
        .map_err(|error| error.to_string())?;
    Ok((receipt, generated.warnings))
}

struct GeneratedComplianceReport {
    bytes: Vec<u8>,
    warnings: Vec<String>,
    profile_name: String,
    preview_summary: String,
}

fn generate_report(
    findings: &FindingsState,
    assessment_id: &str,
    format: ComplianceReportFormat,
    metadata: &ComplianceReportMetadata,
) -> Result<GeneratedComplianceReport, String> {
    validate_report_metadata(metadata)?;
    let repository = findings
        .service()
        .map_err(|error| error.to_string())?
        .repository();
    let assessment = repository
        .compliance_load_assessment(assessment_id)
        .map_err(|error| error.to_string())?;
    let reviews = repository
        .compliance_list_reviews(assessment_id)
        .map_err(|error| error.to_string())?;
    let report = crate::adapters::reporting::compliance::ReportDocument {
        assessment,
        reviews,
        metadata: metadata.clone(),
        generated_at_ms: now_ms(),
    };
    let generated = crate::adapters::reporting::compliance::generate(&report, format)?;
    Ok(GeneratedComplianceReport {
        preview_summary: format!(
            "{} controls, {} reviewer decisions",
            report.assessment.controls.len(),
            report.reviews.len()
        ),
        profile_name: report.assessment.profile_name,
        bytes: generated.bytes,
        warnings: generated.warnings,
    })
}

/// A run request with every input-only check already passed.
pub(crate) struct PreparedComplianceRun {
    root: PathBuf,
    metadata: AssessmentMetadata,
    profiles: Vec<ComplianceProfile>,
}

/// Everything about a run request that can be rejected before storage is
/// touched: profile selection, the target directory, and metadata bounds.
///
/// Every profile is resolved here, before any assessment is saved, so an
/// unknown id later in the list cannot leave the earlier ones persisted.
/// Adapters call this to tell a caller's input mistake apart from a failure.
pub(crate) fn prepare_run_request(
    request: &RunComplianceRequest,
) -> Result<PreparedComplianceRun, String> {
    validate_run_request(request)?;
    let profiles = request
        .profile_ids
        .iter()
        .map(|profile_id| {
            oxaudit_compliance::builtin_profile(profile_id).map_err(|error| error.to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let root = canonical_directory(&request.target_path)?;
    let metadata = AssessmentMetadata {
        title: bounded(&request.title, 160, "Assessment title")?,
        organization: bounded(&request.organization, 160, "Organization")?,
        assessor: bounded(&request.assessor, 160, "Assessor")?,
        scope: bounded(&request.scope, 2_000, "Scope")?,
    };
    Ok(PreparedComplianceRun {
        root,
        metadata,
        profiles,
    })
}

/// An input bound only: duplicates and unknown ids are refused, so the
/// built-in catalogue is the real limit, and every profile can be assessed in
/// one run (the Compliance Center's default selection).
const MAX_PROFILES_PER_RUN: usize = 32;

fn validate_run_request(request: &RunComplianceRequest) -> Result<(), String> {
    if request.profile_ids.is_empty() || request.profile_ids.len() > MAX_PROFILES_PER_RUN {
        return Err(format!(
            "select between one and {MAX_PROFILES_PER_RUN} compliance profiles"
        ));
    }
    let unique = request.profile_ids.iter().collect::<BTreeSet<_>>();
    if unique.len() != request.profile_ids.len() {
        return Err("duplicate compliance profiles are not allowed".into());
    }
    Ok(())
}

/// The reviewer and note bounds a recorded decision must meet.
pub(crate) fn validate_review_text(note: &str, author: &str) -> Result<(String, String), String> {
    let note = bounded(note, 4_000, "Review note")?;
    let author = bounded(author, 160, "Reviewer")?;
    if note.trim().len() < 4 || author.trim().len() < 2 {
        return Err("reviewer and a meaningful review note are required".into());
    }
    Ok((note, author))
}

pub(crate) fn validate_report_metadata(metadata: &ComplianceReportMetadata) -> Result<(), String> {
    bounded(&metadata.title, 160, "Report title")?;
    bounded(&metadata.organization, 160, "Organization")?;
    bounded(&metadata.assessor, 160, "Assessor")?;
    bounded(&metadata.classification, 80, "Classification")?;
    bounded(&metadata.executive_summary, 8_000, "Executive summary")?;
    Ok(())
}

fn bounded(value: &str, max: usize, label: &str) -> Result<String, String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > max {
        Err(format!(
            "{label} must contain between 1 and {max} characters"
        ))
    } else {
        Ok(value.into())
    }
}

fn canonical_directory(path: &str) -> Result<PathBuf, String> {
    let root = PathBuf::from(path)
        .canonicalize()
        .map_err(|_| "the selected compliance target is unavailable".to_string())?;
    if !root.is_dir() {
        return Err("the compliance target must be a project directory".into());
    }
    Ok(root)
}

fn collect_evidence(
    root: &Path,
    repository: &crate::findings::repository::FindingsRepository,
) -> Result<EvidenceSnapshot, String> {
    let mut files = Vec::new();
    let mut hash_budget = 0u64;
    let mut truncated = false;
    let mut failed = 0usize;
    let mut failure_notes: Vec<String> = Vec::new();
    // Failure notes are evidence that collection was partial; cap the detail
    // but keep the count exact.
    let mut note = |message: String| {
        failed += 1;
        if failure_notes.len() < 5 {
            failure_notes.push(message);
        }
    };
    // Sorting first makes the file cap and the hashing budget choose the
    // same subset on every machine: directory iteration order must never
    // decide which evidence is kept.
    for entry in WalkDir::new(root)
        .follow_links(false)
        .max_depth(MAX_WALK_DEPTH)
        .sort_by_file_name()
        .into_iter()
        .filter_entry(|entry| !ignored_entry(root, entry.path()))
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                note(format!("a directory entry could not be read: {error}"));
                continue;
            }
        };
        if !entry.file_type().is_file() {
            continue;
        }
        let canonical_path = match entry.path().canonicalize() {
            Ok(canonical_path) => canonical_path,
            Err(error) => {
                note(format!(
                    "{} could not be resolved: {error}",
                    entry.path().display()
                ));
                continue;
            }
        };
        if !canonical_path.starts_with(root) {
            continue;
        }
        if files.len() == MAX_EVIDENCE_FILES {
            truncated = true;
            break;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(error) => {
                note(format!(
                    "{} could not be statted: {error}",
                    entry.path().display()
                ));
                continue;
            }
        };
        let size_bytes = metadata.len();
        let relative_path = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        let content_sha256 = if size_bytes <= MAX_HASH_FILE_BYTES
            && hash_budget.saturating_add(size_bytes) <= MAX_HASH_TOTAL_BYTES
            && likely_evidence_file(entry.path())
        {
            hash_budget += size_bytes;
            match hash_file(root, &canonical_path, size_bytes) {
                Ok(digest) => Some(digest),
                Err(error) => {
                    note(format!("{relative_path} could not be hashed: {error}"));
                    None
                }
            }
        } else {
            None
        };
        files.push(EvidenceFile {
            relative_path,
            size_bytes,
            content_sha256,
        });
    }
    files.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));

    let mut completed_runs = Vec::new();
    for run in repository
        .canonical_list_runs(None, 100)
        .map_err(|error| error.to_string())?
    {
        if run.state != RunState::Completed {
            continue;
        }
        // Source scans carry the project's display name as their label; the
        // project record holds the path they scanned.
        let belongs = run_matches_root(&run.target_label, root)
            || repository
                .scan_run_project_path(run.id.as_str())
                .map_err(|error| error.to_string())?
                .is_some_and(|path| run_matches_root(&path, root));
        if belongs {
            completed_runs.push(RunEvidence {
                run_id: run.id.as_str().into(),
                kind: run.kind,
                target_label: run.target_label,
                completed_at_ms: run.updated_at_ms,
            });
        }
    }
    let known = project_findings(repository, root, chrono::Utc::now())
        .map_err(|error| error.to_string())?;
    // The run that supplied the findings is evidence even when a hundred
    // newer runs of other projects pushed it off the listing above.
    for run in &known.runs {
        if !completed_runs.iter().any(|seen| seen.run_id == run.run_id) {
            completed_runs.push(RunEvidence {
                run_id: run.run_id.clone(),
                kind: run.kind,
                target_label: run.target.clone(),
                completed_at_ms: run.completed_at_ms,
            });
        }
    }
    let findings = known
        .findings
        .into_iter()
        .filter(|finding| finding.standing != Standing::OutOfScope)
        .map(|finding| FindingEvidence {
            class: match finding.class {
                FindingClass::Code => oxaudit_compliance::FindingClass::Code,
                FindingClass::Secret => oxaudit_compliance::FindingClass::Secret,
                FindingClass::Component => oxaudit_compliance::FindingClass::Component,
            },
            severity: match finding.severity.as_str() {
                "critical" => Some(Severity::Critical),
                "high" => Some(Severity::High),
                "medium" => Some(Severity::Medium),
                "low" => Some(Severity::Low),
                "info" => Some(Severity::Info),
                _ => None,
            },
            dismissed: finding.standing == Standing::Dismissed,
            cwe: finding.cwe,
            title: finding.title,
            location: finding.location,
        })
        .collect();
    let mut collection_limits = vec![format!(
        "Document evidence is matched by path and metadata only, depth {MAX_WALK_DEPTH}, at most {MAX_EVIDENCE_FILES} files, with a 32 MiB hashing budget. Open findings come from the latest completed scan of each kind."
    )];
    collection_limits.extend(known.limits);
    if truncated {
        collection_limits.push("The file limit was reached; some paths were not evaluated.".into());
    }
    if failed > 0 {
        collection_limits.push(format!(
            "{failed} evidence entr{} could not be fully collected; the assessment is missing them.",
            if failed == 1 { "y was" } else { "ies were" }
        ));
        collection_limits.extend(failure_notes);
    }
    Ok(EvidenceSnapshot {
        root_label: root.to_string_lossy().into_owned(),
        files,
        completed_runs,
        findings,
        collection_limits,
    })
}

fn ignored_entry(root: &Path, path: &Path) -> bool {
    if path == root {
        return false;
    }
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            matches!(
                name,
                ".git"
                    | ".hg"
                    | ".svn"
                    | "node_modules"
                    | "target"
                    | "dist"
                    | "build"
                    | ".venv"
                    | "vendor"
            )
        })
}

fn likely_evidence_file(path: &Path) -> bool {
    path.extension()
        .and_then(|extension| extension.to_str())
        .map(|extension| extension.to_ascii_lowercase())
        .is_some_and(|extension| {
            matches!(
                extension.as_str(),
                "md" | "txt"
                    | "json"
                    | "yaml"
                    | "yml"
                    | "toml"
                    | "csv"
                    | "pdf"
                    | "doc"
                    | "docx"
                    | "xls"
                    | "xlsx"
                    | "html"
            )
        })
}

fn hash_file(root: &Path, path: &Path, expected_len: u64) -> Result<String, std::io::Error> {
    let canonical_before = path.canonicalize()?;
    if !canonical_before.starts_with(root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "evidence path escaped the selected project",
        ));
    }
    let mut file = File::open(&canonical_before)?;
    let opened_metadata = file.metadata()?;
    if !opened_metadata.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "evidence path is not a regular file",
        ));
    }
    if opened_metadata.len() > MAX_HASH_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "evidence file exceeds the per-file hashing budget",
        ));
    }
    if opened_metadata.len() != expected_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "evidence file changed before it could be hashed",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 32 * 1024];
    let mut total = 0u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        total += count as u64;
        if total > MAX_HASH_FILE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "evidence file grew past the hashing budget while being read",
            ));
        }
        hasher.update(&buffer[..count]);
    }
    let canonical_after = path.canonicalize()?;
    if canonical_after != canonical_before || !canonical_after.starts_with(root) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "evidence path changed while it was being hashed",
        ));
    }
    let current_metadata = canonical_after.metadata()?;
    if !same_file(&opened_metadata, &current_metadata) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "evidence file changed while it was being hashed",
        ));
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(unix)]
fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    left.dev() == right.dev()
        && left.ino() == right.ino()
        && left.len() == right.len()
        && left.modified().ok() == right.modified().ok()
}

#[cfg(not(unix))]
fn same_file(left: &std::fs::Metadata, right: &std::fs::Metadata) -> bool {
    left.len() == right.len()
        && left.modified().ok() == right.modified().ok()
        && left.created().ok() == right.created().ok()
}

fn run_matches_root(target_label: &str, root: &Path) -> bool {
    Path::new(target_label)
        .canonicalize()
        .map(|target| target == root || target.starts_with(root))
        .unwrap_or_else(|_| target_label == root.to_string_lossy())
}

pub(crate) fn safe_slug(value: &str) -> String {
    let slug = value
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    slug.split('-')
        .filter(|part| !part.is_empty())
        .take(8)
        .collect::<Vec<_>>()
        .join("-")
}

fn now_ms() -> u64 {
    u64::try_from(chrono::Utc::now().timestamp_millis()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_profile_can_be_assessed_in_one_run() {
        // The Compliance Center selects every profile by default.
        let profile_ids: Vec<String> = list_compliance_profiles()
            .unwrap()
            .into_iter()
            .map(|profile| profile.id)
            .collect();
        assert!(profile_ids.len() > 1);
        let request = RunComplianceRequest {
            target_path: "/project".into(),
            profile_ids,
            title: "t".into(),
            organization: "o".into(),
            assessor: "a".into(),
            scope: "s".into(),
        };
        validate_run_request(&request).unwrap();
    }

    #[test]
    fn slug_is_safe_and_bounded() {
        assert_eq!(safe_slug("ISO/SAE 21434:2021"), "iso-sae-21434-2021");
    }

    #[test]
    fn ignores_dependency_and_build_trees() {
        let root = Path::new("/project");
        assert!(ignored_entry(root, Path::new("/project/node_modules")));
        assert!(!ignored_entry(root, Path::new("/project/docs")));
    }

    #[test]
    fn evidence_hashing_refuses_a_changed_or_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let file = root.join("notes.md");
        std::fs::write(&file, "hello").unwrap();
        // The walk recorded 5 bytes; the metadata now reports a different
        // length, so the hash is refused rather than trusted.
        let error = hash_file(&root, &file, 11).unwrap_err();
        assert!(error.to_string().contains("changed"), "{error}");
        // A file over the per-file budget is refused before reading it all.
        let big = root.join("big.md");
        let big_data = vec![b'x'; MAX_HASH_FILE_BYTES as usize + 1];
        std::fs::write(&big, &big_data).unwrap();
        let error = hash_file(&root, &big, big_data.len() as u64).unwrap_err();
        assert!(error.to_string().contains("budget"), "{error}");
        // The matching-length file still hashes.
        std::fs::write(&file, "hello").unwrap();
        assert!(hash_file(&root, &file, 5).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn same_file_flags_a_same_inode_file_whose_content_changed() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("notes.md");
        std::fs::write(&file, "short").unwrap();
        let before = std::fs::metadata(&file).unwrap();
        std::fs::write(&file, "a much longer body than before").unwrap();
        let after = std::fs::metadata(&file).unwrap();
        assert!(!same_file(&before, &after));
    }

    #[test]
    fn the_hashing_budget_selects_the_same_files_regardless_of_creation_order() {
        let dir = tempfile::tempdir().unwrap();
        // Sixteen files fill the 32 MiB budget exactly; the seventeenth, and
        // the one that would sort last, then receives no hash. Created in
        // reverse order, so the old unsorted walk would hash `z.md` and miss
        // an early file instead.
        let chunk = vec![0u8; MAX_HASH_FILE_BYTES as usize];
        for name in (0..16).rev() {
            std::fs::write(dir.path().join(format!("a{name:02}.md")), &chunk).unwrap();
        }
        std::fs::write(dir.path().join("z.md"), b"late").unwrap();

        let root = dir.path().canonicalize().unwrap();
        let repository = crate::findings::repository::FindingsRepository::open_in_memory().unwrap();
        let snapshot = collect_evidence(&root, &repository).unwrap();
        let hashed: Vec<&str> = snapshot
            .files
            .iter()
            .filter(|file| file.content_sha256.is_some())
            .map(|file| file.relative_path.as_str())
            .collect();
        assert_eq!(hashed.len(), 16, "{hashed:?}");
        assert!(hashed.contains(&"a00.md"), "{hashed:?}");
        assert!(!hashed.contains(&"z.md"), "{hashed:?}");
    }

    #[cfg(unix)]
    #[test]
    fn evidence_collection_records_when_a_directory_cannot_be_read() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("notes.md"), "# notes\n").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Running as root ignores mode bits, so the failure cannot be
        // observed; the test then passes vacuously after restoring access.
        if std::fs::read_dir(&locked).is_ok() {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }
        let root = dir.path().canonicalize().unwrap();
        let repository = crate::findings::repository::FindingsRepository::open_in_memory().unwrap();
        let snapshot = collect_evidence(&root, &repository).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            snapshot
                .collection_limits
                .iter()
                .any(|note| note.contains("could not be fully collected")),
            "{:?}",
            snapshot.collection_limits
        );
    }
}
