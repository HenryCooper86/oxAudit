//! Security findings reports and the project summary they open with.
//!
//! Desktop commands, the headless server and the CLI all call the functions
//! here, so a report has the same content wherever it was made.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::State;

use crate::adapters::reporting::findings::{generate, FindingsReportDocument};
use crate::compliance::ComplianceReportFormat;
use crate::findings::project::{project_findings, ProjectSummary};
use crate::findings::service::FindingsState;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingsReportMetadata {
    pub title: String,
    /// These three may be empty; the report then leaves them out.
    #[serde(default)]
    pub organization: String,
    #[serde(default)]
    pub prepared_by: String,
    #[serde(default)]
    pub classification: String,
    /// The author's own words, printed under the generated summary.
    #[serde(default)]
    pub note: String,
    /// Matched source text, with credentials already redacted.
    pub include_evidence: bool,
    pub include_dismissed: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingsReportRequest {
    pub project_path: String,
    pub format: ComplianceReportFormat,
    pub metadata: FindingsReportMetadata,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WriteFindingsReportRequest {
    #[serde(flatten)]
    pub report: FindingsReportRequest,
    pub output_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FindingsReportReceipt {
    pub format: ComplianceReportFormat,
    pub output_path: String,
    pub content_sha256: String,
    pub open_findings: usize,
    pub warnings: Vec<String>,
}

/// A finished report handed to a browser, which cannot read server paths.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportDownload {
    pub file_name: String,
    pub media_type: String,
    pub content_base64: String,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectFindingsSummary {
    pub project: String,
    pub target: String,
    pub summary: ProjectSummary,
}

#[tauri::command(async)]
pub fn project_findings_summary(
    findings: State<'_, FindingsState>,
    project_path: String,
) -> Result<ProjectFindingsSummary, String> {
    project_findings_summary_inner(&findings, &project_path)
}

/// A project nobody has scanned yet has an empty summary: every family is
/// listed as not evaluated.
pub(crate) fn project_findings_summary_inner(
    findings: &FindingsState,
    project_path: &str,
) -> Result<ProjectFindingsSummary, String> {
    let root = project_root(project_path)?;
    let known = project_findings(
        findings
            .service()
            .map_err(|error| error.to_string())?
            .repository(),
        &root,
        chrono::Utc::now(),
    )
    .map_err(|error| error.to_string())?;
    Ok(ProjectFindingsSummary {
        project: project_name(&root),
        target: root.to_string_lossy().into_owned(),
        summary: known.summary(),
    })
}

#[tauri::command(async)]
pub fn write_findings_report(
    findings: State<'_, FindingsState>,
    request: WriteFindingsReportRequest,
) -> Result<FindingsReportReceipt, String> {
    write_findings_report_inner(&findings, request)
}

pub(crate) fn write_findings_report_inner(
    findings: &FindingsState,
    request: WriteFindingsReportRequest,
) -> Result<FindingsReportReceipt, String> {
    let report = build(findings, &request.report)?;
    let output_path = write_report_file(&request.output_path, &report.bytes)?;
    Ok(FindingsReportReceipt {
        format: request.report.format,
        output_path,
        content_sha256: hex::encode(Sha256::digest(&report.bytes)),
        open_findings: report.open_findings,
        warnings: report.warnings,
    })
}

#[tauri::command(async)]
pub fn download_findings_report(
    findings: State<'_, FindingsState>,
    request: FindingsReportRequest,
) -> Result<ReportDownload, String> {
    download_findings_report_inner(&findings, request)
}

pub(crate) fn download_findings_report_inner(
    findings: &FindingsState,
    request: FindingsReportRequest,
) -> Result<ReportDownload, String> {
    let report = build(findings, &request)?;
    Ok(report_download(
        format!(
            "{}-security-findings.{}",
            crate::compliance::safe_slug(&report.project),
            request.format.suffix()
        ),
        request.format,
        &report.bytes,
        report.warnings,
    ))
}

pub(crate) fn report_download(
    file_name: String,
    format: ComplianceReportFormat,
    bytes: &[u8],
    warnings: Vec<String>,
) -> ReportDownload {
    ReportDownload {
        file_name,
        media_type: format.media_type().into(),
        content_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        warnings,
    }
}

/// Write beside the destination, sync, then rename into place, so a failure
/// never leaves half a report under the name the caller chose.
pub(crate) fn write_report_file(output_path: &str, bytes: &[u8]) -> Result<String, String> {
    let destination = PathBuf::from(output_path);
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty() && parent.is_dir())
        .ok_or_else(|| "report destination directory does not exist".to_string())?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)
        .map_err(|error| format!("could not create report file: {error}"))?;
    temporary
        .write_all(bytes)
        .and_then(|_| temporary.as_file().sync_all())
        .map_err(|error| format!("could not write report: {error}"))?;
    temporary
        .persist(&destination)
        .map_err(|error| format!("could not finalize report: {}", error.error))?;
    Ok(destination.to_string_lossy().into_owned())
}

/// Checks that need no storage, so a caller can tell its own input mistake
/// from a failure.
pub(crate) fn validate_metadata(metadata: &FindingsReportMetadata) -> Result<(), String> {
    if metadata.title.trim().is_empty() {
        return Err("Report title must not be empty".into());
    }
    for (label, value, max) in [
        ("Report title", &metadata.title, 160),
        ("Organization", &metadata.organization, 160),
        ("Prepared by", &metadata.prepared_by, 160),
        ("Classification", &metadata.classification, 80),
        ("Note", &metadata.note, 8_000),
    ] {
        if value.chars().count() > max {
            return Err(format!("{label} must be at most {max} characters"));
        }
    }
    Ok(())
}

pub(crate) fn project_root(project_path: &str) -> Result<PathBuf, String> {
    Path::new(project_path)
        .canonicalize()
        .ok()
        .filter(|root| root.is_dir())
        .ok_or_else(|| format!("{project_path} is not a directory this machine can read"))
}

pub(crate) fn project_name(root: &Path) -> String {
    root.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.to_string_lossy().into_owned())
}

struct BuiltReport {
    project: String,
    bytes: Vec<u8>,
    warnings: Vec<String>,
    open_findings: usize,
}

fn build(findings: &FindingsState, request: &FindingsReportRequest) -> Result<BuiltReport, String> {
    validate_metadata(&request.metadata)?;
    let root = project_root(&request.project_path)?;
    let repository = findings
        .service()
        .map_err(|error| error.to_string())?
        .repository();
    let now = chrono::Utc::now();
    let known = project_findings(repository, &root, now).map_err(|error| error.to_string())?;
    // A report with nothing behind it would read as a clean result.
    if known.runs.is_empty() {
        return Err(format!(
            "No completed scan of {} is saved, so there is nothing to report. Scan its source or dependencies first.",
            root.display()
        ));
    }
    let summary = known.summary();
    let open_findings = summary.open.total();
    let document = FindingsReportDocument {
        project: project_name(&root),
        target: root.to_string_lossy().into_owned(),
        generated_at_ms: u64::try_from(now.timestamp_millis()).unwrap_or_default(),
        metadata: request.metadata.clone(),
        findings: known,
        summary,
    };
    let generated = generate(&document, request.format)?;
    Ok(BuiltReport {
        project: document.project,
        bytes: generated.bytes,
        warnings: generated.warnings,
        open_findings,
    })
}
