//! `oxaudit-cli report`: a readable report of a project's current findings,
//! from the scans stored in a findings database.

use std::path::{Path, PathBuf};

use clap::{Args, ValueEnum};

use super::compliance::{absolute, open_state, print_json};
use super::{failure, usage, CliResult, EXIT_OK};
use crate::compliance::ComplianceReportFormat;
use crate::findings_report::{
    project_findings_summary_inner, project_root, validate_metadata, write_findings_report_inner,
    FindingsReportMetadata, FindingsReportRequest, WriteFindingsReportRequest,
};

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub(super) enum FindingsReportFormat {
    /// Paginated document for a manager, client or auditor.
    Pdf,
    /// One self-contained page with no external assets or scripts.
    Html,
    /// Markdown for a repository, wiki or ticket.
    #[value(alias = "md")]
    Markdown,
    /// One row per finding, for a spreadsheet.
    Csv,
    /// Every field, for another program.
    Json,
}

impl From<FindingsReportFormat> for ComplianceReportFormat {
    fn from(value: FindingsReportFormat) -> Self {
        match value {
            FindingsReportFormat::Pdf => Self::Pdf,
            FindingsReportFormat::Html => Self::Html,
            FindingsReportFormat::Markdown => Self::Markdown,
            FindingsReportFormat::Csv => Self::Csv,
            FindingsReportFormat::Json => Self::Json,
        }
    }
}

#[derive(Args, Debug)]
pub(super) struct FindingsReportArgs {
    /// Project directory the stored scans covered.
    path: PathBuf,

    /// Findings database holding the scans. Fill it with `scan --db` and
    /// `deps --db`.
    #[arg(long, value_name = "FILE")]
    db: PathBuf,

    /// Report format.
    #[arg(long, value_enum, default_value_t = FindingsReportFormat::Html)]
    format: FindingsReportFormat,

    /// File to write. Its directory must exist; a file already there is
    /// replaced.
    #[arg(long, short, value_name = "FILE")]
    output: PathBuf,

    /// Report title. Defaults to "Security findings: <project>".
    #[arg(long, value_name = "TEXT")]
    title: Option<String>,

    /// Organization shown on the report.
    #[arg(long, value_name = "TEXT", default_value = "")]
    organization: String,

    /// Who prepared the report.
    #[arg(long, value_name = "NAME", default_value = "")]
    prepared_by: String,

    /// Document classification, such as Confidential.
    #[arg(long, value_name = "TEXT", default_value = "")]
    classification: String,

    /// Your own text, printed under the generated summary.
    #[arg(long, value_name = "TEXT", default_value = "")]
    note: String,

    /// Leave the matched source text out of the report.
    #[arg(long)]
    no_evidence: bool,

    /// Leave dismissed findings and their reasons out. The report still says
    /// how many there are.
    #[arg(long)]
    no_dismissed: bool,

    /// Emit the result as JSON instead of text.
    #[arg(long)]
    json: bool,
}

pub(super) fn run_report(args: &FindingsReportArgs, quiet: bool) -> CliResult {
    let root = project_root(&args.path.to_string_lossy()).map_err(usage)?;
    let project_path = root.to_string_lossy().into_owned();
    let output = absolute(&args.output)?;
    if !output.parent().is_some_and(Path::is_dir) {
        return Err(usage(format!(
            "the directory for {} does not exist",
            args.output.display()
        )));
    }
    let metadata = FindingsReportMetadata {
        title: args.title.clone().unwrap_or_else(|| {
            format!(
                "Security findings: {}",
                crate::findings_report::project_name(&root)
            )
        }),
        organization: args.organization.clone(),
        prepared_by: args.prepared_by.clone(),
        classification: args.classification.clone(),
        note: args.note.clone(),
        include_evidence: !args.no_evidence,
        include_dismissed: !args.no_dismissed,
    };
    validate_metadata(&metadata).map_err(usage)?;
    let state = open_state(&args.db)?;
    let known = project_findings_summary_inner(&state, &project_path).map_err(failure)?;
    if known.summary.runs.is_empty() {
        return Err(usage(format!(
            "{} holds no completed scan of {}; store one first with `oxaudit-cli scan {} --db {}`",
            args.db.display(),
            args.path.display(),
            args.path.display(),
            args.db.display()
        )));
    }
    let receipt = write_findings_report_inner(
        &state,
        WriteFindingsReportRequest {
            report: FindingsReportRequest {
                project_path,
                format: args.format.into(),
                metadata,
            },
            output_path: output.to_string_lossy().into_owned(),
        },
    )
    .map_err(failure)?;
    if !quiet {
        for warning in &receipt.warnings {
            eprintln!("warning: {warning}");
        }
    }
    if args.json {
        return print_json(&receipt);
    }
    println!(
        "wrote {} ({} open, {} dismissed)",
        receipt.output_path, receipt.open_findings, known.summary.dismissed
    );
    println!("sha256 {}", receipt.content_sha256);
    Ok(EXIT_OK)
}
