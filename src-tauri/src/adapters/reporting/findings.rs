//! The security findings report: what is open in a project, what to fix
//! first, what was dismissed and why, and what the answer rests on.
//!
//! It is written for someone who does not run oxAudit, such as a manager, a
//! client or an auditor, so it always states which scans it covers and which
//! never ran.

use std::fmt::Write as _;

use oxaudit_domain::RunKind;

use super::compliance::{csv_cell, enum_label, html, GeneratedReport};
use super::pdf::{push_paragraphs, render_pdf, substitute_unsupported, PdfLine, PdfStyle};
use crate::compliance::ComplianceReportFormat;
use crate::findings::project::{
    FindingClass, OpenCounts, ProjectFinding, ProjectFindings, ProjectRun, ProjectSummary, Standing,
};
use crate::findings_report::FindingsReportMetadata;

/// The qualification every findings report carries.
pub const FINDINGS_BOUNDARY: &str = "These results cover only the scans listed here. Automated scanning does not find every defect, so a short list, or an empty one, is not proof that the project is secure.";

/// Readable formats describe at most this many open findings one by one. CSV
/// and JSON always carry them all.
pub const DETAIL_LIMIT: usize = 500;

pub struct FindingsReportDocument {
    pub project: String,
    pub target: String,
    pub generated_at_ms: u64,
    pub metadata: FindingsReportMetadata,
    pub findings: ProjectFindings,
    pub summary: ProjectSummary,
}

impl FindingsReportDocument {
    fn detailed(&self) -> Vec<&ProjectFinding> {
        self.findings.open().take(DETAIL_LIMIT).collect()
    }

    /// The sentence that says the findings were cut off, when they were.
    fn truncation(&self) -> Option<String> {
        let open = self.summary.open.total();
        (open > DETAIL_LIMIT).then(|| {
            format!("The {DETAIL_LIMIT} most severe of {open} open findings are described here. The CSV and JSON reports contain all of them.")
        })
    }

    fn dismissed(&self) -> Vec<&ProjectFinding> {
        if !self.metadata.include_dismissed {
            return Vec::new();
        }
        self.findings
            .findings
            .iter()
            .filter(|finding| finding.standing == Standing::Dismissed)
            .collect()
    }

    fn headline(&self) -> String {
        let summary = &self.summary;
        let total = summary.open.total();
        if total == 0 {
            return "The latest completed scans have no open findings.".into();
        }
        let mut text = format!(
            "The latest completed scans have {total} open {}: {}.",
            plural(total, "finding"),
            counts_text(&summary.open)
        );
        if summary.known_exploited > 0 {
            let _ = write!(
                text,
                " Attackers are known to exploit {} of them (CISA KEV).",
                summary.known_exploited
            );
        }
        text
    }

    /// Everything that bounds what the reader may conclude.
    fn limits(&self) -> Vec<String> {
        let mut limits = vec![FINDINGS_BOUNDARY.to_string()];
        if !self.summary.not_evaluated.is_empty() {
            limits.push(format!(
                "Not evaluated, because no completed scan is saved: {}.",
                self.summary
                    .not_evaluated
                    .iter()
                    .map(|kind| kind_label(*kind))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if self.summary.out_of_scope > 0 {
            limits.push(format!(
                "{} {} in tests, fixtures, documentation or third-party code {} not counted or listed.",
                self.summary.out_of_scope,
                if self.summary.out_of_scope == 1 { "match" } else { "matches" },
                if self.summary.out_of_scope == 1 { "is" } else { "are" },
            ));
        }
        if self.summary.dismissed > 0 && !self.metadata.include_dismissed {
            limits.push(format!(
                "{} dismissed {} left out of this report.",
                self.summary.dismissed,
                if self.summary.dismissed == 1 {
                    "finding was"
                } else {
                    "findings were"
                }
            ));
        }
        limits.extend(self.summary.limits.iter().cloned());
        limits
    }

    /// Optional identity fields, only the ones that were filled in.
    fn identity(&self) -> Vec<(&'static str, &str)> {
        [
            ("Organization", &self.metadata.organization),
            ("Prepared by", &self.metadata.prepared_by),
            ("Classification", &self.metadata.classification),
        ]
        .into_iter()
        .filter(|(_, value)| !value.trim().is_empty())
        .map(|(label, value)| (label, value.trim()))
        .collect()
    }
}

pub fn generate(
    report: &FindingsReportDocument,
    format: ComplianceReportFormat,
) -> Result<GeneratedReport, String> {
    let mut warnings = Vec::new();
    let bytes = match format {
        ComplianceReportFormat::Json => generate_json(report)?,
        ComplianceReportFormat::Csv => generate_csv(report).into_bytes(),
        ComplianceReportFormat::Markdown => generate_markdown(report).into_bytes(),
        ComplianceReportFormat::Html => generate_html(report).into_bytes(),
        ComplianceReportFormat::Pdf => generate_pdf(report, &mut warnings)?,
    };
    let cut = !matches!(
        format,
        ComplianceReportFormat::Json | ComplianceReportFormat::Csv
    );
    warnings.extend(report.truncation().filter(|_| cut));
    Ok(GeneratedReport { bytes, warnings })
}

fn plural(count: usize, word: &str) -> String {
    if count == 1 {
        word.into()
    } else {
        format!("{word}s")
    }
}

fn counts_text(counts: &OpenCounts) -> String {
    severity_counts(counts)
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .map(|(severity, count)| format!("{count} {severity}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn severity_counts(counts: &OpenCounts) -> [(&'static str, usize); 6] {
    [
        ("critical", counts.critical),
        ("high", counts.high),
        ("medium", counts.medium),
        ("low", counts.low),
        ("info", counts.info),
        ("unrated", counts.unknown),
    ]
}

fn severity_label(severity: &str) -> &str {
    match severity {
        "unknown" => "unrated",
        other => other,
    }
}

fn class_label(class: FindingClass) -> &'static str {
    match class {
        FindingClass::Code => "Code",
        FindingClass::Secret => "Secret",
        FindingClass::Component => "Component",
    }
}

fn kind_label(kind: RunKind) -> &'static str {
    match kind {
        RunKind::Source => "source code and secrets",
        RunKind::Dependencies => "dependencies",
        RunKind::Binary => "binaries",
        RunKind::Image => "container images",
        _ => "Git history",
    }
}

fn display_time(ms: u64) -> String {
    i64::try_from(ms)
        .ok()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .map(|time| time.format("%Y-%m-%d %H:%M UTC").to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// When a run finished, or an honest blank for a record without the time.
fn run_time(run: &ProjectRun) -> String {
    if run.completed_at_ms == 0 {
        "unknown".into()
    } else {
        display_time(run.completed_at_ms)
    }
}

fn signals(finding: &ProjectFinding) -> Vec<String> {
    let mut signals = Vec::new();
    if finding.confirmed {
        signals.push("Confirmed by a reviewer".to_string());
    }
    if finding.known_exploited {
        signals.push("Known to be exploited (CISA KEV)".into());
    }
    if finding.public_exploit {
        signals.push("Public exploit code exists".into());
    }
    if let Some(epss) = finding.epss {
        signals.push(format!(
            "{:.1}% chance of exploitation in 30 days (EPSS)",
            epss * 100.0
        ));
    }
    signals
}

fn rule_line(finding: &ProjectFinding) -> String {
    match &finding.cwe {
        Some(cwe) => format!("{} ({cwe})", finding.rule),
        None => finding.rule.clone(),
    }
}

fn dismissal_text(finding: &ProjectFinding) -> (String, String) {
    finding.dismissal.as_ref().map_or_else(
        || ("Dismissed".into(), String::new()),
        |dismissal| {
            let state = match dismissal.state {
                crate::findings::domain::ReviewState::FalsePositive => "False positive",
                crate::findings::domain::ReviewState::AcceptedRisk => "Accepted risk",
                _ => "Suppressed",
            };
            let decision = match &dismissal.expires_at {
                Some(expires) => format!("{state}, until {expires}"),
                None => state.into(),
            };
            (decision, dismissal.reason.clone())
        },
    )
}

// --------------------------------------------------------------------- JSON

fn generate_json(report: &FindingsReportDocument) -> Result<Vec<u8>, String> {
    let findings: Vec<serde_json::Value> = report
        .findings
        .findings
        .iter()
        .filter(|finding| match finding.standing {
            Standing::Open => true,
            Standing::Dismissed => report.metadata.include_dismissed,
            Standing::OutOfScope => false,
        })
        .map(|finding| {
            let mut value = serde_json::to_value(finding).map_err(|error| error.to_string())?;
            if !report.metadata.include_evidence {
                value["evidence"] = serde_json::Value::String(String::new());
            }
            Ok(value)
        })
        .collect::<Result<_, String>>()?;
    let value = serde_json::json!({
        "schemaVersion": 1,
        "documentType": "oxAudit security findings report",
        "claimBoundary": FINDINGS_BOUNDARY,
        "generatedAtMs": report.generated_at_ms,
        "project": report.project,
        "target": report.target,
        "report": report.metadata,
        "summary": report.summary,
        "findings": findings,
    });
    oxaudit_parsers::stable_json::to_vec_pretty(&value).map_err(|error| error.to_string())
}

// ---------------------------------------------------------------------- CSV

fn generate_csv(report: &FindingsReportDocument) -> String {
    let mut output = String::from("severity,type,status,title,rule,cwe,location,known_exploited,public_exploit,epss,recommendation,evidence,decision,decision_reason,run_id\r\n");
    for finding in report.findings.open().chain(report.dismissed()) {
        let (decision, reason) = if finding.is_open() {
            (String::new(), String::new())
        } else {
            dismissal_text(finding)
        };
        let row = [
            severity_label(&finding.severity).to_string(),
            class_label(finding.class).into(),
            enum_label(finding.standing),
            finding.title.clone(),
            finding.rule.clone(),
            finding.cwe.clone().unwrap_or_default(),
            finding.location.clone(),
            finding.known_exploited.to_string(),
            finding.public_exploit.to_string(),
            finding
                .epss
                .map(|epss| format!("{epss:.4}"))
                .unwrap_or_default(),
            finding.recommendation.clone(),
            if report.metadata.include_evidence {
                finding.evidence.clone()
            } else {
                String::new()
            },
            decision,
            reason,
            finding.run_id.clone(),
        ];
        output.push_str(
            &row.iter()
                .map(|value| csv_cell(value))
                .collect::<Vec<_>>()
                .join(","),
        );
        output.push_str("\r\n");
    }
    output
}

// ----------------------------------------------------------------- Markdown

/// Titles and reasons come from advisories and other people's code. Escape
/// what Markdown would turn into structure, links or markup.
fn md(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '\\' | '|' | '`' | '*' | '[' | ']' | '#' => {
                out.push('\\');
                out.push(character);
            }
            '<' => out.push_str("&lt;"),
            '&' => out.push_str("&amp;"),
            '\n' | '\r' => out.push(' '),
            _ => out.push(character),
        }
    }
    out
}

/// A code span that survives backticks in its content.
fn md_code(value: &str) -> String {
    let value = value.replace(['\n', '\r'], " ").replace('|', "\\|");
    let mut longest = 0;
    let mut current = 0;
    for character in value.chars() {
        current = if character == '`' { current + 1 } else { 0 };
        longest = longest.max(current);
    }
    let fence = "`".repeat(longest + 1);
    let pad = if longest > 0 { " " } else { "" };
    format!("{fence}{pad}{value}{pad}{fence}")
}

fn generate_markdown(report: &FindingsReportDocument) -> String {
    let summary = &report.summary;
    let mut out = format!("# {}\n\n", md(&report.metadata.title));
    let _ = writeln!(out, "**Project:** {}  ", md(&report.project));
    let _ = writeln!(out, "**Location:** {}  ", md_code(&report.target));
    for (label, value) in report.identity() {
        let _ = writeln!(out, "**{label}:** {}  ", md(value));
    }
    let _ = writeln!(
        out,
        "**Generated:** {}",
        display_time(report.generated_at_ms)
    );

    let _ = writeln!(out, "\n## Summary\n\n{}", report.headline());
    if !report.metadata.note.trim().is_empty() {
        let _ = writeln!(out, "\n{}", md(report.metadata.note.trim()));
    }
    let _ = writeln!(
        out,
        "\n| Open findings | Critical | High | Medium | Low | Info | Unrated |\n|---|---:|---:|---:|---:|---:|---:|"
    );
    for (label, counts) in count_rows(summary) {
        let cells = severity_counts(counts)
            .iter()
            .map(|(_, count)| count.to_string())
            .collect::<Vec<_>>()
            .join(" | ");
        let _ = writeln!(out, "| {label} | {cells} |");
    }

    if !summary.fix_first.is_empty() {
        let _ = writeln!(out, "\n## What to fix first\n");
        for (index, action) in summary.fix_first.iter().enumerate() {
            let _ = writeln!(
                out,
                "{}. **{}** ({}{}). {}",
                index + 1,
                md(&action.title),
                severity_label(&action.severity),
                if action.known_exploited {
                    ", known to be exploited"
                } else {
                    ""
                },
                md(&action.detail)
            );
        }
        if summary.more_actions > 0 {
            let _ = writeln!(out, "\n{} more after these.", summary.more_actions);
        }
    }

    let _ = writeln!(out, "\n## Open findings");
    if let Some(note) = report.truncation() {
        let _ = writeln!(out, "\n{note}");
    }
    let detailed = report.detailed();
    if detailed.is_empty() {
        let _ = writeln!(out, "\nNone in the scans listed below.");
    }
    for (index, finding) in detailed.into_iter().enumerate() {
        let _ = writeln!(
            out,
            "\n### {}. {}: {}\n\n- Where: {}\n- Rule: {}",
            index + 1,
            severity_label(&finding.severity).to_uppercase(),
            md(&finding.title),
            md_code(&finding.location),
            md(&rule_line(finding))
        );
        for signal in signals(finding) {
            let _ = writeln!(out, "- {signal}");
        }
        if !finding.description.is_empty() {
            let _ = writeln!(out, "- Why it matters: {}", md(&finding.description));
        }
        if !finding.recommendation.is_empty() {
            let _ = writeln!(out, "- Fix: {}", md(&finding.recommendation));
        }
        if report.metadata.include_evidence && !finding.evidence.is_empty() {
            let _ = writeln!(out, "- Evidence: {}", md_code(&finding.evidence));
        }
    }

    let dismissed = report.dismissed();
    if !dismissed.is_empty() {
        let _ = writeln!(
            out,
            "\n## Dismissed findings\n\n| Severity | Finding | Where | Decision | Reason |\n|---|---|---|---|---|"
        );
        for finding in dismissed.iter().take(DETAIL_LIMIT) {
            let (decision, reason) = dismissal_text(finding);
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} | {} |",
                severity_label(&finding.severity),
                md(&finding.title),
                md_code(&finding.location),
                md(&decision),
                md(&reason)
            );
        }
        if dismissed.len() > DETAIL_LIMIT {
            let _ = writeln!(
                out,
                "\n{} more are not shown.",
                dismissed.len() - DETAIL_LIMIT
            );
        }
    }

    let _ = writeln!(
        out,
        "\n## What this rests on\n\n| Scan | Target | Completed | Open | Dismissed |\n|---|---|---|---:|---:|"
    );
    for run in &summary.runs {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            kind_label(run.kind),
            md_code(&run.target),
            run_time(run),
            run.open,
            run.dismissed
        );
    }
    out.push('\n');
    for limit in report.limits() {
        let _ = writeln!(out, "- {}", md(&limit));
    }
    out
}

fn count_rows(summary: &ProjectSummary) -> [(&'static str, &OpenCounts); 4] {
    [
        ("Code", &summary.open_code),
        ("Secrets", &summary.open_secrets),
        ("Components", &summary.open_components),
        ("All", &summary.open),
    ]
}

// --------------------------------------------------------------------- HTML

const STYLE: &str = r#":root{--ink:#172033;--muted:#5b6579;--line:#d8dee9;--panel:#f7f9fc}*{box-sizing:border-box}body{margin:0;background:#eef2f7;color:var(--ink);font:14px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif}main{max-width:1000px;margin:32px auto;background:#fff;box-shadow:0 16px 48px #1e293b18}header.cover{padding:48px 40px;background:#10213f;color:#fff}header.cover h1{font-size:30px;line-height:1.15;margin:8px 0 20px}header.cover dl{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:0}header.cover dt{font-size:11px;opacity:.75}header.cover dd{margin:2px 0 0;font-weight:600;overflow-wrap:anywhere}section{padding:28px 40px;border-bottom:1px solid var(--line)}h2{font-size:19px;margin:0 0 14px}h3{font-size:15px;margin:0}table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:7px 8px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top;overflow-wrap:anywhere}td.n,th.n{text-align:right}.lead{font-size:16px;margin:0 0 16px}.muted{color:var(--muted)}ol.fix{margin:0;padding-left:22px}ol.fix li{margin:0 0 12px}.finding{padding:16px 0;border-top:1px solid var(--line);break-inside:avoid}.finding p{margin:6px 0 0}.sev{display:inline-block;min-width:62px;margin-right:8px;padding:1px 8px;border-radius:4px;font-size:11px;font-weight:700;text-align:center;color:#fff;background:#5b6579}.sev.critical{background:#7f1d1d}.sev.high{background:#b91c1c}.sev.medium{background:#92400e}.sev.low{background:#1d4ed8}code,pre{font:12px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:anywhere}pre{margin:8px 0 0;padding:10px 12px;background:var(--panel);border:1px solid var(--line);white-space:pre-wrap}.exploited{font-weight:700;color:#7f1d1d}ul{margin:14px 0 0;padding-left:20px}footer{padding:20px 40px;color:var(--muted);font-size:12px}@media(max-width:700px){main{margin:0}header.cover,section,footer{padding-left:20px;padding-right:20px}}@media print{body{background:#fff}main{margin:0;max-width:none;box-shadow:none}.sev,header.cover{-webkit-print-color-adjust:exact;print-color-adjust:exact}}"#;

fn severity_badge(severity: &str) -> String {
    let label = severity_label(severity);
    format!("<span class=\"sev {label}\">{label}</span>")
}

fn generate_html(report: &FindingsReportDocument) -> String {
    let summary = &report.summary;
    let mut out = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{}</title><style>{STYLE}</style></head><body><main><header class=\"cover\"><div>oxAudit security findings</div><h1>{}</h1><dl>",
        html(&report.metadata.title),
        html(&report.metadata.title)
    );
    let generated = display_time(report.generated_at_ms);
    for (label, value) in [("Project", report.project.as_str())]
        .into_iter()
        .chain(report.identity())
        .chain([("Generated", generated.as_str())])
    {
        let _ = write!(out, "<div><dt>{label}</dt><dd>{}</dd></div>", html(value));
    }
    let _ = write!(
        out,
        "</dl></header><section><h2>Summary</h2><p class=\"lead\">{}</p>",
        html(&report.headline())
    );
    for paragraph in report.metadata.note.trim().lines() {
        let _ = write!(out, "<p>{}</p>", html(paragraph));
    }
    out.push_str("<table><thead><tr><th>Open findings</th>");
    for (severity, _) in severity_counts(&summary.open) {
        let _ = write!(out, "<th class=\"n\">{severity}</th>");
    }
    out.push_str("</tr></thead><tbody>");
    for (label, counts) in count_rows(summary) {
        let _ = write!(out, "<tr><th>{label}</th>");
        for (_, count) in severity_counts(counts) {
            let _ = write!(out, "<td class=\"n\">{count}</td>");
        }
        out.push_str("</tr>");
    }
    out.push_str("</tbody></table></section>");

    if !summary.fix_first.is_empty() {
        out.push_str("<section><h2>What to fix first</h2><ol class=\"fix\">");
        for action in &summary.fix_first {
            let _ = write!(
                out,
                "<li>{}<b>{}</b>{}<br>{}</li>",
                severity_badge(&action.severity),
                html(&action.title),
                if action.known_exploited {
                    " <span class=\"exploited\">Known to be exploited</span>"
                } else {
                    ""
                },
                html(&action.detail)
            );
        }
        out.push_str("</ol>");
        if summary.more_actions > 0 {
            let _ = write!(
                out,
                "<p class=\"muted\">{} more after these.</p>",
                summary.more_actions
            );
        }
        out.push_str("</section>");
    }

    out.push_str("<section><h2>Open findings</h2>");
    if let Some(note) = report.truncation() {
        let _ = write!(out, "<p class=\"muted\">{}</p>", html(&note));
    }
    let detailed = report.detailed();
    if detailed.is_empty() {
        out.push_str("<p class=\"muted\">None in the scans listed below.</p>");
    }
    for finding in detailed {
        let _ = write!(
            out,
            "<article class=\"finding\"><h3>{}{}</h3><p><code>{}</code></p><p class=\"muted\">{}</p>",
            severity_badge(&finding.severity),
            html(&finding.title),
            html(&finding.location),
            html(&rule_line(finding))
        );
        let signals = signals(finding);
        if !signals.is_empty() {
            let _ = write!(out, "<p><b>{}</b></p>", html(&signals.join(" · ")));
        }
        if !finding.description.is_empty() {
            let _ = write!(out, "<p>{}</p>", html(&finding.description));
        }
        if !finding.recommendation.is_empty() {
            let _ = write!(out, "<p><b>Fix:</b> {}</p>", html(&finding.recommendation));
        }
        if report.metadata.include_evidence && !finding.evidence.is_empty() {
            let _ = write!(out, "<pre>{}</pre>", html(&finding.evidence));
        }
        out.push_str("</article>");
    }
    out.push_str("</section>");

    let dismissed = report.dismissed();
    if !dismissed.is_empty() {
        out.push_str("<section><h2>Dismissed findings</h2><table><thead><tr><th>Severity</th><th>Finding</th><th>Decision</th><th>Reason</th></tr></thead><tbody>");
        for finding in dismissed.iter().take(DETAIL_LIMIT) {
            let (decision, reason) = dismissal_text(finding);
            let _ = write!(
                out,
                "<tr><td>{}</td><td>{}<br><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                severity_label(&finding.severity),
                html(&finding.title),
                html(&finding.location),
                html(&decision),
                html(&reason)
            );
        }
        out.push_str("</tbody></table>");
        if dismissed.len() > DETAIL_LIMIT {
            let _ = write!(
                out,
                "<p class=\"muted\">{} more are not shown.</p>",
                dismissed.len() - DETAIL_LIMIT
            );
        }
        out.push_str("</section>");
    }

    out.push_str("<section><h2>What this rests on</h2><table><thead><tr><th>Scan</th><th>Target</th><th>Completed</th><th class=\"n\">Open</th><th class=\"n\">Dismissed</th></tr></thead><tbody>");
    for run in &summary.runs {
        let _ = write!(
            out,
            "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
            kind_label(run.kind),
            html(&run.target),
            run_time(run),
            run.open,
            run.dismissed
        );
    }
    out.push_str("</tbody></table><ul>");
    for limit in report.limits() {
        let _ = write!(out, "<li>{}</li>", html(&limit));
    }
    let _ = write!(
        out,
        "</ul></section><footer>Generated by oxAudit {} on {generated}</footer></main></body></html>",
        env!("CARGO_PKG_VERSION")
    );
    out
}

// ---------------------------------------------------------------------- PDF

fn generate_pdf(
    report: &FindingsReportDocument,
    warnings: &mut Vec<String>,
) -> Result<Vec<u8>, String> {
    let summary = &report.summary;
    let mut lines: Vec<PdfLine> = Vec::new();
    let mut push = |text: &str, style: PdfStyle| push_paragraphs(&mut lines, text, style);
    push(&report.metadata.title, PdfStyle::Title);
    push(&format!("Project: {}", report.project), PdfStyle::Body);
    for (label, value) in report.identity() {
        push(&format!("{label}: {value}"), PdfStyle::Body);
    }
    push(
        &format!("Generated: {}", display_time(report.generated_at_ms)),
        PdfStyle::Muted,
    );
    push("\n", PdfStyle::Body);

    push("SUMMARY", PdfStyle::Heading);
    push(&report.headline(), PdfStyle::Body);
    push(report.metadata.note.trim(), PdfStyle::Body);
    for (label, counts) in count_rows(summary) {
        let text = match counts.total() {
            0 => "none open".into(),
            _ => counts_text(counts),
        };
        push(&format!("{label}: {text}"), PdfStyle::Body);
    }
    push("\n", PdfStyle::Body);

    if !summary.fix_first.is_empty() {
        push("WHAT TO FIX FIRST", PdfStyle::Heading);
        for (index, action) in summary.fix_first.iter().enumerate() {
            push(
                &format!(
                    "{}. {} ({}{})",
                    index + 1,
                    action.title,
                    severity_label(&action.severity),
                    if action.known_exploited {
                        ", known to be exploited"
                    } else {
                        ""
                    }
                ),
                PdfStyle::Body,
            );
            push(&action.detail, PdfStyle::Muted);
        }
        if summary.more_actions > 0 {
            push(
                &format!("{} more after these.", summary.more_actions),
                PdfStyle::Muted,
            );
        }
        push("\n", PdfStyle::Body);
    }

    push("OPEN FINDINGS", PdfStyle::Heading);
    if let Some(note) = report.truncation() {
        push(&note, PdfStyle::Status);
    }
    let detailed = report.detailed();
    if detailed.is_empty() {
        push("None in the scans listed below.", PdfStyle::Body);
    }
    for (index, finding) in detailed.into_iter().enumerate() {
        push(
            &format!(
                "{}. {} - {}",
                index + 1,
                severity_label(&finding.severity).to_uppercase(),
                finding.title
            ),
            PdfStyle::Heading,
        );
        push(&finding.location, PdfStyle::Status);
        push(&rule_line(finding), PdfStyle::Muted);
        let signals = signals(finding);
        if !signals.is_empty() {
            push(&signals.join("; "), PdfStyle::Status);
        }
        push(&finding.description, PdfStyle::Body);
        if !finding.recommendation.is_empty() {
            push(&format!("Fix: {}", finding.recommendation), PdfStyle::Body);
        }
        if report.metadata.include_evidence && !finding.evidence.is_empty() {
            push(&format!("Evidence: {}", finding.evidence), PdfStyle::Muted);
        }
        push("\n", PdfStyle::Body);
    }

    let dismissed = report.dismissed();
    if !dismissed.is_empty() {
        push("DISMISSED FINDINGS", PdfStyle::Heading);
        for finding in dismissed.iter().take(DETAIL_LIMIT) {
            let (decision, reason) = dismissal_text(finding);
            push(
                &format!(
                    "{} ({}) - {}",
                    finding.title,
                    severity_label(&finding.severity),
                    finding.location
                ),
                PdfStyle::Body,
            );
            push(&format!("{decision}: {reason}"), PdfStyle::Muted);
        }
        if dismissed.len() > DETAIL_LIMIT {
            push(
                &format!("{} more are not shown.", dismissed.len() - DETAIL_LIMIT),
                PdfStyle::Muted,
            );
        }
        push("\n", PdfStyle::Body);
    }

    push("WHAT THIS RESTS ON", PdfStyle::Heading);
    for run in &summary.runs {
        push(
            &format!(
                "{}: {} open, {} dismissed. Completed {}. {}",
                kind_label(run.kind),
                run.open,
                run.dismissed,
                run_time(run),
                run.target
            ),
            PdfStyle::Body,
        );
    }
    for limit in report.limits() {
        push(&limit, PdfStyle::Status);
    }

    let replaced = substitute_unsupported(&mut lines)?;
    if replaced > 0 {
        warnings.push(format!(
            "{replaced} {} the PDF font cannot show {} written as [U+XXXX]. The HTML report keeps {}.",
            plural(replaced, "character"),
            if replaced == 1 { "is" } else { "are" },
            if replaced == 1 { "it" } else { "them" },
        ));
    }
    let mut footer = [PdfLine {
        text: format!("{} security findings", report.project),
        style: PdfStyle::Muted,
    }];
    substitute_unsupported(&mut footer)?;
    let footer: String = footer[0].text.chars().take(80).collect();
    let mut title = [PdfLine {
        text: report.metadata.title.clone(),
        style: PdfStyle::Title,
    }];
    substitute_unsupported(&mut title)?;
    render_pdf(
        &title[0].text,
        "oxAudit | Security findings",
        &footer,
        &lines,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::findings::domain::ReviewState;
    use crate::findings::project::Dismissal;

    fn finding(severity: &str, title: &str) -> ProjectFinding {
        ProjectFinding {
            id: title.into(),
            run_id: "run-1".into(),
            class: FindingClass::Code,
            standing: Standing::Open,
            severity: severity.into(),
            title: title.into(),
            rule: "py-sql".into(),
            cwe: Some("CWE-89".into()),
            component: None,
            fixed_in: vec![],
            location: "src/app.py:10".into(),
            description: "Input reaches SQL.".into(),
            recommendation: "Use parameters.".into(),
            evidence: "query(`x` + \u{1f600})".into(),
            known_exploited: false,
            public_exploit: false,
            epss: None,
            confirmed: false,
            dismissal: None,
        }
    }

    fn advisory(package: &str, severity: &str, fixed: &str) -> ProjectFinding {
        ProjectFinding {
            class: FindingClass::Component,
            rule: format!("GHSA-{package}-{fixed}"),
            cwe: None,
            component: Some(package.into()),
            fixed_in: vec![fixed.into()],
            ..finding(severity, &format!("{package}: flaw"))
        }
    }

    fn report(findings: Vec<ProjectFinding>) -> FindingsReportDocument {
        let count = |standing| {
            findings
                .iter()
                .filter(|finding| finding.standing == standing)
                .count()
        };
        let findings = ProjectFindings {
            runs: vec![ProjectRun {
                run_id: "run-1".into(),
                kind: RunKind::Source,
                target: "/work/app".into(),
                completed_at_ms: 1_700_000_000_000,
                open: count(Standing::Open),
                dismissed: count(Standing::Dismissed),
                out_of_scope: 0,
            }],
            findings,
            limits: vec![],
        };
        FindingsReportDocument {
            project: "app".into(),
            target: "/work/app".into(),
            generated_at_ms: 1_700_000_000_000,
            metadata: FindingsReportMetadata {
                title: "Security findings: app".into(),
                organization: String::new(),
                prepared_by: "Dana".into(),
                classification: String::new(),
                note: String::new(),
                include_evidence: true,
                include_dismissed: true,
            },
            summary: findings.summary(),
            findings,
        }
    }

    const FORMATS: [ComplianceReportFormat; 5] = [
        ComplianceReportFormat::Json,
        ComplianceReportFormat::Csv,
        ComplianceReportFormat::Markdown,
        ComplianceReportFormat::Html,
        ComplianceReportFormat::Pdf,
    ];

    fn text(report: &FindingsReportDocument, format: ComplianceReportFormat) -> String {
        String::from_utf8(generate(report, format).unwrap().bytes).unwrap()
    }

    #[test]
    fn one_upgrade_is_one_action_and_exploited_flaws_come_first() {
        let mut exploited = advisory("log4j 2.14.0", "medium", "2.17.1");
        exploited.known_exploited = true;
        let summary = report(vec![
            finding("critical", "SQL injection"),
            advisory("lodash 4.17.15", "high", "4.17.19"),
            advisory("lodash 4.17.15", "medium", "4.17.21"),
            exploited,
            finding("info", "A note"),
        ])
        .summary;
        let titles: Vec<_> = summary
            .fix_first
            .iter()
            .map(|action| action.title.as_str())
            .collect();
        assert_eq!(
            titles,
            [
                "Upgrade log4j 2.14.0 to 2.17.1 or later",
                "SQL injection",
                "Upgrade lodash 4.17.15 to 4.17.21 or later"
            ]
        );
        assert_eq!(summary.fix_first[2].detail, "Fixes 2 advisories.");
        assert_eq!(summary.known_exploited, 1);
    }

    #[test]
    fn an_empty_report_says_what_it_rests_on_and_never_claims_safety() {
        let empty = report(vec![]);
        for format in [
            ComplianceReportFormat::Markdown,
            ComplianceReportFormat::Html,
        ] {
            let text = text(&empty, format);
            assert!(text.contains("have no open findings"), "{text}");
            assert!(text.contains("is not proof that the project is secure"));
            assert!(
                text.contains("no completed scan is saved: dependencies, binaries, container images, Git history."),
                "{text}"
            );
        }
    }

    #[test]
    fn untrusted_titles_cannot_inject_markup_or_formulas() {
        let hostile = report(vec![finding(
            "high",
            "<script>alert(1)</script> [x](https://evil.example) | =HYPERLINK()",
        )]);
        let page = text(&hostile, ComplianceReportFormat::Html);
        assert!(!page.contains("<script>"), "{page}");
        let markdown = text(&hostile, ComplianceReportFormat::Markdown);
        assert!(!markdown.contains("<script>"));
        assert!(!markdown.contains("[x](https"), "{markdown}");
        // A backtick in quoted code must not end the code span.
        assert!(markdown.contains("`` query(`x`"), "{markdown}");
        let formula = report(vec![finding("high", "=1+1")]);
        assert!(text(&formula, ComplianceReportFormat::Csv).contains("\"'=1+1\""));
    }

    #[test]
    fn a_character_the_pdf_font_lacks_is_marked_rather_than_refused() {
        let generated = generate(
            &report(vec![finding("high", "SQL injection")]),
            ComplianceReportFormat::Pdf,
        )
        .unwrap();
        assert!(generated.bytes.starts_with(b"%PDF"));
        assert!(
            generated.warnings[0].starts_with("1 character the PDF font cannot show is written"),
            "{:?}",
            generated.warnings
        );
    }

    #[test]
    fn dismissed_findings_keep_their_reason_or_are_counted_when_left_out() {
        let mut dismissed = finding("high", "Old endpoint");
        dismissed.standing = Standing::Dismissed;
        dismissed.dismissal = Some(Dismissal {
            state: ReviewState::AcceptedRisk,
            reason: "Retired next month".into(),
            expires_at: Some("2027-01-31".into()),
        });
        let mut document = report(vec![dismissed]);
        for format in FORMATS.into_iter().take(4) {
            assert!(text(&document, format).contains("Retired next month"));
        }
        document.metadata.include_dismissed = false;
        document.metadata.include_evidence = false;
        for format in FORMATS.into_iter().take(4) {
            assert!(!text(&document, format).contains("Retired next month"));
        }
        assert!(text(&document, ComplianceReportFormat::Html)
            .contains("1 dismissed finding was left out of this report."));
    }

    #[test]
    fn readable_formats_say_when_they_stop_and_data_formats_never_do() {
        let many = report(
            (0..DETAIL_LIMIT + 1)
                .map(|index| finding("low", &format!("Finding {index}")))
                .collect(),
        );
        let html = generate(&many, ComplianceReportFormat::Html).unwrap();
        assert_eq!(html.warnings.len(), 1);
        assert!(String::from_utf8(html.bytes)
            .unwrap()
            .contains("The 500 most severe of 501 open findings"));
        let csv = generate(&many, ComplianceReportFormat::Csv).unwrap();
        assert!(csv.warnings.is_empty());
        assert_eq!(String::from_utf8(csv.bytes).unwrap().lines().count(), 502);
    }
}
