//! Presentation- and storage-independent compliance readiness profiles.
//!
//! The engine reports evidence coverage, never legal compliance or certification.

use std::collections::BTreeSet;

use oxaudit_domain::{RunKind, Severity};
use serde::{Deserialize, Serialize};
use thiserror::Error;

const BUILTIN_PROFILES: &str = include_str!("../profiles/builtin.json");

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ComplianceError {
    #[error("the built-in compliance profile bundle is invalid")]
    InvalidBundle,
    #[error("unknown compliance profile: {0}")]
    UnknownProfile(String),
    #[error("invalid compliance profile: {0}")]
    InvalidProfile(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceProfile {
    pub schema_version: u32,
    pub id: String,
    pub name: String,
    pub version: String,
    pub domain: String,
    pub jurisdiction: String,
    pub source_label: String,
    pub source_url: String,
    pub copyright_notice: String,
    pub disclaimer: String,
    pub controls: Vec<ComplianceControl>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceControl {
    pub id: String,
    pub reference: String,
    pub title: String,
    pub objective: String,
    pub assurance: AssuranceKind,
    pub check: CheckSpec,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AssuranceKind {
    AutomatedEvidence,
    HumanAttestation,
    Mixed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CheckSpec {
    #[serde(default)]
    pub file_groups: Vec<Vec<String>>,
    #[serde(default)]
    pub run_kinds: Vec<RunKind>,
    #[serde(default)]
    pub manual: bool,
    /// Open findings that count against this control.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<FindingCheck>,
}

/// Which open findings contradict a control. A completed scan shows that
/// somebody looked; what it found decides whether the control holds.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FindingCheck {
    /// Every finding of these classes counts.
    #[serde(default)]
    pub classes: Vec<FindingClass>,
    /// Code findings with one of these weaknesses count.
    #[serde(default)]
    pub cwes: Vec<String>,
}

impl FindingCheck {
    fn selects(&self, finding: &FindingEvidence) -> bool {
        self.classes.contains(&finding.class)
            || (finding.class == FindingClass::Code
                && finding
                    .cwe
                    .as_ref()
                    .is_some_and(|cwe| self.cwes.contains(cwe)))
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum FindingClass {
    Code,
    Secret,
    Component,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceSnapshot {
    pub root_label: String,
    pub files: Vec<EvidenceFile>,
    pub completed_runs: Vec<RunEvidence>,
    /// Findings from the latest completed run of each family, open and
    /// dismissed. Matches in tests, fixtures and vendored code are left out.
    #[serde(default)]
    pub findings: Vec<FindingEvidence>,
    pub collection_limits: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FindingEvidence {
    pub class: FindingClass,
    /// `None` when the source did not rate it.
    pub severity: Option<Severity>,
    pub cwe: Option<String>,
    pub title: String,
    pub location: String,
    /// Dismissed by a recorded review or project policy.
    pub dismissed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceFile {
    pub relative_path: String,
    pub size_bytes: u64,
    pub content_sha256: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RunEvidence {
    pub run_id: String,
    pub kind: RunKind,
    pub target_label: String,
    pub completed_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentMetadata {
    pub title: String,
    pub organization: String,
    pub assessor: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ComplianceAssessment {
    pub schema_version: u32,
    pub id: String,
    pub profile_id: String,
    pub profile_name: String,
    pub profile_version: String,
    pub domain: String,
    pub source_label: String,
    pub source_url: String,
    pub disclaimer: String,
    pub metadata: AssessmentMetadata,
    pub target_label: String,
    pub created_at_ms: u64,
    pub controls: Vec<ControlAssessment>,
    pub summary: AssessmentSummary,
    pub collection_limits: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ControlAssessment {
    pub control_id: String,
    pub reference: String,
    pub title: String,
    pub objective: String,
    pub assurance: AssuranceKind,
    pub automated_status: ReadinessStatus,
    pub rationale: String,
    pub evidence: Vec<EvidenceReference>,
    /// Findings counted against this control. `None` when the control does
    /// not read findings, and in assessments saved before it could.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<ControlFindings>,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ControlFindings {
    pub critical: usize,
    pub high: usize,
    /// Medium, and anything the source left unrated.
    pub medium: usize,
    pub low: usize,
    pub dismissed: usize,
}

impl ControlFindings {
    pub fn open(&self) -> usize {
        self.critical + self.high + self.medium + self.low
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum ReadinessStatus {
    Supported,
    Partial,
    Gap,
    ManualReview,
    NotApplicable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceReference {
    pub kind: String,
    pub label: String,
    pub locator: String,
    pub content_sha256: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct AssessmentSummary {
    pub total: usize,
    pub supported: usize,
    pub partial: usize,
    pub gap: usize,
    pub manual_review: usize,
    pub not_applicable: usize,
    pub evidence_coverage_percent: u8,
}

pub fn builtin_profiles() -> Result<Vec<ComplianceProfile>, ComplianceError> {
    let profiles: Vec<ComplianceProfile> =
        serde_json::from_str(BUILTIN_PROFILES).map_err(|_| ComplianceError::InvalidBundle)?;
    validate_profiles(&profiles)?;
    Ok(profiles)
}

pub fn builtin_profile(id: &str) -> Result<ComplianceProfile, ComplianceError> {
    builtin_profiles()?
        .into_iter()
        .find(|profile| profile.id == id)
        .ok_or_else(|| ComplianceError::UnknownProfile(id.to_owned()))
}

pub fn assess(
    profile: &ComplianceProfile,
    evidence: &EvidenceSnapshot,
    metadata: AssessmentMetadata,
    assessment_id: String,
    created_at_ms: u64,
) -> Result<ComplianceAssessment, ComplianceError> {
    validate_profile(profile)?;
    let controls = profile
        .controls
        .iter()
        .map(|control| evaluate_control(control, evidence))
        .collect::<Vec<_>>();
    let summary = summarize(&controls);
    let mut collection_limits = evidence.collection_limits.clone();
    // A framework covers only its own subject. Say what it leaves out, so a
    // reader does not take its controls for the whole picture.
    let uncovered = evidence
        .findings
        .iter()
        .filter(|finding| !finding.dismissed && finding.severity != Some(Severity::Info))
        .filter(|finding| {
            !profile.controls.iter().any(|control| {
                control
                    .check
                    .findings
                    .as_ref()
                    .is_some_and(|check| check.selects(finding))
            })
        })
        .count();
    if uncovered > 0 {
        collection_limits.push(format!(
            "{uncovered} open finding(s) in this project match no control of this profile, so they are not reflected above. The security findings report lists every open finding."
        ));
    }
    Ok(ComplianceAssessment {
        schema_version: 1,
        id: assessment_id,
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        profile_version: profile.version.clone(),
        domain: profile.domain.clone(),
        source_label: profile.source_label.clone(),
        source_url: profile.source_url.clone(),
        disclaimer: profile.disclaimer.clone(),
        metadata,
        target_label: evidence.root_label.clone(),
        created_at_ms,
        controls,
        summary,
        collection_limits,
    })
}

/// Evidence of this kind speaks against a control; every other kind for it.
pub const OPEN_FINDING_KIND: &str = "open finding";

impl EvidenceReference {
    pub fn is_open_finding(&self) -> bool {
        self.kind == OPEN_FINDING_KIND
    }
}

impl ControlAssessment {
    /// How many files and runs support the control, leaving out the findings
    /// that contradict it.
    pub fn supporting_evidence(&self) -> usize {
        self.evidence
            .iter()
            .filter(|item| !item.is_open_finding())
            .count()
    }

    pub fn open_findings(&self) -> usize {
        self.findings.map_or(0, |findings| findings.open())
    }
}

/// Smaller files cannot hold the evidence their name promises: an empty
/// `incident-response.md` is a placeholder, not a procedure.
pub const MIN_EVIDENCE_FILE_BYTES: u64 = 64;
const MAX_REFERENCES_PER_GROUP: usize = 5;

fn evaluate_control(control: &ComplianceControl, snapshot: &EvidenceSnapshot) -> ControlAssessment {
    if control.check.manual
        && control.check.file_groups.is_empty()
        && control.check.run_kinds.is_empty()
    {
        return control_result(
            control,
            ReadinessStatus::ManualReview,
            "A qualified reviewer must record this decision.",
            Vec::new(),
            None,
        );
    }

    let mut evidence = Vec::new();
    let mut matched_units = 0usize;
    let mut required_units = control.check.file_groups.len();
    let mut placeholders = 0usize;
    for group in &control.check.file_groups {
        let (matches, too_small): (Vec<_>, Vec<_>) = snapshot
            .files
            .iter()
            .filter(|file| {
                group
                    .iter()
                    .any(|pattern| supports_pattern(pattern, &file.relative_path))
            })
            .partition(|file| file.size_bytes >= MIN_EVIDENCE_FILE_BYTES);
        placeholders += too_small.len();
        if !matches.is_empty() {
            matched_units += 1;
        }
        for file in matches.into_iter().take(MAX_REFERENCES_PER_GROUP) {
            evidence.push(EvidenceReference {
                kind: "file".into(),
                label: file.relative_path.clone(),
                locator: file.relative_path.clone(),
                content_sha256: file.content_sha256.clone(),
            });
        }
    }
    let mut missing_runs = Vec::new();
    let mut run_matched = false;
    if !control.check.run_kinds.is_empty() {
        required_units += 1;
        let runs = snapshot
            .completed_runs
            .iter()
            .filter(|run| control.check.run_kinds.contains(&run.kind))
            .collect::<Vec<_>>();
        if !runs.is_empty() {
            matched_units += 1;
            run_matched = true;
            missing_runs = control
                .check
                .run_kinds
                .iter()
                .filter(|kind| !runs.iter().any(|run| run.kind == **kind))
                .map(|kind| format!("{kind:?}").to_lowercase())
                .collect();
        }
        for run in runs.into_iter().take(MAX_REFERENCES_PER_GROUP) {
            evidence.push(EvidenceReference {
                kind: "run".into(),
                label: format!("{:?} scan", run.kind),
                locator: run.run_id.clone(),
                content_sha256: None,
            });
        }
    }
    evidence.sort_by(|left, right| left.locator.cmp(&right.locator));
    evidence.dedup_by(|left, right| left.kind == right.kind && left.locator == right.locator);

    let (mut status, mut rationale) = if required_units == 0 {
        (
            ReadinessStatus::ManualReview,
            "No automated evidence rule is defined; reviewer judgment is required.".into(),
        )
    } else if matched_units == required_units {
        let note = if control.check.manual {
            " Evidence is present, but final human review is still required."
        } else {
            ""
        };
        (
            ReadinessStatus::Supported,
            format!("Evidence matched all {required_units} expected evidence group(s).{note}"),
        )
    } else if matched_units > 0 {
        (
            ReadinessStatus::Partial,
            format!(
                "Evidence matched {matched_units} of {required_units} expected evidence group(s)."
            ),
        )
    } else {
        (
            ReadinessStatus::Gap,
            format!("No evidence matched the {required_units} expected evidence group(s)."),
        )
    };
    if evidence.iter().any(|item| item.kind == "file") {
        rationale.push_str(" Files are matched by name; their contents were not read.");
    }
    if placeholders > 0 {
        rationale.push_str(&format!(
            " {placeholders} matching file(s) under {MIN_EVIDENCE_FILE_BYTES} bytes were not counted."
        ));
    }
    if !missing_runs.is_empty() {
        rationale.push_str(&format!(
            " No completed {} scan is recorded for this project.",
            missing_runs.join(" or ")
        ));
    }

    let mut findings = None;
    if let Some(check) = control.check.findings.as_ref().filter(|_| run_matched) {
        let (counts, references) = matching_findings(check, &snapshot.findings);
        if counts.critical + counts.high > 0 {
            status = ReadinessStatus::Gap;
        } else if counts.open() > 0 && status == ReadinessStatus::Supported {
            status = ReadinessStatus::Partial;
        }
        if counts.open() > 0 {
            rationale = format!(
                "{} open finding(s) count against this control: {} critical, {} high, {} medium or unrated, {} low. {rationale}",
                counts.open(),
                counts.critical,
                counts.high,
                counts.medium,
                counts.low
            );
        }
        if counts.dismissed > 0 {
            rationale.push_str(&format!(
                " {} matching finding(s) were dismissed by a recorded decision.",
                counts.dismissed
            ));
        }
        evidence.splice(0..0, references);
        findings = Some(counts);
    }
    control_result(control, status, &rationale, evidence, findings)
}

/// Count what `check` selects and name the worst of it. Informational
/// findings are notes, not defects, so they never count.
fn matching_findings(
    check: &FindingCheck,
    findings: &[FindingEvidence],
) -> (ControlFindings, Vec<EvidenceReference>) {
    let mut counts = ControlFindings::default();
    let mut open = Vec::new();
    for finding in findings {
        if !check.selects(finding) || finding.severity == Some(Severity::Info) {
            continue;
        }
        if finding.dismissed {
            counts.dismissed += 1;
            continue;
        }
        match finding.severity {
            Some(Severity::Critical) => counts.critical += 1,
            Some(Severity::High) => counts.high += 1,
            Some(Severity::Low) => counts.low += 1,
            _ => counts.medium += 1,
        }
        open.push(finding);
    }
    open.sort_by(|left, right| {
        right
            .severity
            .unwrap_or(Severity::Medium)
            .cmp(&left.severity.unwrap_or(Severity::Medium))
            .then_with(|| left.location.cmp(&right.location))
            .then_with(|| left.title.cmp(&right.title))
    });
    let references = open
        .into_iter()
        .take(MAX_REFERENCES_PER_GROUP)
        .map(|finding| EvidenceReference {
            kind: OPEN_FINDING_KIND.into(),
            label: finding.title.clone(),
            locator: format!("{} - {}", finding.title, finding.location),
            content_sha256: None,
        })
        .collect();
    (counts, references)
}

fn control_result(
    control: &ComplianceControl,
    status: ReadinessStatus,
    rationale: &str,
    evidence: Vec<EvidenceReference>,
    findings: Option<ControlFindings>,
) -> ControlAssessment {
    ControlAssessment {
        control_id: control.id.clone(),
        reference: control.reference.clone(),
        title: control.title.clone(),
        objective: control.objective.clone(),
        assurance: control.assurance,
        automated_status: status,
        rationale: rationale.into(),
        evidence,
        findings,
    }
}

fn summarize(controls: &[ControlAssessment]) -> AssessmentSummary {
    let mut summary = AssessmentSummary {
        total: controls.len(),
        ..AssessmentSummary::default()
    };
    for control in controls {
        match control.automated_status {
            ReadinessStatus::Supported => summary.supported += 1,
            ReadinessStatus::Partial => summary.partial += 1,
            ReadinessStatus::Gap => summary.gap += 1,
            ReadinessStatus::ManualReview => summary.manual_review += 1,
            ReadinessStatus::NotApplicable => summary.not_applicable += 1,
        }
    }
    let assessable = summary
        .total
        .saturating_sub(summary.manual_review + summary.not_applicable);
    summary.evidence_coverage_percent = ((summary.supported * 100) + (summary.partial * 50))
        .checked_div(assessable)
        .unwrap_or_default()
        .min(100) as u8;
    summary
}

fn validate_profiles(profiles: &[ComplianceProfile]) -> Result<(), ComplianceError> {
    if profiles.is_empty() || profiles.len() > 32 {
        return Err(ComplianceError::InvalidBundle);
    }
    let mut ids = BTreeSet::new();
    for profile in profiles {
        validate_profile(profile)?;
        if !ids.insert(profile.id.as_str()) {
            return Err(ComplianceError::InvalidProfile(
                "duplicate profile id".into(),
            ));
        }
    }
    Ok(())
}

fn validate_profile(profile: &ComplianceProfile) -> Result<(), ComplianceError> {
    if profile.schema_version != 1 || profile.id.is_empty() || profile.name.is_empty() {
        return Err(ComplianceError::InvalidProfile(profile.id.clone()));
    }
    if !profile.source_url.starts_with("https://")
        || profile.disclaimer.len() < 40
        || profile.controls.is_empty()
        || profile.controls.len() > 100
    {
        return Err(ComplianceError::InvalidProfile(profile.id.clone()));
    }
    let mut ids = BTreeSet::new();
    for control in &profile.controls {
        if control.id.is_empty()
            || control.title.is_empty()
            || control.objective.is_empty()
            || !ids.insert(control.id.as_str())
        {
            return Err(ComplianceError::InvalidProfile(profile.id.clone()));
        }
        if control.check.file_groups.len() > 12
            || control
                .check
                .file_groups
                .iter()
                .flatten()
                .any(|pattern| pattern.len() > 160 || pattern.contains(".."))
        {
            return Err(ComplianceError::InvalidProfile(profile.id.clone()));
        }
        // A finding check reads what a scan found, so it needs a scan; and a
        // check that selects nothing would silently never fire.
        if control.check.findings.as_ref().is_some_and(|check| {
            control.check.run_kinds.is_empty()
                || (check.classes.is_empty() && check.cwes.is_empty())
                || check.cwes.iter().any(|cwe| {
                    cwe.strip_prefix("CWE-").is_none_or(|number| {
                        number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit())
                    })
                })
        }) {
            return Err(ComplianceError::InvalidProfile(profile.id.clone()));
        }
    }
    Ok(())
}

/// Directories whose files are inputs to tests, format definitions, or somebody
/// else's work.
const NOT_PROJECT_EVIDENCE: [&str; 13] = [
    "fixtures",
    "fixture",
    "testdata",
    "corpus",
    "seeds",
    "vendor",
    "third_party",
    "thirdparty",
    "node_modules",
    "site-packages",
    "bower_components",
    "schema",
    "schemas",
];

/// Hidden directories that hold project process. Every other one belongs to an
/// editor, an assistant or a cache.
const PROCESS_DIRECTORIES: [&str; 6] = [
    ".github",
    ".gitlab",
    ".circleci",
    ".azuredevops",
    ".oxaudit",
    ".well-known",
];

const SOURCE_EXTENSIONS: [&str; 26] = [
    "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "java", "kt", "go", "rb", "php", "cs", "c",
    "h", "cc", "cpp", "hpp", "swift", "m", "scala", "dart", "lua", "css", "vue",
];

/// Does this file support a control that asks for `pattern`?
///
/// A name is weak evidence, so the obvious accidents are refused: a source file
/// called `provenance.rs` is not a provenance record, a test fixture is not a
/// policy, and `.log` is a file type, not a logging policy. Source files and
/// test directories count only where the control asks for tests.
fn supports_pattern(pattern: &str, path: &str) -> bool {
    let path = path.replace('\\', "/");
    let lower = path.to_ascii_lowercase();
    let (directories, name) = lower.rsplit_once('/').unwrap_or(("", &lower));
    let asks_for_tests = pattern.contains("test") || pattern.contains("fuzz");
    for directory in directories.split('/') {
        if NOT_PROJECT_EVIDENCE.contains(&directory)
            || (directory.starts_with('.') && !PROCESS_DIRECTORIES.contains(&directory))
            || (!asks_for_tests && matches!(directory, "test" | "tests" | "__tests__"))
        {
            return false;
        }
    }
    if name.starts_with("license") || name == ".ds_store" {
        return false;
    }
    let extension = name.rsplit_once('.').map(|(_, extension)| extension);
    if !asks_for_tests && extension.is_some_and(|ext| SOURCE_EXTENSIONS.contains(&ext)) {
        return false;
    }
    let matched = match extension {
        Some("log") => &path[..path.len() - ".log".len()],
        _ => path.as_str(),
    };
    wildcard_match(pattern, matched)
}

/// Match `*`-separated words in order, ignoring case. Each word has to start a
/// word in the path, so `*pen*test*` finds `pen-test` and `PenTest` but not
/// `dependency/latest`. A word may also directly follow the one before it, as
/// in `threatmodel.md`.
fn wildcard_match(pattern: &str, path: &str) -> bool {
    let pattern = pattern.to_ascii_lowercase();
    let original = path.replace('\\', "/");
    // ASCII lowercasing keeps every byte offset.
    let path = original.to_ascii_lowercase();
    let parts = pattern.split('*').collect::<Vec<_>>();
    if parts.len() == 1 {
        return path == pattern || path.ends_with(&format!("/{pattern}"));
    }
    let starts_word = |at: usize| {
        let previous = original[..at].chars().next_back();
        let first = original[at..].chars().next();
        previous.is_none_or(|previous| !previous.is_alphabetic())
            || first.is_some_and(|first| !first.is_alphabetic())
            || (previous.is_some_and(char::is_lowercase) && first.is_some_and(char::is_uppercase))
    };
    let mut cursor = 0usize;
    let mut matched_any = false;
    for (index, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        let Some(found) = path[cursor..]
            .match_indices(part)
            .map(|(at, _)| cursor + at)
            .find(|at| (matched_any && *at == cursor) || starts_word(*at))
        else {
            return false;
        };
        if index == 0 && !pattern.starts_with('*') && found != 0 {
            return false;
        }
        cursor = found + part.len();
        matched_any = true;
    }
    pattern.ends_with('*') || parts.last().is_some_and(|last| path.ends_with(last))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtins_are_valid_and_reference_official_sources() {
        let profiles = builtin_profiles().unwrap();
        assert_eq!(profiles.len(), 14);
        assert!(profiles
            .iter()
            .all(|profile| profile.source_url.starts_with("https://")));
        assert!(profiles
            .iter()
            .all(|profile| profile.disclaimer.contains("not")));
    }

    #[test]
    fn assessment_distinguishes_evidence_from_attestation() {
        let profile = builtin_profile("gdpr").unwrap();
        let snapshot = EvidenceSnapshot {
            root_label: "/project".into(),
            files: vec![EvidenceFile {
                relative_path: "docs/privacy/data-inventory.md".into(),
                size_bytes: 900,
                content_sha256: Some("abc".into()),
            }],
            completed_runs: vec![],
            findings: vec![],
            collection_limits: vec![],
        };
        let result = assess(
            &profile,
            &snapshot,
            AssessmentMetadata {
                title: "Readiness".into(),
                organization: "Acme".into(),
                assessor: "Sam".into(),
                scope: "Product".into(),
            },
            "assessment-1".into(),
            1,
        )
        .unwrap();
        assert!(result.summary.partial + result.summary.supported > 0);
        assert!(result.summary.manual_review > 0);
        assert_eq!(
            result.controls[0].evidence[0].content_sha256.as_deref(),
            Some("abc")
        );
    }

    #[test]
    fn wildcard_matching_is_case_insensitive_and_bounded() {
        assert!(wildcard_match(
            "*privacy*inventory*",
            "Docs/Privacy/data-inventory.md"
        ));
        assert!(!wildcard_match("*hara*", "docs/privacy.md"));
    }

    #[test]
    fn a_word_has_to_start_a_word_in_the_path() {
        for path in ["docs/pen-test-2026.pdf", "docs/PenTest.pdf", "pentest.md"] {
            assert!(wildcard_match("*pen*test*", path), "{path}");
        }
        assert!(wildcard_match("*threat*model*", "docs/threatmodel.md"));
        assert!(wildcard_match("*key*management*", "docs/Schlüssel/key-management.md"));
        assert!(!wildcard_match("*pen*test*", "dependency-refresh/rust/tests.txt"));
        assert!(!wildcard_match("*soa*", "docs/personas.md"));
    }

    #[test]
    fn code_fixtures_and_logs_are_not_documents() {
        assert!(supports_pattern("*provenance*", "release/provenance.json"));
        for (pattern, path) in [
            ("*provenance*", "src/provenance.rs"),
            ("*sbom*", "tests/data/sbom.json"),
            ("*spdx*", "fuzz/seeds/import/spdx.json"),
            ("*security*log*", "ci/security-failure.log"),
            ("*security*review*", ".assistant/security-review.md"),
            ("*service*account*", "docs/fixtures/service-account.yaml"),
            ("*cyclonedx*", "src/schemas/cyclonedx-1.6.json"),
            ("*spdx*", "docs/LICENSE-spdx"),
        ] {
            assert!(!supports_pattern(pattern, path), "{pattern} {path}");
        }
        // A control that asks for tests is answered by test code.
        assert!(supports_pattern("*authorization*test*", "tests/authorization_test.py"));
        assert!(supports_pattern("*codeowners*", ".github/CODEOWNERS"));
        assert!(supports_pattern("*.github/workflows/*", ".github/workflows/ci.yml"));
        assert!(supports_pattern("*audit*log*", "docs/audit-log.csv"));
    }

    fn injection_snapshot(findings: Vec<FindingEvidence>) -> EvidenceSnapshot {
        EvidenceSnapshot {
            root_label: "/project".into(),
            files: vec![EvidenceFile {
                relative_path: "docs/input-validation.md".into(),
                size_bytes: 900,
                content_sha256: None,
            }],
            completed_runs: vec![RunEvidence {
                run_id: "run-1".into(),
                kind: RunKind::Source,
                target_label: "/project".into(),
                completed_at_ms: 1,
            }],
            findings,
            collection_limits: vec![],
        }
    }

    fn finding(cwe: &str, severity: Severity) -> FindingEvidence {
        FindingEvidence {
            class: FindingClass::Code,
            severity: Some(severity),
            cwe: Some(cwe.into()),
            title: "SQL with f-string".into(),
            location: "src/app.py:10".into(),
            dismissed: false,
        }
    }

    fn injection_control(snapshot: &EvidenceSnapshot) -> ControlAssessment {
        let profile = builtin_profile("owasp-top-10-2021").unwrap();
        let control = profile
            .controls
            .iter()
            .find(|control| control.id == "owasp-a03")
            .unwrap();
        evaluate_control(control, snapshot)
    }

    #[test]
    fn a_control_is_not_supported_while_high_findings_contradict_it() {
        let clean = injection_control(&injection_snapshot(vec![]));
        assert_eq!(clean.automated_status, ReadinessStatus::Supported);
        assert_eq!(clean.findings, Some(ControlFindings::default()));

        let result = injection_control(&injection_snapshot(vec![
            finding("CWE-89", Severity::High),
            // Weaknesses of other categories do not count here.
            finding("CWE-918", Severity::Critical),
        ]));
        assert_eq!(result.automated_status, ReadinessStatus::Gap);
        assert_eq!(result.findings.unwrap().high, 1);
        assert_eq!(result.findings.unwrap().critical, 0);
        assert!(
            result.rationale.starts_with("1 open finding(s)"),
            "{}",
            result.rationale
        );
        assert_eq!(result.evidence[0].kind, "open finding");
        assert!(result.evidence[0].locator.contains("src/app.py:10"));
    }

    #[test]
    fn lesser_unrated_informational_and_dismissed_findings_weigh_less() {
        let medium =
            injection_control(&injection_snapshot(vec![finding("CWE-79", Severity::Medium)]));
        assert_eq!(medium.automated_status, ReadinessStatus::Partial);

        let mut unrated = finding("CWE-79", Severity::Medium);
        unrated.severity = None;
        let unrated = injection_control(&injection_snapshot(vec![unrated]));
        assert_eq!(unrated.automated_status, ReadinessStatus::Partial);

        let info = injection_control(&injection_snapshot(vec![finding("CWE-79", Severity::Info)]));
        assert_eq!(info.automated_status, ReadinessStatus::Supported);

        let mut dismissed = finding("CWE-89", Severity::Critical);
        dismissed.dismissed = true;
        let dismissed = injection_control(&injection_snapshot(vec![dismissed]));
        assert_eq!(dismissed.automated_status, ReadinessStatus::Supported);
        assert!(
            dismissed.rationale.contains("1 matching finding(s) were dismissed"),
            "{}",
            dismissed.rationale
        );
    }

    #[test]
    fn a_placeholder_file_is_not_evidence() {
        let mut snapshot = injection_snapshot(vec![]);
        snapshot.files[0].size_bytes = 2;
        let result = injection_control(&snapshot);
        assert_eq!(result.automated_status, ReadinessStatus::Partial);
        assert!(result.rationale.contains("under 64 bytes"), "{}", result.rationale);
    }

    #[test]
    fn an_assessment_saved_before_findings_counted_still_loads() {
        let mut value =
            serde_json::to_value(injection_control(&injection_snapshot(vec![]))).unwrap();
        value.as_object_mut().unwrap().remove("findings");
        let loaded: ControlAssessment = serde_json::from_value(value).unwrap();
        assert_eq!(loaded.findings, None);
    }

    /// A scan is evidence for a control only together with what it found.
    /// The exceptions use the scan as an inventory or as proof of a process.
    #[test]
    fn every_control_backed_by_a_scan_reads_its_findings() {
        for profile in builtin_profiles().unwrap() {
            for control in profile.controls {
                let exempt = [
                    "r156-inventory",
                    "soc-cc8",
                    "cra-sbom",
                    "pci-software-inventory",
                ]
                .contains(&control.id.as_str());
                assert_eq!(
                    control.check.findings.is_none(),
                    control.check.run_kinds.is_empty() || exempt,
                    "{}",
                    control.id
                );
            }
        }
    }

    #[test]
    fn open_findings_no_control_covers_are_stated() {
        let profile = builtin_profile("owasp-top-10-2025").unwrap();
        let assessed = |findings| {
            assess(
                &profile,
                &injection_snapshot(findings),
                AssessmentMetadata {
                    title: "t".into(),
                    organization: "o".into(),
                    assessor: "a".into(),
                    scope: "s".into(),
                },
                "id".into(),
                1,
            )
            .unwrap()
        };
        // OWASP maps CWE-89 to injection and has no category for CWE-120.
        assert!(assessed(vec![finding("CWE-89", Severity::High)])
            .collection_limits
            .is_empty());
        let limits = assessed(vec![finding("CWE-120", Severity::High)]).collection_limits;
        assert!(limits[0].starts_with("1 open finding(s)"), "{limits:?}");
    }

    /// The 2025 list moved SSRF into access control and widened components
    /// into the supply chain.
    #[test]
    fn owasp_2025_places_findings_in_its_own_categories() {
        let profile = builtin_profile("owasp-top-10-2025").unwrap();
        let category = |finding: FindingEvidence| {
            profile
                .controls
                .iter()
                .filter(|control| {
                    control
                        .check
                        .findings
                        .as_ref()
                        .is_some_and(|check| check.selects(&finding))
                })
                .map(|control| control.reference.as_str())
                .collect::<Vec<_>>()
        };
        for (cwe, expected) in [
            ("CWE-918", "A01:2025"),
            ("CWE-611", "A02:2025"),
            ("CWE-327", "A04:2025"),
            ("CWE-78", "A05:2025"),
            ("CWE-295", "A07:2025"),
            ("CWE-502", "A08:2025"),
        ] {
            assert_eq!(category(finding(cwe, Severity::High)), [expected], "{cwe}");
        }
        let mut advisory = finding("CWE-89", Severity::High);
        advisory.class = FindingClass::Component;
        advisory.cwe = None;
        assert_eq!(category(advisory), ["A03:2025"]);
    }
}
