//! What is currently known about one project, across scan families.
//!
//! Compliance, the findings report and the portfolio all need the same
//! answer: which findings are open in this directory, which were dismissed
//! and why, and which scans that rests on. They read it here, so they cannot
//! disagree.
//!
//! Only the latest completed run of each family counts: an older run
//! describes code that has since changed. A family with no completed run is
//! absent from `runs`. That means it was not evaluated, never that it is
//! clean.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use oxaudit_domain::RunKind;
use serde::{Deserialize, Serialize};

use super::advisory_policy::AdvisoryReview;
use super::domain::ReviewState;
use super::error::CommandError;
use super::repository::{is_open_finding, FindingsRepository};

/// The scan families a project's findings are read from.
pub const FAMILIES: [RunKind; 5] = [
    RunKind::Source,
    RunKind::Dependencies,
    RunKind::Binary,
    RunKind::Image,
    RunKind::History,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FindingClass {
    /// A dangerous pattern in the project's own code or configuration.
    Code,
    /// A credential in the working tree or in Git history.
    Secret,
    /// A published advisory against a component the project ships.
    Component,
}

/// Where a finding stands. `OutOfScope` is an undecided match in tests,
/// fixtures, documentation or vendored code, which no view counts as open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Standing {
    Open,
    Dismissed,
    OutOfScope,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Dismissal {
    pub state: ReviewState,
    pub reason: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectFinding {
    pub id: String,
    pub run_id: String,
    pub class: FindingClass,
    pub standing: Standing,
    /// `critical`, `high`, `medium`, `low`, `info`, or `unknown` when the
    /// source rated it at nothing.
    pub severity: String,
    pub title: String,
    /// Rule id, or the advisory id for a component.
    pub rule: String,
    pub cwe: Option<String>,
    /// `package version`, for a component only.
    pub component: Option<String>,
    /// Versions the advisory lists as fixed, as it wrote them.
    pub fixed_in: Vec<String>,
    /// `path:line` for code, `package version (lockfile)` for a component.
    pub location: String,
    pub description: String,
    pub recommendation: String,
    /// The matched text as stored, with credentials already redacted.
    pub evidence: String,
    pub known_exploited: bool,
    pub public_exploit: bool,
    pub epss: Option<f64>,
    pub confirmed: bool,
    pub dismissal: Option<Dismissal>,
}

impl ProjectFinding {
    pub fn is_open(&self) -> bool {
        self.standing == Standing::Open
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectRun {
    pub run_id: String,
    pub kind: RunKind,
    pub target: String,
    pub completed_at_ms: u64,
    pub open: usize,
    pub dismissed: usize,
    /// Findings in tests, fixtures, documentation or vendored code.
    pub out_of_scope: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectFindings {
    pub runs: Vec<ProjectRun>,
    /// Worst first: severity, then known exploitation, then location.
    pub findings: Vec<ProjectFinding>,
    /// What could not be read, so a reader knows the answer is partial.
    pub limits: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub unknown: usize,
}

impl OpenCounts {
    pub fn add(&mut self, severity: &str) {
        match severity {
            "critical" => self.critical += 1,
            "high" => self.high += 1,
            "medium" => self.medium += 1,
            "low" => self.low += 1,
            "info" => self.info += 1,
            _ => self.unknown += 1,
        }
    }

    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.info + self.unknown
    }
}

impl ProjectFindings {
    pub fn open(&self) -> impl Iterator<Item = &ProjectFinding> {
        self.findings.iter().filter(|finding| finding.is_open())
    }

    pub fn evaluated(&self, kind: RunKind) -> bool {
        self.runs.iter().any(|run| run.kind == kind)
    }
}

/// One thing to do, covering every finding it settles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FixAction {
    pub title: String,
    /// Where, and which versions or change would settle it.
    pub detail: String,
    pub class: FindingClass,
    /// The worst severity among the findings it covers.
    pub severity: String,
    pub findings: usize,
    pub known_exploited: bool,
    pub public_exploit: bool,
}

/// The short answer to "how is this project doing, and what comes first?".
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectSummary {
    pub open: OpenCounts,
    pub open_code: OpenCounts,
    pub open_secrets: OpenCounts,
    pub open_components: OpenCounts,
    /// Open advisories in CISA's Known Exploited Vulnerabilities catalogue.
    pub known_exploited: usize,
    pub dismissed: usize,
    pub out_of_scope: usize,
    pub fix_first: Vec<FixAction>,
    /// Actions beyond the ones listed.
    pub more_actions: usize,
    pub runs: Vec<ProjectRun>,
    /// Families with no completed scan: unknown, not clean.
    pub not_evaluated: Vec<RunKind>,
    pub limits: Vec<String>,
}

const FIX_FIRST: usize = 10;

impl ProjectFindings {
    pub fn summary(&self) -> ProjectSummary {
        let mut summary = ProjectSummary {
            open: OpenCounts::default(),
            open_code: OpenCounts::default(),
            open_secrets: OpenCounts::default(),
            open_components: OpenCounts::default(),
            known_exploited: 0,
            dismissed: self.runs.iter().map(|run| run.dismissed).sum(),
            out_of_scope: self.runs.iter().map(|run| run.out_of_scope).sum(),
            fix_first: self.fix_actions(),
            more_actions: 0,
            runs: self.runs.clone(),
            not_evaluated: FAMILIES
                .into_iter()
                .filter(|kind| !self.evaluated(*kind))
                .collect(),
            limits: self.limits.clone(),
        };
        for finding in self.open() {
            summary.open.add(&finding.severity);
            match finding.class {
                FindingClass::Code => summary.open_code.add(&finding.severity),
                FindingClass::Secret => summary.open_secrets.add(&finding.severity),
                FindingClass::Component => summary.open_components.add(&finding.severity),
            }
            summary.known_exploited += usize::from(finding.known_exploited);
        }
        summary.more_actions = summary.fix_first.len().saturating_sub(FIX_FIRST);
        summary.fix_first.truncate(FIX_FIRST);
        summary
    }

    /// Group open findings by what settles them: one upgrade can close many
    /// advisories, and one rule usually means one change repeated.
    fn fix_actions(&self) -> Vec<FixAction> {
        let mut groups: std::collections::BTreeMap<(FindingClass, &str), Vec<&ProjectFinding>> =
            std::collections::BTreeMap::new();
        for finding in self.open().filter(|finding| finding.severity != "info") {
            let key = finding.component.as_deref().unwrap_or(&finding.rule);
            groups
                .entry((finding.class, key))
                .or_default()
                .push(finding);
        }
        // Exploitation likelihood only orders actions; it is not shown as one
        // number for a group of advisories.
        let mut ranked: Vec<(u8, bool, bool, f64, FixAction)> = groups
            .into_iter()
            .map(|((class, key), findings)| {
                // `findings` is sorted worst first, and so is each group.
                let worst = findings[0];
                let known_exploited = findings.iter().any(|finding| finding.known_exploited);
                let public_exploit = findings.iter().any(|finding| finding.public_exploit);
                let epss = findings
                    .iter()
                    .filter_map(|finding| finding.epss)
                    .fold(0.0, f64::max);
                let (title, detail) = if class == FindingClass::Component {
                    component_action(key, &findings)
                } else {
                    code_action(worst, &findings)
                };
                (
                    severity_rank(&worst.severity),
                    known_exploited,
                    public_exploit,
                    epss,
                    FixAction {
                        title,
                        detail,
                        class,
                        severity: worst.severity.clone(),
                        findings: findings.len(),
                        known_exploited,
                        public_exploit,
                    },
                )
            })
            .collect();
        ranked.sort_by(|left, right| {
            right
                .1
                .cmp(&left.1)
                .then_with(|| right.0.cmp(&left.0))
                .then_with(|| right.2.cmp(&left.2))
                .then_with(|| right.3.total_cmp(&left.3))
                .then_with(|| right.4.findings.cmp(&left.4.findings))
                .then_with(|| left.4.title.cmp(&right.4.title))
        });
        ranked.into_iter().map(|entry| entry.4).collect()
    }
}

fn component_action(component: &str, findings: &[&ProjectFinding]) -> (String, String) {
    let advisories = match findings.len() {
        1 => "1 advisory".to_string(),
        count => format!("{count} advisories"),
    };
    let mut fixed: Vec<&str> = Vec::new();
    let mut unfixed = 0;
    for finding in findings {
        unfixed += usize::from(finding.fixed_in.is_empty());
        for version in &finding.fixed_in {
            if !fixed.contains(&version.as_str()) {
                fixed.push(version);
            }
        }
    }
    if fixed.is_empty() {
        return (
            format!("Replace or mitigate {component}"),
            format!("{advisories}. No fixed version is published."),
        );
    }
    if let Some(target) = upgrade_target(component, findings) {
        return (
            format!("Upgrade {component} to {target}"),
            format!("Fixes {advisories}."),
        );
    }
    let mut detail = format!("{advisories}. Fixed versions listed: {}.", fixed.join(", "));
    if unfixed > 0 {
        detail.push_str(&format!(" {unfixed} without a published fix."));
    }
    (format!("Upgrade {component}"), detail)
}

/// The one version that settles every advisory in the group, when the listed
/// fixes make that certain: for each advisory it is a listed fix, or newer
/// than all of them. Anything less certain returns `None`, and the reader
/// gets the list instead.
fn upgrade_target(component: &str, findings: &[&ProjectFinding]) -> Option<String> {
    let installed = release_number(component.rsplit(' ').next()?)?;
    let mut target: Option<(Vec<u64>, &str)> = None;
    let mut advisories = Vec::with_capacity(findings.len());
    for finding in findings {
        let mut fixes = finding
            .fixed_in
            .iter()
            .map(|version| Some((release_number(version)?, version.as_str())))
            .collect::<Option<Vec<_>>>()?;
        fixes.sort();
        // Fixes below the installed version belong to older release lines.
        let nearest = fixes.iter().find(|(number, _)| *number > installed)?;
        if target.as_ref().is_none_or(|best| nearest.0 > best.0) {
            target = Some(nearest.clone());
        }
        advisories.push(fixes);
    }
    let (target, label) = target?;
    let newest = advisories
        .iter()
        .all(|fixes| fixes.iter().all(|(number, _)| *number <= target));
    let listed = advisories.iter().all(|fixes| {
        fixes.iter().any(|(number, _)| *number == target)
            || fixes.iter().all(|(number, _)| *number < target)
    });
    match (newest, listed) {
        (true, _) => Some(format!("{label} or later")),
        (false, true) => Some(label.into()),
        _ => None,
    }
}

/// `1.2.6` as numbers, without trailing zeros. A pre-release or any other
/// scheme has no order this can state, so it is `None`.
fn release_number(version: &str) -> Option<Vec<u64>> {
    let mut parts = version
        .strip_prefix('v')
        .unwrap_or(version)
        .split('.')
        .map(|part| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect::<Option<Vec<u64>>>()?;
    while parts.last() == Some(&0) {
        parts.pop();
    }
    Some(parts)
}

fn code_action(worst: &ProjectFinding, findings: &[&ProjectFinding]) -> (String, String) {
    const PLACES: usize = 3;
    let mut places = findings
        .iter()
        .take(PLACES)
        .map(|finding| finding.location.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    if findings.len() > PLACES {
        places.push_str(&format!(" and {} more", findings.len() - PLACES));
    }
    let detail = if worst.recommendation.is_empty() {
        places
    } else {
        format!("{places}. {}", worst.recommendation)
    };
    (worst.title.clone(), detail)
}

/// Higher is worse. An unrated advisory ranks beside medium: nobody has said
/// it is harmless.
pub fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 1,
        "info" => 0,
        _ => 2,
    }
}

fn normal_severity(severity: Option<&str>) -> String {
    let lowered = severity.unwrap_or_default().to_ascii_lowercase();
    match lowered.as_str() {
        "critical" | "high" | "medium" | "low" | "info" => lowered,
        "moderate" => "medium".into(),
        _ => "unknown".into(),
    }
}

/// Read what is known about the project rooted at `root`, which must be
/// canonical.
pub fn project_findings(
    repository: &FindingsRepository,
    root: &Path,
    now: DateTime<Utc>,
) -> Result<ProjectFindings, CommandError> {
    let mut report = ProjectFindings::default();
    collect_source(repository, root, now, &mut report)?;
    for kind in FAMILIES {
        if kind == RunKind::Source {
            continue;
        }
        let label = kind_name(kind);
        let runs = repository
            .canonical_latest_completed_runs_per_target(label)?
            .into_iter()
            .map(|run| (PathBuf::from(&run.target_label), run));
        for run in within_root(runs, root) {
            let projection = match repository.canonical_load_projection(&run.id) {
                Ok(Some(projection)) => projection,
                Ok(None) | Err(_) => {
                    report.limits.push(format!(
                        "The saved {label} result of {} could not be read, so it is not included.",
                        run.target_label
                    ));
                    continue;
                }
            };
            let run_id = run.id.as_str();
            let parsed = match kind {
                RunKind::Dependencies => {
                    dependency_findings(projection, run_id, root, now).map(|stored| {
                        if !stored.complete {
                            report.limits.push(format!(
                                "The dependency result of {} does not record complete advisory coverage, so missing advisories prove nothing.",
                                run.target_label
                            ));
                        }
                        report.limits.extend(stored.notes);
                        stored.findings
                    })
                }
                RunKind::Binary => binary_findings(projection, run_id, now),
                RunKind::Image => projection
                    .get("result")
                    .cloned()
                    .ok_or_else(|| "missing result".to_string())
                    .and_then(|result| binary_findings(result, run_id, now)),
                _ => history_findings(projection, run_id),
            };
            match parsed {
                Ok(findings) => push_run(
                    &mut report,
                    run_id,
                    kind,
                    &run.target_label,
                    run.updated_at_ms,
                    findings,
                ),
                Err(_) => report.limits.push(format!(
                    "The saved {label} result of {} is from a version this build cannot read, so it is not included.",
                    run.target_label
                )),
            }
        }
    }
    report.findings.sort_by(|left, right| {
        severity_rank(&right.severity)
            .cmp(&severity_rank(&left.severity))
            .then_with(|| right.known_exploited.cmp(&left.known_exploited))
            .then_with(|| left.location.cmp(&right.location))
            .then_with(|| left.rule.cmp(&right.rule))
            .then_with(|| left.id.cmp(&right.id))
    });
    Ok(report)
}

/// Open dependency advisories in `root`, or `None` when no completed
/// dependency scan of it can be read. `runs` are the latest completed
/// dependency runs per target, read once by a caller that lists many projects.
pub(super) fn dependency_counts(
    repository: &FindingsRepository,
    runs: &[oxaudit_domain::Run],
    root: &Path,
    now: DateTime<Utc>,
) -> Option<OpenCounts> {
    let runs = within_root(
        runs.iter()
            .map(|run| (PathBuf::from(&run.target_label), run)),
        root,
    );
    if runs.is_empty() {
        return None;
    }
    let mut counts = OpenCounts::default();
    for run in runs {
        let projection = repository.canonical_load_projection(&run.id).ok()??;
        let stored = dependency_findings(projection, run.id.as_str(), root, now).ok()?;
        if !stored.complete && stored.findings.is_empty() {
            return None;
        }
        for finding in stored.findings.iter().filter(|finding| finding.is_open()) {
            counts.add(&finding.severity);
        }
    }
    Some(counts)
}

/// The entries that describe `root`: the one scanned there, or, when the root
/// itself was never scanned, every one scanned below it. Taking both would
/// count a subdirectory's findings twice.
fn within_root<T>(entries: impl IntoIterator<Item = (PathBuf, T)>, root: &Path) -> Vec<T> {
    let mut exact = Vec::new();
    let mut below = Vec::new();
    for (path, entry) in entries {
        let path = path.canonicalize().unwrap_or(path);
        if path == root {
            exact.push(entry);
        } else if path.starts_with(root) {
            below.push(entry);
        }
    }
    if exact.is_empty() {
        below
    } else {
        exact
    }
}

fn kind_name(kind: RunKind) -> &'static str {
    match kind {
        RunKind::Source => "source",
        RunKind::Dependencies => "dependencies",
        RunKind::Binary => "binary",
        RunKind::Image => "image",
        _ => "history",
    }
}

fn push_run(
    report: &mut ProjectFindings,
    run_id: &str,
    kind: RunKind,
    target: &str,
    completed_at_ms: u64,
    findings: Vec<ProjectFinding>,
) {
    let count = |standing| {
        findings
            .iter()
            .filter(|finding| finding.standing == standing)
            .count()
    };
    report.runs.push(ProjectRun {
        run_id: run_id.into(),
        kind,
        target: target.into(),
        completed_at_ms,
        open: count(Standing::Open),
        dismissed: count(Standing::Dismissed),
        out_of_scope: count(Standing::OutOfScope),
    });
    report.findings.extend(findings);
}

fn collect_source(
    repository: &FindingsRepository,
    root: &Path,
    now: DateTime<Utc>,
    report: &mut ProjectFindings,
) -> Result<(), CommandError> {
    let projects = repository
        .project_paths()?
        .into_iter()
        .map(|(id, path)| (PathBuf::from(&path), (id, path)));
    for (project_id, path) in within_root(projects, root) {
        let Some(run) = repository.latest_completed_run(&project_id)? else {
            continue;
        };
        let completed_at_ms = run
            .completed_at
            .as_deref()
            .and_then(|at| DateTime::parse_from_rfc3339(at).ok())
            .and_then(|at| u64::try_from(at.timestamp_millis()).ok())
            .unwrap_or_default();
        let run_id = run.run_id.clone();
        match current_run_findings(repository, &project_id, run, now) {
            Ok(findings) => {
                let findings = findings
                    .into_iter()
                    .map(|finding| {
                        let standing = if is_open_finding(&finding) {
                            Standing::Open
                        } else if finding.review.as_ref().is_some_and(is_dismissal) {
                            Standing::Dismissed
                        } else {
                            Standing::OutOfScope
                        };
                        source_finding(finding, &run_id, standing)
                    })
                    .collect();
                push_run(
                    report,
                    &run_id,
                    RunKind::Source,
                    &path,
                    completed_at_ms,
                    findings,
                );
            }
            Err(_) => report.limits.push(format!(
                "The saved source result of {path} could not be matched with its current reviews, so it is not included."
            )),
        }
    }
    Ok(())
}

/// A completed run's own findings with the reviews and project policy that
/// apply now, not the ones stored when it ran.
pub(super) fn current_run_findings(
    repository: &FindingsRepository,
    project_id: &str,
    mut run: super::domain::ScanRunDetail,
    now: DateTime<Utc>,
) -> Result<Vec<crate::models::Finding>, CommandError> {
    // Comparison can append baseline-only findings; totals describe
    // observations actually saved in the completed run.
    let run_id = run.run_id.clone();
    run.findings
        .retain(|finding| finding.observation_run_id == run_id);
    super::review::read_only_project_policy_findings(repository, project_id, run.findings, now)
}

fn is_dismissal(review: &super::domain::ReviewRecord) -> bool {
    matches!(
        review.state,
        ReviewState::FalsePositive | ReviewState::AcceptedRisk | ReviewState::Suppressed
    )
}

fn source_finding(
    finding: crate::models::Finding,
    run_id: &str,
    standing: Standing,
) -> ProjectFinding {
    ProjectFinding {
        run_id: run_id.into(),
        class: if finding.category == "secret" {
            FindingClass::Secret
        } else {
            FindingClass::Code
        },
        standing,
        severity: normal_severity(Some(&finding.severity)),
        location: format!("{}:{}", finding.file_path, finding.line),
        confirmed: finding
            .review
            .as_ref()
            .is_some_and(|review| review.state == ReviewState::Confirmed),
        dismissal: finding
            .review
            .filter(|_| standing == Standing::Dismissed)
            .map(|review| Dismissal {
                state: review.state,
                reason: review.reason,
                expires_at: review.expires_at,
            }),
        id: finding.id,
        title: finding.title,
        rule: finding.rule_id,
        cwe: finding.cwe,
        component: None,
        fixed_in: Vec::new(),
        description: finding.description,
        recommendation: finding.recommendation,
        evidence: finding.match_text,
        known_exploited: false,
        public_exploit: false,
        epss: None,
    }
}

/// A stored dismissal that has not expired since the scan recorded it.
fn advisory_dismissal(review: Option<AdvisoryReview>, now: DateTime<Utc>) -> Option<Dismissal> {
    let review = review?;
    let expired = review.expires_at.as_deref().is_some_and(|expires| {
        DateTime::parse_from_rfc3339(expires).map_or(true, |expires| expires <= now)
    });
    (!expired).then_some(Dismissal {
        state: review.state,
        reason: review.reason,
        expires_at: review.expires_at,
    })
}

fn standing_of(dismissal: &Option<Dismissal>) -> Standing {
    if dismissal.is_some() {
        Standing::Dismissed
    } else {
        Standing::Open
    }
}

fn relative_to(path: &str, root: &Path) -> String {
    Path::new(path)
        .strip_prefix(root)
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.into())
        .replace('\\', "/")
}

struct StoredAdvisories {
    findings: Vec<ProjectFinding>,
    /// Every queryable package had a full advisory answer.
    complete: bool,
    notes: Vec<String>,
}

fn dependency_findings(
    projection: serde_json::Value,
    run_id: &str,
    root: &Path,
    now: DateTime<Utc>,
) -> Result<StoredAdvisories, String> {
    let result: crate::models::DependencyScanResult =
        serde_json::from_value(projection).map_err(|error| error.to_string())?;
    let complete = matches!(
        result.summary.advisory_coverage,
        crate::models::AdvisoryCoverage::Complete
    );
    let findings = result
        .vulnerabilities
        .into_iter()
        .enumerate()
        .map(|(index, vulnerability)| {
            let dismissal = advisory_dismissal(vulnerability.review, now);
            let package = format!(
                "{} {}",
                vulnerability.package_name, vulnerability.installed_version
            );
            let cve = vulnerability
                .aliases
                .iter()
                .find(|alias| alias.starts_with("CVE-") && **alias != vulnerability.id);
            let name = match cve {
                Some(cve) => format!("{} ({cve})", vulnerability.id),
                None => vulnerability.id.clone(),
            };
            let summary = vulnerability.summary.trim();
            ProjectFinding {
                id: format!("{run_id}:{index}"),
                run_id: run_id.into(),
                class: FindingClass::Component,
                standing: standing_of(&dismissal),
                severity: normal_severity(vulnerability.severity.as_deref()),
                title: if summary.is_empty() {
                    format!("{package}: {name}")
                } else {
                    format!("{package}: {summary}")
                },
                rule: name,
                cwe: None,
                component: Some(package.clone()),
                location: format!("{package} ({})", relative_to(&vulnerability.lockfile, root)),
                // The title already carries the summary.
                description: if summary.is_empty() {
                    vulnerability.details
                } else {
                    String::new()
                },
                recommendation: if vulnerability.fixed_versions.is_empty() {
                    "No fixed version is published.".into()
                } else {
                    format!("Upgrade to {}.", vulnerability.fixed_versions.join(" or "))
                },
                fixed_in: vulnerability.fixed_versions,
                evidence: String::new(),
                known_exploited: vulnerability.known_exploited,
                public_exploit: vulnerability.public_exploit,
                epss: vulnerability.epss,
                confirmed: false,
                dismissal,
            }
        })
        .collect();
    Ok(StoredAdvisories {
        findings,
        complete,
        notes: result.summary.advisory_notes,
    })
}

/// The parts of a stored binary or image result this module reads. The scan's
/// own type only serializes.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredBinaryResult {
    components: Vec<StoredComponent>,
    #[serde(default)]
    apk_issues: Vec<StoredApkIssue>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredComponent {
    product: String,
    version: String,
    #[serde(default)]
    paths: Vec<String>,
    vulnerabilities: Vec<StoredComponentVulnerability>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredComponentVulnerability {
    cve_id: String,
    severity: String,
    source: String,
    epss_probability: Option<f64>,
    #[serde(default)]
    known_exploited: bool,
    #[serde(default)]
    public_exploit: bool,
    fixed_in: Option<String>,
    #[serde(default)]
    review: Option<AdvisoryReview>,
}

#[derive(Deserialize)]
struct StoredApkIssue {
    code: String,
    severity: String,
    cwe: String,
    title: String,
    detail: String,
    path: String,
}

fn binary_findings(
    projection: serde_json::Value,
    run_id: &str,
    now: DateTime<Utc>,
) -> Result<Vec<ProjectFinding>, String> {
    let result: StoredBinaryResult =
        serde_json::from_value(projection).map_err(|error| error.to_string())?;
    let mut findings = Vec::new();
    for component in result.components {
        let package = format!("{} {}", component.product, component.version);
        let location = match component.paths.as_slice() {
            [] => package.clone(),
            [path] => format!("{package} ({path})"),
            [path, rest @ ..] => format!("{package} ({path} and {} more)", rest.len()),
        };
        for vulnerability in component.vulnerabilities {
            let dismissal = advisory_dismissal(vulnerability.review, now);
            findings.push(ProjectFinding {
                id: format!("{run_id}:{}", findings.len()),
                run_id: run_id.into(),
                class: FindingClass::Component,
                standing: standing_of(&dismissal),
                severity: normal_severity(Some(&vulnerability.severity)),
                title: format!("{package}: {}", vulnerability.cve_id),
                rule: vulnerability.cve_id,
                cwe: None,
                component: Some(package.clone()),
                location: location.clone(),
                description: format!("Reported by {}.", vulnerability.source),
                recommendation: match &vulnerability.fixed_in {
                    Some(fixed) => format!("Upgrade to {fixed}."),
                    None => "No fixed version was reported.".into(),
                },
                fixed_in: vulnerability.fixed_in.into_iter().collect(),
                evidence: String::new(),
                known_exploited: vulnerability.known_exploited,
                public_exploit: vulnerability.public_exploit,
                epss: vulnerability.epss_probability,
                confirmed: false,
                dismissal,
            });
        }
    }
    for issue in result.apk_issues {
        findings.push(ProjectFinding {
            id: format!("{run_id}:{}", findings.len()),
            run_id: run_id.into(),
            class: FindingClass::Code,
            standing: Standing::Open,
            severity: normal_severity(Some(&issue.severity)),
            title: issue.title,
            rule: issue.code,
            cwe: (!issue.cwe.is_empty()).then_some(issue.cwe),
            component: None,
            fixed_in: Vec::new(),
            location: issue.path,
            description: issue.detail,
            recommendation: String::new(),
            evidence: String::new(),
            known_exploited: false,
            public_exploit: false,
            epss: None,
            confirmed: false,
            dismissal: None,
        });
    }
    Ok(findings)
}

fn history_findings(
    projection: serde_json::Value,
    run_id: &str,
) -> Result<Vec<ProjectFinding>, String> {
    let findings = projection
        .get("findings")
        .cloned()
        .ok_or_else(|| "missing findings".to_string())?;
    let findings: Vec<crate::models::Finding> =
        serde_json::from_value(findings).map_err(|error| error.to_string())?;
    Ok(findings
        .into_iter()
        .map(|finding| {
            // History findings carry no review, and older ones no scope. A
            // committed credential with no scope recorded stays open.
            let standing = match finding.scope {
                Some(scope) if !scope.is_reportable() => Standing::OutOfScope,
                _ => Standing::Open,
            };
            let mut finding = source_finding(finding, run_id, standing);
            finding.location = format!("{} (Git history)", finding.location);
            finding
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use oxaudit_domain::{Run, RunState};
    use serde_json::{json, Value};

    use super::*;

    fn advisory(id: &str, severity: &str, review: Value) -> Value {
        let mut value = json!({
            "id": id, "aliases": ["CVE-2021-44906"], "summary": "Prototype pollution",
            "details": "", "severity": severity, "cvssScore": null, "ecosystem": "npm",
            "packageName": "minimist", "installedVersion": "0.0.8",
            "fixedVersions": ["1.2.6"], "affectedRange": null, "references": [],
            "published": null, "modified": null, "lockfile": "/work/app/package-lock.json",
            "knownExploited": true
        });
        if !review.is_null() {
            value["review"] = review;
        }
        value
    }

    fn dependency_result(coverage: &str, vulnerabilities: Vec<Value>) -> Value {
        json!({
            "summary": {
                "path": "/work/app", "lockfilesFound": [], "packagesFound": 1,
                "packagesQueried": 1, "advisoryCoverage": coverage,
                "vulnerabilitiesFound": vulnerabilities.len(), "durationMs": 1
            },
            "dependencies": [], "vulnerabilities": vulnerabilities
        })
    }

    fn save(repository: &FindingsRepository, kind: RunKind, target: &str, at: u64, payload: Value) {
        let mut run = Run::queued(kind, target.to_string(), at);
        run.state = RunState::Completed;
        run.updated_at_ms = at;
        repository.canonical_create_run(&run).unwrap();
        repository
            .canonical_save_projection(&run.id, kind_name(kind), 1, &payload)
            .unwrap();
    }

    fn read(repository: &FindingsRepository) -> ProjectFindings {
        project_findings(repository, Path::new("/work/app"), Utc::now()).unwrap()
    }

    #[test]
    fn only_the_latest_run_of_the_project_itself_counts() {
        let repository = FindingsRepository::open_in_memory().unwrap();
        let critical = || vec![advisory("GHSA-xvch", "CRITICAL", Value::Null)];
        let kind = RunKind::Dependencies;
        save(
            &repository,
            kind,
            "/work/app",
            1,
            dependency_result("complete", critical()),
        );
        save(
            &repository,
            kind,
            "/work/app/nested",
            2,
            dependency_result("complete", critical()),
        );
        save(
            &repository,
            kind,
            "/work/app-two",
            3,
            dependency_result("complete", critical()),
        );
        let before = read(&repository);
        assert_eq!(before.runs.len(), 1);
        let finding = &before.findings[0];
        assert_eq!(finding.severity, "critical");
        assert_eq!(finding.rule, "GHSA-xvch (CVE-2021-44906)");
        assert_eq!(finding.location, "minimist 0.0.8 (package-lock.json)");
        assert_eq!(finding.recommendation, "Upgrade to 1.2.6.");
        assert!(finding.known_exploited);

        save(
            &repository,
            kind,
            "/work/app",
            9,
            dependency_result("complete", vec![]),
        );
        assert_eq!(
            read(&repository).open().count(),
            0,
            "a newer run replaces it"
        );
        assert!(!read(&repository).evaluated(RunKind::Source));
    }

    #[test]
    fn an_upgrade_names_one_version_only_when_the_fixes_agree_on_it() {
        let target = |component: &str, advisories: &[&[&str]]| {
            let findings: Vec<ProjectFinding> = advisories
                .iter()
                .map(|fixed| {
                    let stored = dependency_findings(
                        dependency_result(
                            "complete",
                            vec![advisory("GHSA-x", "HIGH", Value::Null)],
                        ),
                        "run",
                        Path::new("/work/app"),
                        Utc::now(),
                    )
                    .unwrap();
                    ProjectFinding {
                        fixed_in: fixed.iter().map(|version| version.to_string()).collect(),
                        ..stored.findings[0].clone()
                    }
                })
                .collect();
            upgrade_target(component, &findings.iter().collect::<Vec<_>>())
        };
        let some = |text: &str| Some(text.to_string());
        // Fixes for the 0.x line are not an upgrade from 1.2.0.
        assert_eq!(
            target(
                "minimist 1.2.0",
                &[&["0.2.4", "1.2.6"], &["0.2.1", "1.2.3"]]
            ),
            some("1.2.6 or later")
        );
        assert_eq!(target("a 4.9.0", &[&["4.10"]]), some("4.10 or later"));
        // 2.0.5 fixes a later release line, so 1.4.0 is safe but "or later" is not.
        assert_eq!(target("a 1.2.0", &[&["1.4.0", "2.0.5"]]), some("1.4.0"));
        // 2.1.0 may sit inside the second advisory's 2.x range.
        assert_eq!(target("a 1.0.0", &[&["2.1.0"], &["1.1.0", "2.3.0"]]), None);
        // One advisory without a newer fix, or a version with no plain order.
        assert_eq!(target("a 1.0.0", &[&["1.1.0"], &[]]), None);
        assert_eq!(target("a 1.0.0", &[&["1.1.0-rc.1"]]), None);
    }

    #[test]
    fn a_dismissal_stops_counting_when_it_expires() {
        let review = |expires: &str| json!({ "state": "acceptedRisk", "reason": "Not reachable", "expiresAt": expires });
        let repository = FindingsRepository::open_in_memory().unwrap();
        save(
            &repository,
            RunKind::Dependencies,
            "/work/app",
            1,
            dependency_result(
                "complete",
                vec![
                    advisory("GHSA-active", "HIGH", review("2999-01-01T00:00:00Z")),
                    advisory("GHSA-lapsed", "HIGH", review("2020-01-01T00:00:00Z")),
                ],
            ),
        );
        let report = read(&repository);
        let open: Vec<_> = report.open().map(|finding| finding.rule.as_str()).collect();
        assert_eq!(open, ["GHSA-lapsed (CVE-2021-44906)"]);
        assert_eq!(report.runs[0].dismissed, 1);
    }

    #[test]
    fn unknown_advisory_coverage_is_never_reported_as_zero() {
        let repository = FindingsRepository::open_in_memory().unwrap();
        save(
            &repository,
            RunKind::Dependencies,
            "/work/app",
            1,
            dependency_result("unknown", vec![]),
        );
        assert_eq!(read(&repository).limits.len(), 1);
        let runs = repository
            .canonical_latest_completed_runs_per_target("dependencies")
            .unwrap();
        let counts =
            |root: &str| dependency_counts(&repository, &runs, Path::new(root), Utc::now());
        assert_eq!(counts("/work/app"), None);
        assert_eq!(counts("/work/never-scanned"), None);
    }

    #[test]
    fn an_unreadable_saved_result_is_stated_not_dropped() {
        let repository = FindingsRepository::open_in_memory().unwrap();
        save(
            &repository,
            RunKind::Binary,
            "/work/app/dist",
            1,
            json!({ "unexpected": true }),
        );
        let report = read(&repository);
        assert!(report.runs.is_empty());
        assert!(report.limits[0].contains("/work/app/dist"));
    }

    /// Built from the scan's own types, so a renamed field fails here rather
    /// than emptying the report.
    #[test]
    fn a_stored_binary_result_reads_back_with_its_components_and_apk_issues() {
        use crate::binscan::report::{
            ApkSecurityFinding, BinaryComponent, BinaryScanResult, BinaryScanSummary,
            BinaryVulnerability,
        };
        let result = BinaryScanResult {
            target: "/work/app/dist".into(),
            components: vec![BinaryComponent {
                vendor: "openssl".into(),
                product: "openssl".into(),
                version: "1.1.1a".into(),
                ecosystem: None,
                purl: None,
                paths: vec!["libssl.so".into(), "libcrypto.so".into()],
                vulnerabilities: vec![BinaryVulnerability {
                    cve_id: "CVE-2022-0778".into(),
                    severity: "high".into(),
                    score: None,
                    cvss_version: None,
                    cvss_vector: None,
                    source: "NVD".into(),
                    remarks: None,
                    epss_probability: Some(0.4),
                    epss_percentile: None,
                    known_exploited: false,
                    ransomware: false,
                    public_exploit: true,
                    fixed_in: Some("1.1.1n".into()),
                    review: None,
                }],
                detected_by: vec![],
            }],
            summary: BinaryScanSummary::default(),
            database_last_updated: None,
            duration_ms: 1,
            scanners: vec![],
            semantic_analysis: None,
            apk_issues: vec![ApkSecurityFinding {
                code: "apk-debuggable".into(),
                severity: "high".into(),
                cwe: "CWE-489".into(),
                title: "Debuggable build".into(),
                detail: "android:debuggable is true".into(),
                path: "AndroidManifest.xml".into(),
            }],
        };
        let repository = FindingsRepository::open_in_memory().unwrap();
        save(
            &repository,
            RunKind::Binary,
            "/work/app/dist",
            1,
            serde_json::to_value(&result).unwrap(),
        );
        let report = read(&repository);
        assert_eq!(report.open().count(), 2, "{:?}", report.limits);
        let openssl = report
            .findings
            .iter()
            .find(|finding| finding.rule == "CVE-2022-0778")
            .unwrap();
        assert_eq!(openssl.location, "openssl 1.1.1a (libssl.so and 1 more)");
        assert_eq!(openssl.recommendation, "Upgrade to 1.1.1n.");
        assert_eq!(openssl.epss, Some(0.4));
        assert!(openssl.public_exploit);
    }
}
