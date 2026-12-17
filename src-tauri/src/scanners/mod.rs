pub mod config_values;
pub mod dataflow;
pub mod java_project;
#[cfg(feature = "grammar-java")]
mod java_values;
pub mod patterns;
pub mod rulepacks;
pub mod secrets;
mod sink_gates;
pub mod syntax;
pub mod testscope;

use std::collections::BTreeSet;
use std::path::Path;

use crate::findings::redaction;
use crate::fs_utils;
use crate::models::Finding;

/// Rule ids that fire on this content, for the corpus benchmark and the
/// criterion throughput benches. Public so `benches/scanning.rs` can measure
/// the same path a scan takes rather than an approximation of it.
pub fn benchmark_observations(
    content: &str,
    language: &str,
    source_patterns: bool,
    secret_patterns: bool,
) -> Vec<(&'static str, &'static str)> {
    let mut observations = Vec::new();
    // Parsed once and shared: both engines ask the same tree what is comment
    // and what is code, so the benchmark and a real scan cannot disagree.
    let parsed = syntax::parse(content, language);
    let spans = parsed.spans();
    if source_patterns {
        let (mut hits, _) =
            patterns::scan_content_bounded_with_syntax(content, language, usize::MAX, || spans);
        hits.retain(|hit| pattern_hit_stays_in_sink(&parsed, hit));
        hits.retain(|hit| workflow_hit_in_script(content, hit));
        parsed.drop_nested_duplicates(&mut hits);
        observations.extend(
            hits.into_iter()
                .filter(|hit| spans.allows_code_match(hit.offset))
                .filter(|hit| {
                    assess_sink(
                        &parsed,
                        content,
                        hit,
                        &config_values::ProjectConfig::default(),
                    )
                    .reportable
                })
                .map(|hit| (patterns::SOURCE_RULES[hit.rule_index].id, "file_location")),
        );
    }
    if secret_patterns {
        observations.extend(
            secrets::scan_content(content)
                .into_iter()
                .filter(|hit| secret_hit_is_reportable(&parsed, hit))
                .map(|hit| (secrets::SECRET_RULES[hit.rule_index].id, "redacted_secret")),
        );
    }
    observations
}

fn secret_hit_is_reportable(parsed: &syntax::FileSyntax, hit: &secrets::SecretHit) -> bool {
    let rule = &secrets::SECRET_RULES[hit.rule_index];
    (rule.reported_in_comments() || parsed.spans().allows_secret_match(hit.offset))
        && (!matches!(
            rule.id,
            "generic-password" | "generic-api-key" | "json-credential"
        ) || !parsed.crosses_label_branches(hit.offset, hit.secret_offset))
}

/// Does a workflow expression at `offset` sit inside code GitHub runs — a
/// `run:` shell script or an `actions/github-script` `script:`?
///
/// First find whether the expression's line sits inside a block scalar
/// (`key: |` / `key: >`): walk up through lines indented less than any seen
/// so far, skipping script text, until a YAML key line. If that key opens a
/// block scalar, it owns the expression, whatever the script line itself
/// looks like (`title:` in a heredoc, `body:` in a JS object). Otherwise
/// the expression is in YAML structure: the key on its own line owns it
/// when the expression follows `key:` there, else the parent key does (a
/// plain scalar continued onto the next line). A leading `- ` list marker is
/// not part of a key.
fn workflow_expression_in_script(content: &str, offset: usize) -> bool {
    fn split_key(line: &str) -> Option<(&str, &str)> {
        let line = line.trim_start();
        let line = line.strip_prefix("- ").unwrap_or(line).trim_start();
        let (key, value) = line.split_once(':')?;
        let key = key.trim();
        (!key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
        .then_some((key, value))
    }
    fn opens_block_scalar(value: &str) -> bool {
        let value = value
            .split_once(" #")
            .map_or(value, |(value, _)| value)
            .trim();
        let mut chars = value.chars();
        matches!(chars.next(), Some('|' | '>'))
            && chars.all(|c| matches!(c, '-' | '+') || c.is_ascii_digit())
    }
    fn indent(line: &str) -> usize {
        line.len() - line.trim_start().len()
    }
    let is_script = |key: &str| matches!(key, "run" | "script");
    let line_start = content[..offset].rfind('\n').map_or(0, |i| i + 1);
    let line_end = content[offset..]
        .find('\n')
        .map_or(content.len(), |i| offset + i);
    let mut deepest = indent(&content[line_start..line_end]);
    let mut parent: Option<(&str, &str)> = None;
    for line in content[..line_start].lines().rev() {
        if line.trim().is_empty() || indent(line) >= deepest {
            continue;
        }
        deepest = indent(line);
        if let Some((key, value)) = split_key(line) {
            if opens_block_scalar(value) {
                return is_script(key);
            }
            parent = Some((key, value));
            break;
        }
    }
    // A block key whose value is plain text owns the expression, even when
    // that text has braces of its own (`run: jq -n '{title: …}'`).
    let before = &content[line_start..offset];
    if let Some((key, value)) = split_key(before) {
        if !value.trim_start().starts_with('{') {
            return is_script(key);
        }
    }
    // A flow mapping (`- {name: x, run: echo ${{ … }}}`, `with: {…}`) names
    // its key on the same line, after the last `{` or `,` before the
    // expression.
    if let Some(open) = before.rfind(['{', ',']) {
        if before.contains('{') {
            if let Some((key, _)) = before[open + 1..].split_once(':') {
                let key = key.trim();
                if !key.is_empty()
                    && key
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    return is_script(key);
                }
            }
        }
    }
    if let Some((key, _)) = split_key(before) {
        return is_script(key);
    }
    parent.is_some_and(|(key, _)| is_script(key))
}

/// Keep a `gha-script-injection` hit only when the expression is inside a
/// script; every other hit passes through.
fn workflow_hit_in_script(content: &str, hit: &patterns::PatternHit) -> bool {
    patterns::SOURCE_RULES[hit.rule_index].id != "gha-script-injection"
        || workflow_expression_in_script(content, hit.offset)
}

fn pattern_hit_stays_in_sink(parsed: &syntax::FileSyntax, hit: &patterns::PatternHit) -> bool {
    patterns::SOURCE_RULES[hit.rule_index].id != "rs-sql-format"
        || parsed.match_stays_in_argument(hit.offset, hit.offset + hit.match_text.len(), 0)
            != Some(false)
}

/// Should a pattern match be reported, given what reaches its sink?
///
/// Only a value *positively shown* to be constant is dropped. Anything the
/// analysis cannot decide — no grammar, no enclosing call, an unresolvable
/// name — is reported, because a false negative in a security scanner costs
/// more than a false positive.
///
/// Rules that are not about a call argument are unaffected: they have no
/// enclosing call, so the analysis returns `Unknown` and the finding stands.
/// Has this file applied the hardening a guarded rule looks for?
///
/// Only hardening that is *code* counts. A comment saying "use defusedxml"
/// documents the problem; it does not fix it, and matching raw text cannot
/// tell the difference. A string literal is prose too, with one exception the
/// guard itself declares: `java-xxe`'s fix is a feature URI passed as a string
/// argument, so for that rule the quoted text is the mitigation.
fn hardening_present(
    rule_id: &str,
    content: &str,
    parsed: &syntax::FileSyntax,
    hit_offset: usize,
) -> bool {
    let Some((pattern, in_string)) = patterns::guard(rule_id) else {
        return false;
    };
    let spans = parsed.spans();
    // Module-level import guards (such as Python's `defusedxml`) legitimately
    // live at the top of the file; call/factory hardening guards (`java-xxe`,
    // `java-path-traversal`, `cs-process-start`) are scoped to the enclosing
    // function when an AST is available so one hardened parser does not hide a
    // second unhardened sink elsewhere in the same file.
    let fn_range = if rule_id == "py-xxe" {
        None
    } else {
        parsed.enclosing_function_range(hit_offset)
    };
    pattern.find_iter(content).any(|found| {
        let offset = found.start();
        let in_scope = fn_range.is_none_or(|(start, end)| offset >= start && offset <= end);
        in_scope
            && spans.allows_hardening_match(offset)
            && (in_string || spans.context_at(offset) != syntax::Context::StringLiteral)
    })
}

/// What the dataflow analysis concluded about one pattern match.
struct SinkAssessment {
    /// False when the value is provably beyond an attacker's choosing.
    reportable: bool,
    /// Gate answers to carry into the review, if the analysis found any.
    gates: Vec<crate::triage::gates::GateNote>,
    /// The tier for a reported finding: `Unknown` when the weakness class needs
    /// an external origin and the analysis could not decide where the value
    /// came from, otherwise `Syntax`/`Text` from the span analysis.
    analysis: crate::models::AnalysisTier,
}

/// The rest of the statement a match starts, up to its line end or semicolon.
fn statement_text(content: &str, offset: usize) -> &str {
    let rest = &content[offset..];
    &rest[..rest.find([';', '\n']).unwrap_or(rest.len())]
}

/// Does this text name a request object?
fn reads_request(text: &str) -> bool {
    ["req.", "request.", "ctx."]
        .iter()
        .any(|root| text.contains(root))
}

fn assess_sink(
    parsed: &syntax::FileSyntax,
    content: &str,
    hit: &patterns::PatternHit,
    config: &config_values::ProjectConfig,
) -> SinkAssessment {
    // The rule's weakness class decides which transforms count as sanitizing.
    let cwe = patterns::SOURCE_RULES[hit.rule_index].cwe;
    let sink_cwe = (!cwe.is_empty()).then_some(cwe);
    // A defect that is the absence of hardening is disproved by the hardening
    // appearing anywhere in the file, as code.
    let rule_id = patterns::SOURCE_RULES[hit.rule_index].id;
    if hardening_present(rule_id, content, parsed, hit.offset) {
        return SinkAssessment {
            reportable: false,
            gates: Vec::new(),
            analysis: crate::models::AnalysisTier::Text,
        };
    }

    // Some command sinks stop being shell sinks the moment they are handed an
    // argument vector: the OS receives argv directly and no shell ever parses
    // it, so metacharacters are inert. `system("tar", "-czf", dir)` is exactly
    // what this rule's own remediation text tells you to write, and reporting
    // it means reporting the fix.
    if patterns::argv_form_is_safe(rule_id) {
        if let Some(count) = parsed.argument_count_at(hit.offset) {
            if count > 1 {
                return SinkAssessment {
                    reportable: false,
                    gates: Vec::new(),
                    analysis: crate::models::AnalysisTier::Text,
                };
            }
        }
    }

    // Building a path is not opening it. A `path.join`/`path.resolve` whose
    // result is only compared, as in Node's main-module test
    // `path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)`,
    // reaches no filesystem call. The rule's `readFile(…)`-style sinks open
    // the path, so they never take this exit.
    if rule_id == "js-path-traversal"
        && parsed.call_is_only_compared_at(content, hit.offset, &["join", "resolve"])
    {
        return SinkAssessment {
            reportable: false,
            gates: Vec::new(),
            analysis: crate::models::AnalysisTier::Syntax,
        };
    }

    if rule_id == "gen-hardcoded-password" {
        // Extract the quoted literal from `password = "..."` and skip obvious
        // test/example placeholders just like SECRET_RULES does.
        let quoted = hit
            .match_text
            .split_once('=')
            .map(|(_, rhs)| rhs.trim().trim_matches(|c| c == '"' || c == '\''))
            .unwrap_or("");
        if secrets::is_placeholder(quoted) {
            return SinkAssessment {
                reportable: false,
                gates: Vec::new(),
                analysis: crate::models::AnalysisTier::Text,
            };
        }
    }

    // A few rules are about *which* value reached the sink rather than who
    // chose it. An algorithm name that cannot be resolved is not evidence of
    // anything, so these stay silent rather than reporting on suspicion.
    if let Some((index, values)) = patterns::resolved_argument_values(rule_id) {
        let resolved = parsed.resolved_argument(content, hit.offset, index, config);
        if !resolved.is_some_and(|value| patterns::names_algorithm(&value, values)) {
            return SinkAssessment {
                reportable: false,
                gates: Vec::new(),
                analysis: crate::models::AnalysisTier::Text,
            };
        }
    }

    // Python's own parsers leave external entities alone (SAX since 3.7.1), so
    // calling one is not the defect. Switching the feature on is.
    if rule_id == "py-xxe" && !parsed.enables_external_entities(content, hit.offset) {
        return SinkAssessment {
            reportable: false,
            gates: Vec::new(),
            analysis: crate::models::AnalysisTier::Syntax,
        };
    }

    // `exec` and `run` are the names of many things. This rule is about SQL.
    if rule_id == "js-sql-concat"
        && (hit.match_text.starts_with("exec(") || hit.match_text.starts_with("run("))
        && !sink_gates::looks_like_sql(statement_text(content, hit.offset))
    {
        return SinkAssessment {
            reportable: false,
            gates: Vec::new(),
            analysis: crate::models::AnalysisTier::Text,
        };
    }

    if let Some(gate) = sink_gates::gate(rule_id) {
        return match parsed.gate_at(content, hit.offset, gate, sink_cwe) {
            Some(proved) => SinkAssessment {
                reportable: proved.is_some(),
                gates: proved
                    .filter(|taint| *taint != dataflow::Taint::Unknown)
                    .map(|taint| dataflow::gate_notes(taint, sink_cwe))
                    .unwrap_or_default(),
                analysis: crate::models::AnalysisTier::Syntax,
            },
            // No grammar, so nothing can be proven. Keep a match whose own
            // line reads the request, and say the origin was not resolved.
            None => SinkAssessment {
                reportable: reads_request(statement_text(content, hit.offset)),
                gates: dataflow::gate_notes(dataflow::Taint::Unknown, sink_cwe),
                analysis: crate::models::AnalysisTier::Unknown,
            },
        };
    }

    // Calls into the target's other Java files are followed through its index.
    let scope = dataflow::Scope::in_project(config.java());
    let taint = match patterns::sink_argument(rule_id) {
        Some(index) => parsed.taint_of_argument(content, hit.offset, sink_cwe, index, scope),
        None => parsed.taint_at(content, hit.offset, sink_cwe, scope),
    };

    // Cleared outright: nobody can choose the value, or a transform covering
    // this weakness already neutralized it.
    //
    // Not for the classes where the call itself is the defect. Nothing done to
    // the result of `Math.random()` makes it unpredictable, so reading the
    // arguments of the chain it sits in only finds reasons to hide it.
    let cleared = !dataflow::call_is_the_defect(sink_cwe)
        && matches!(
            taint,
            dataflow::Taint::Constant | dataflow::Taint::Sanitized { .. }
        );

    // For a few weakness classes, taking a caller-supplied value is the
    // ordinary case rather than the defect — an HTTP wrapper takes a URL, a
    // file helper takes a path. Reporting those on any parameter made js-ssrf
    // fire 148 times across one dependency tree, half of every finding. Those
    // classes need the value to come from outside the program.
    //
    // Whether a parameter is reachable from a request handler needs a call
    // graph, so this is a deliberate trade of recall for a rule somebody will
    // leave switched on.
    //
    // `Unknown` is kept: with no grammar there is no tree to resolve the
    // value, and a false negative in a security scanner is worse than a false
    // positive. Only a value positively shown *not* to be external (a
    // parameter, a constant, or a sanitizing transform — the last three all
    // leave via `cleared` or the parameter arm) is suppressed.
    let insufficient_origin = dataflow::requires_external_origin(sink_cwe)
        && !matches!(
            taint,
            dataflow::Taint::Tainted {
                origin: dataflow::Origin::External
            } | dataflow::Taint::Unknown
        );

    let analysis =
        if dataflow::requires_external_origin(sink_cwe) && taint == dataflow::Taint::Unknown {
            crate::models::AnalysisTier::Unknown
        } else if parsed.spans().analyzed() {
            crate::models::AnalysisTier::Syntax
        } else {
            crate::models::AnalysisTier::Text
        };

    SinkAssessment {
        reportable: !cleared && !insufficient_origin,
        gates: dataflow::gate_notes(taint, sink_cwe),
        analysis,
    }
}

pub const MAX_FINDINGS_PER_FILE: usize = 5_000;
pub const MAX_FINDINGS_PER_RUN: usize = 100_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FindingLimitError {
    PerFile { limit: usize },
    PerRun { limit: usize },
}

impl std::fmt::Display for FindingLimitError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PerFile { limit } => write!(
                formatter,
                "a file exceeded the safety limit of {limit} findings; narrow the scan or ignore \
                 generated/vendor paths"
            ),
            Self::PerRun { limit } => write!(
                formatter,
                "the scan exceeded the safety limit of {limit} findings; narrow the scan or add \
                 ignore rules"
            ),
        }
    }
}

pub(crate) fn ensure_run_finding_budget(
    current: usize,
    incoming: usize,
    limit: usize,
) -> Result<(), FindingLimitError> {
    if current
        .checked_add(incoming)
        .is_none_or(|total| total > limit)
    {
        Err(FindingLimitError::PerRun { limit })
    } else {
        Ok(())
    }
}

pub struct ScanFileOutcome {
    pub findings: Vec<Finding>,
    pub covered_families: Vec<String>,
    pub limit_error: Option<FindingLimitError>,
    /// Why this file could not be fully analysed (for example, a grammar this
    /// build does not carry). Surfaced as a run coverage warning so a clean
    /// verdict is never claimed over a file that was only partly examined.
    pub coverage_warnings: Vec<String>,
}

impl ScanFileOutcome {
    fn skipped() -> Self {
        Self {
            findings: Vec::new(),
            covered_families: Vec::new(),
            limit_error: None,
            coverage_warnings: Vec::new(),
        }
    }
}

fn secret_redaction_values(hits: &[secrets::SecretHit]) -> Vec<String> {
    let mut unique = BTreeSet::new();
    for hit in hits {
        if !hit.secret_value.is_empty() {
            unique.insert(hit.secret_value.clone());
        }
        if hit.secret_value.contains(['\r', '\n']) {
            for line in hit.secret_value.lines().filter(|line| !line.is_empty()) {
                unique.insert(line.to_owned());
            }
        }
    }
    let mut values = unique.into_iter().collect::<Vec<_>>();
    values.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
    values
}

fn redact_detected_secrets(text: &str, values: &[String]) -> String {
    values.iter().fold(text.to_owned(), |safe, value| {
        redaction::redact_exact(&safe, value)
    })
}

/// Redact one credential value for pack-sourced secret findings, held to
/// the same evidence rules as built-in secret matches.
pub(crate) fn redact_secret_value(text: &str, value: &str) -> String {
    redaction::redact_exact(text, value)
}

/// The match-evidence truncation length every match surface uses.
pub(crate) fn truncate_match(text: &str) -> String {
    secrets::truncate(text, 240)
}

/// Remove credential material from arbitrary text before it crosses an AI,
/// event, transcript, log, or report boundary.
pub(crate) fn redact_secrets_in_text(text: &str) -> String {
    let hits = secrets::scan_content(text);
    let values = secret_redaction_values(&hits);
    redact_detected_secrets(text, &values)
}

/// Scan in-memory text for secrets the way the git-history scanner needs:
/// no file on disk, no grammar, text tier only.
///
/// History blobs often no longer correspond to any working-tree file, so a
/// syntax parse of "the same" language would be guessing. A credential inside
/// a comment is still a credential someone committed, so nothing is suppressed:
/// history scanning errs toward recall. Returns `None` when the content
/// produced more than `max_findings` hits, mirroring the per-file limit a
/// working-tree scan enforces.
///
/// `collect_raw` retains the raw credential values so a caller can validate
/// them against their providers. The values exist only for the validating run
/// and never reach a finding, a report, or a log; everything a finding carries
/// stays redacted.
pub fn scan_text_for_secrets_with_raw(
    content: &str,
    relative_path: &str,
    max_findings: usize,
    collect_raw: bool,
) -> Option<(Vec<Finding>, Vec<crate::secrets_validation::RawSecret>)> {
    let (hits, overflow) = secrets::scan_content_bounded(content, max_findings.saturating_add(1));
    if overflow || hits.len() > max_findings {
        return None;
    }
    let secret_values = secret_redaction_values(&hits);
    let starts = fs_utils::line_starts(content);
    let mut findings = Vec::new();
    let mut raw = Vec::new();
    for hit in hits {
        let rule = &secrets::SECRET_RULES[hit.rule_index];
        let (line, col) = fs_utils::line_col(&starts, hit.offset);
        let context = fs_utils::context_lines(content, &starts, line - 1, 2);
        let match_text = secrets::truncate(
            &redact_detected_secrets(&hit.match_text, &secret_values),
            240,
        );
        let context = redact_detected_secrets(&context, &secret_values);
        let id = uuid::Uuid::new_v4().to_string();
        if collect_raw {
            raw.push(crate::secrets_validation::RawSecret {
                finding_id: id.clone(),
                rule_id: rule.id.into(),
                value: hit.secret_value.clone(),
            });
        }
        findings.push(Finding {
            id,
            category: "secret".into(),
            rule_id: rule.id.into(),
            rule_name: rule.name.into(),
            severity: hit.severity.into(),
            title: rule.name.into(),
            description: rule.description.into(),
            file_path: relative_path.to_string(),
            line,
            column: col,
            match_text,
            context,
            language: String::new(),
            cwe_exploited: false,
            cwe_exploited_count: 0,
            cwe: None,
            recommendation: rule.recommendation.into(),
            entropy: Some(hit.entropy),
            verified: None,
            analysis: crate::models::AnalysisTier::Text,
            analysis_gates: Vec::new(),
            observation_run_id: String::new(),
            resolved_by_run_id: None,
            fingerprint_version: 0,
            fingerprint: String::new(),
            in_test_region: false,
            scope: None,
            scope_reason: None,
            review: None,
            review_history: Vec::new(),
            diff_status: None,
        });
    }
    Some((findings, raw))
}

/// Scan a single file and produce findings. Returns an empty vec when the file
/// is binary, too large, or unreadable.
#[cfg(test)]
pub fn scan_file(
    root: &Path,
    path: &Path,
    max_file_size_kb: u64,
    scan_secrets: bool,
    scan_vulnerabilities: bool,
) -> Vec<Finding> {
    let relative_path = fs_utils::display_path(root, path);
    scan_file_with_relative_path(
        path,
        &relative_path,
        max_file_size_kb,
        scan_secrets,
        scan_vulnerabilities,
    )
    .findings
}

/// Scan a canonical contained file while preserving its caller-validated
/// lexical identity in findings.
pub fn scan_file_with_relative_path(
    path: &Path,
    relative_path: &str,
    max_file_size_kb: u64,
    scan_secrets: bool,
    scan_vulnerabilities: bool,
) -> ScanFileOutcome {
    scan_file_with_relative_path_and_limit(
        path,
        relative_path,
        max_file_size_kb,
        scan_secrets,
        scan_vulnerabilities,
        MAX_FINDINGS_PER_FILE,
    )
}

fn scan_file_with_relative_path_and_limit(
    path: &Path,
    relative_path: &str,
    max_file_size_kb: u64,
    scan_secrets: bool,
    scan_vulnerabilities: bool,
    max_findings: usize,
) -> ScanFileOutcome {
    scan_file_in_project_and_limit(
        path,
        relative_path,
        max_file_size_kb,
        scan_secrets,
        scan_vulnerabilities,
        &config_values::ProjectConfig::default(),
        max_findings,
        &rulepacks::AppliedRulePacks::empty(),
    )
}

/// Scan one file with the target's own configuration available.
///
/// Some rules cannot decide from the file in front of them: the digest
/// algorithm a servlet uses is frequently a key in a `.properties` file
/// somewhere else in the same project. `config` carries what those files say;
/// an empty one simply means no rule that needs it will fire.
pub fn scan_file_in_project(
    path: &Path,
    relative_path: &str,
    max_file_size_kb: u64,
    scan_secrets: bool,
    scan_vulnerabilities: bool,
    config: &config_values::ProjectConfig,
) -> ScanFileOutcome {
    scan_file_in_project_with_packs(
        path,
        relative_path,
        max_file_size_kb,
        scan_secrets,
        scan_vulnerabilities,
        config,
        &rulepacks::AppliedRulePacks::empty(),
    )
}

/// The same scan with installed rule packs applied: every enabled pack's
/// text-engine rules run beside the built-ins under the same budgets.
pub fn scan_file_in_project_with_packs(
    path: &Path,
    relative_path: &str,
    max_file_size_kb: u64,
    scan_secrets: bool,
    scan_vulnerabilities: bool,
    config: &config_values::ProjectConfig,
    packs: &rulepacks::AppliedRulePacks,
) -> ScanFileOutcome {
    scan_file_in_project_and_limit(
        path,
        relative_path,
        max_file_size_kb,
        scan_secrets,
        scan_vulnerabilities,
        config,
        MAX_FINDINGS_PER_FILE,
        packs,
    )
}

#[allow(clippy::too_many_arguments)]
fn scan_file_in_project_and_limit(
    path: &Path,
    relative_path: &str,
    max_file_size_kb: u64,
    scan_secrets: bool,
    scan_vulnerabilities: bool,
    config: &config_values::ProjectConfig,
    max_findings: usize,
    packs: &rulepacks::AppliedRulePacks,
) -> ScanFileOutcome {
    let max_bytes = max_file_size_kb.saturating_mul(1024);
    let content = match fs_utils::read_text_file(path, max_bytes) {
        Some(c) => c,
        None => return ScanFileOutcome::skipped(),
    };
    let starts = fs_utils::line_starts(&content);
    let rel = relative_path.to_string();
    let mut findings = Vec::new();
    let mut covered_families = Vec::new();
    let mut coverage_warnings = Vec::new();
    // Parsed at most once and shared by both engines, so a scan and the
    // benchmark cannot disagree about what counts as a comment. Parsed only
    // when something asks: the tree qualifies matches, and most files have
    // none, so most files are never parsed. Parsing costs more than all the
    // matching, so this is where a scan's time goes or does not.
    let detected_language = fs_utils::detect_language(path).unwrap_or("");
    let parsed =
        std::cell::LazyCell::new(|| syntax::parse_for_path(&rel, &content, detected_language));
    let (raw_secret_hits, secret_hit_overflow) =
        secrets::scan_content_bounded(&content, max_findings.saturating_add(1));
    let secret_hits: Vec<_> = raw_secret_hits
        .into_iter()
        .filter(|hit| secret_hit_is_reportable(&parsed, hit))
        .collect();
    if secret_hit_overflow || secret_hits.len() > max_findings {
        // Secrets are findings here too, and a file holding more of them than
        // the budget is reported as over it, as it always was.
        if scan_secrets {
            return ScanFileOutcome {
                findings: Vec::new(),
                covered_families: vec!["secret".to_string()],
                limit_error: Some(FindingLimitError::PerFile {
                    limit: max_findings,
                }),
                coverage_warnings: Vec::new(),
            };
        }
    }
    // Nobody asked for secrets: they are read only to keep credentials out of
    // the evidence of the other findings. Every value the bounded read reached
    // is redacted, however many; what the file holds beyond it is not, and
    // then the warning says where redaction stopped.
    if scan_vulnerabilities && secret_hit_overflow {
        coverage_warnings.push(format!(
            "{rel}: secret scanning is off, and the file holds more secret-shaped values than \
             were read; redaction covered only the first {}, so the evidence of a finding may \
             contain a credential",
            secret_hits.len()
        ));
    }
    let secret_values = secret_redaction_values(&secret_hits);
    // Walked once, and only for a file that actually produced a finding: the
    // tree walk is wasted on the overwhelming majority of files that yield
    // nothing.
    let test_regions = std::cell::OnceCell::new();
    let in_test_region = |offset: usize| -> bool {
        test_regions
            .get_or_init(|| parsed.test_regions(&content, detected_language))
            .iter()
            .any(|region| region.contains(&offset))
    };

    if scan_secrets {
        covered_families.push("secret".to_string());
        for hit in &secret_hits {
            let rule = &secrets::SECRET_RULES[hit.rule_index];
            let (line, col) = fs_utils::line_col(&starts, hit.offset);
            let context = fs_utils::context_lines(&content, &starts, line - 1, 2);
            let match_text = secrets::truncate(
                &redact_detected_secrets(&hit.match_text, &secret_values),
                240,
            );
            let context = redact_detected_secrets(&context, &secret_values);
            findings.push(Finding {
                id: uuid::Uuid::new_v4().to_string(),
                category: "secret".into(),
                rule_id: rule.id.into(),
                rule_name: rule.name.into(),
                severity: hit.severity.into(),
                title: rule.name.into(),
                description: rule.description.into(),
                file_path: rel.clone(),
                line,
                column: col,
                match_text,
                context,
                language: String::new(),
                cwe_exploited: false,
                cwe_exploited_count: 0,
                cwe: None,
                recommendation: rule.recommendation.into(),
                entropy: Some(hit.entropy),
                verified: None,
                // Secret matches are checked against the tree for comments
                // only; a credential in a string literal is the normal case.
                analysis: if parsed.spans().analyzed() {
                    crate::models::AnalysisTier::Syntax
                } else {
                    crate::models::AnalysisTier::Text
                },
                // A secret is a literal, not a call argument; there is no sink
                // for the dataflow analysis to reason about.
                analysis_gates: Vec::new(),
                observation_run_id: String::new(),
                resolved_by_run_id: None,
                fingerprint_version: 0,
                fingerprint: String::new(),
                in_test_region: in_test_region(hit.offset),
                scope: None,
                scope_reason: None,
                review: None,
                review_history: Vec::new(),
                diff_status: None,
            });
        }
    }

    if scan_vulnerabilities {
        if let Some(lang) = fs_utils::detect_language(path) {
            covered_families.push("vulnerability".to_string());
            // A grammar this build does not carry is not a silent downgrade:
            // name the language and the feature a full build would need, so the
            // run can say it was not fully evaluated rather than claim clean.
            if let Some(feature) = syntax::grammar_feature(lang) {
                if !syntax::is_supported(lang) {
                    coverage_warnings.push(format!(
                        "{rel}: language \"{lang}\" is not parsed by this build (enable the \
                         `{feature}` feature); findings stand on text alone and their dataflow \
                         analysis is unknown"
                    ));
                }
            }
            let (mut hits, pattern_hit_overflow) = patterns::scan_content_bounded_with_syntax(
                &content,
                lang,
                max_findings.saturating_add(1),
                || parsed.spans(),
            );
            if pattern_hit_overflow {
                return ScanFileOutcome {
                    findings: Vec::new(),
                    covered_families,
                    limit_error: Some(FindingLimitError::PerFile {
                        limit: max_findings,
                    }),
                    coverage_warnings: Vec::new(),
                };
            }
            // One nested expression is one defect, not one per constructor.
            // Drop out-of-argument regex spans first, so a safe outer call
            // cannot suppress an unsafe SQL call nested in its parameters.
            hits.retain(|hit| pattern_hit_stays_in_sink(&parsed, hit));
            hits.retain(|hit| workflow_hit_in_script(&content, hit));
            // Fewer than two hits have nothing to deduplicate against, and
            // asking would parse a file that matched nothing.
            if hits.len() > 1 {
                parsed.drop_nested_duplicates(&mut hits);
            }
            for hit in hits {
                // A rule matching inside a comment or a string literal is
                // describing code rather than being it — the single largest
                // false-positive class the corpus measured.
                if !parsed.spans().allows_code_match(hit.offset) {
                    continue;
                }
                // A sink whose argument is provably a constant, or sanitized
                // for this weakness, is not a finding: nobody can choose the
                // value that reaches it.
                let assessment = assess_sink(&parsed, &content, &hit, config);
                if !assessment.reportable {
                    continue;
                }
                if findings.len() >= max_findings {
                    return ScanFileOutcome {
                        findings: Vec::new(),
                        covered_families,
                        limit_error: Some(FindingLimitError::PerFile {
                            limit: max_findings,
                        }),
                        coverage_warnings: Vec::new(),
                    };
                }
                let rule = &patterns::SOURCE_RULES[hit.rule_index];
                let (line, col) = fs_utils::line_col(&starts, hit.offset);
                let context = fs_utils::context_lines(&content, &starts, line - 1, 2);
                findings.push(Finding {
                    id: uuid::Uuid::new_v4().to_string(),
                    category: "vulnerability".into(),
                    rule_id: rule.id.into(),
                    rule_name: rule.name.into(),
                    severity: rule.severity.into(),
                    title: rule.name.into(),
                    description: rule.message.into(),
                    file_path: rel.clone(),
                    line,
                    column: col,
                    match_text: secrets::truncate(
                        &redact_detected_secrets(&hit.match_text, &secret_values),
                        240,
                    ),
                    context: redact_detected_secrets(&context, &secret_values),
                    language: lang.into(),
                    cwe_exploited: false,
                    cwe_exploited_count: 0,
                    cwe: Some(rule.cwe.into()),
                    recommendation: rule.recommendation.into(),
                    entropy: None,
                    verified: None,
                    analysis: assessment.analysis,
                    analysis_gates: assessment.gates.clone(),
                    observation_run_id: String::new(),
                    resolved_by_run_id: None,
                    fingerprint_version: 0,
                    fingerprint: String::new(),
                    in_test_region: in_test_region(hit.offset),
                    scope: None,
                    scope_reason: None,
                    review: None,
                    review_history: Vec::new(),
                    diff_status: None,
                });
            }
        }
    }

    if !packs.is_empty() {
        let pack_findings = packs.scan_with_context(
            &content,
            &rel,
            detected_language,
            &|offset| parsed.spans().allows_secret_match(offset),
            &|offset| parsed.spans().allows_code_match(offset),
            &in_test_region,
            scan_secrets,
            scan_vulnerabilities,
        );
        if findings.len() + pack_findings.len() > max_findings {
            return ScanFileOutcome {
                findings: Vec::new(),
                covered_families,
                limit_error: Some(FindingLimitError::PerFile {
                    limit: max_findings,
                }),
                coverage_warnings: Vec::new(),
            };
        }
        findings.extend(pack_findings);
    }

    ScanFileOutcome {
        findings,
        covered_families,
        limit_error: None,
        coverage_warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::config_values::ProjectConfig;
    use super::{
        redact_secrets_in_text, scan_file_in_project, scan_file_with_relative_path,
        scan_file_with_relative_path_and_limit, FindingLimitError,
    };

    const CANARY: &str = "oxaudit-secret-canary-7D4zP9q2";

    #[test]
    fn external_origin_sinks_are_reported_unknown_without_a_grammar() {
        // With no tree there is no way to prove where the URL came from, so
        // the CWE-918 sink must stand and be reported as `Unknown` rather than
        // silently dropped. "brainfuck" has no grammar in any build, which is
        // the same un-analysed state a stripped build produces for JavaScript.
        let source = "function f(req) { fetch(req.url); }\n";
        let hit = super::patterns::PatternHit {
            rule_index: super::patterns::SOURCE_RULES
                .iter()
                .position(|rule| rule.id == "js-ssrf")
                .expect("js-ssrf rule"),
            offset: source.find("fetch(").expect("fetch call"),
            match_text: "fetch(".into(),
        };
        let parsed = crate::scanners::syntax::parse(source, "brainfuck");
        assert!(!parsed.spans().analyzed());
        let assessment = super::assess_sink(&parsed, source, &hit, &ProjectConfig::default());
        assert!(
            assessment.reportable,
            "external-origin sink must not be dropped without a grammar"
        );
        assert_eq!(assessment.analysis, crate::models::AnalysisTier::Unknown);
        assert!(assessment
            .gates
            .iter()
            .any(|note| note.verdict == crate::triage::gates::GateVerdict::Unknown));
    }

    #[cfg(not(feature = "grammar-go"))]
    #[test]
    fn a_file_in_a_language_this_build_cannot_parse_is_unknown_and_warns() {
        // Drives the full scanner entry point with the go grammar compiled
        // out: the external-origin sink must be reported as `Unknown` and the
        // outcome must carry a coverage warning naming the missing feature.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("server.go");
        std::fs::write(
            &path,
            "package main\nimport \"net/http\"\nfunc handler(r *http.Request) { http.Get(r.FormValue(\"url\")) }\n",
        )
        .unwrap();
        let outcome = scan_file_in_project(
            &path,
            "server.go",
            64,
            false,
            true,
            &ProjectConfig::default(),
        );
        let ssrf = outcome
            .findings
            .iter()
            .find(|finding| finding.rule_id == "go-ssrf")
            .expect("go-ssrf reported");
        assert_eq!(ssrf.analysis, crate::models::AnalysisTier::Unknown);
        assert!(
            outcome
                .coverage_warnings
                .iter()
                .any(|warning| warning.contains("grammar-go") && warning.contains("go")),
            "{:?}",
            outcome.coverage_warnings
        );
    }

    #[cfg(feature = "grammar-rust")]
    #[test]
    fn rust_sql_markers_inside_literals_and_comments_are_not_construction() {
        for source in [
            r#"fn f() { let values = vec![query(Some("Debian:12"), "libc6", "2.36-9+deb12u3")]; }"#,
            r##"fn f() { vec![query(r#"version+format!write!"#)]; }"##,
            r#"fn f() { vec![query("escaped \"+\" version")]; }"#,
            r#"fn f() { vec![query(value /* + format! write! */)]; }"#,
        ] {
            assert!(
                !super::benchmark_observations(source, "rust", true, false)
                    .iter()
                    .any(|(rule, _)| *rule == "rs-sql-format"),
                "literal/comment marker was reported: {source}"
            );
        }
    }

    #[test]
    fn rust_sql_real_construction_after_literal_markers_is_retained() {
        for source in [
            r#"fn f(input: &str) { vec![query("SELECT 'a+b' WHERE id=".to_owned() + input)]; }"#,
            r##"fn f(input: &str) { vec![query(r#"SELECT '+' WHERE id="#.to_owned() + input)]; }"##,
            r#"fn f(input: &str) { vec![query(/* + */ format!("SELECT {input}"))]; }"#,
            r#"fn f(input: &str) { vec![query(format!("SELECT '+' WHERE id={input}"))]; }"#,
            r#"fn f(conn: Connection, input: &str) { conn.execute("SELECT '+'", [conn.execute(&format!("SELECT {input}"), [])?]); }"#,
        ] {
            assert!(
                super::benchmark_observations(source, "rust", true, false)
                    .iter()
                    .any(|(rule, _)| *rule == "rs-sql-format"),
                "actual SQL construction was missed: {source}"
            );
        }
    }

    #[test]
    fn rust_sql_unicode_literals_preserve_the_rule_character_budget() {
        let source = format!(
            "fn f(input: &str) {{ query(&(\"SELECT {} WHERE id=\".to_owned() + input)); }}",
            "猫".repeat(60)
        );
        assert!(super::benchmark_observations(&source, "rust", true, false)
            .iter()
            .any(|(rule, _)| *rule == "rs-sql-format"));
    }

    #[cfg(feature = "grammar-rust")]
    #[test]
    fn rust_sql_masking_keeps_original_match_text_and_byte_location() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("query.rs");
        std::fs::write(
            &path,
            "fn f(input: &str) {\n    vec![query(\"SELECT '猫+' WHERE id=\".to_owned() + input)];\n}",
        )
        .unwrap();
        let findings = scan_file_with_relative_path(&path, "query.rs", 64, false, true).findings;
        let sql: Vec<_> = findings
            .iter()
            .filter(|finding| finding.rule_id == "rs-sql-format")
            .collect();
        assert_eq!(sql.len(), 1);
        assert_eq!((sql[0].line, sql[0].column), (2, 10));
        assert_eq!(
            sql[0].match_text,
            "query(\"SELECT '猫+' WHERE id=\".to_owned() +"
        );
    }

    #[test]
    fn rust_sql_without_syntax_retains_text_only_candidates() {
        let source = r#"fn f() { vec![query("version+suffix")]; }"#;
        let parsed = super::syntax::parse(source, "unsupported");
        let (hits, overflow) =
            super::patterns::scan_content_bounded_with_syntax(source, "rust", 10, || {
                parsed.spans()
            });
        assert!(!overflow);
        assert!(hits
            .iter()
            .any(|hit| { super::patterns::SOURCE_RULES[hit.rule_index].id == "rs-sql-format" }));
    }

    #[cfg(feature = "grammar-rust")]
    #[test]
    fn rust_match_pattern_labels_are_not_credential_assignments() {
        let source = r#"fn provider(rule: &str) {
            match rule {
                "github-token" | "github-fine-grained-token" => (),
                _ => (),
            }
        }"#;
        assert!(super::benchmark_observations(source, "rust", false, true).is_empty());
    }

    #[test]
    fn rust_match_arm_credentials_and_call_arguments_remain_reported() {
        for source in [
            r#"fn f(rule: &str) { match rule { "github-token" | "another-label" => { let token = "7Gk9Qz2Mp4Xt8Va6"; }, _ => () } }"#,
            r#"fn f() { set_password("7Gk9Qz2Mp4Xt8Va6"); }"#,
            r#"fn f() { Secret::secret("7Gk9Qz2Mp4Xt8Va6"); }"#,
            r#"fn f() { let password = "credential material"; }"#,
            r#"fn f(value: &str) { match value { "token = '7Gk9Qz2Mp4Xt8Va6'" | "other" => (), _ => () } }"#,
            r#"fn f(value: &str) { match value { "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890" | "other" => (), _ => () } }"#,
        ] {
            assert!(
                !super::benchmark_observations(source, "rust", false, true).is_empty(),
                "hardcoded credential was missed: {source}"
            );
        }
    }

    #[test]
    fn rust_sql_formatting_must_occur_in_the_statement_argument() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("query.rs");
        for source in [
            r#"fn execute(on_progress: Arc<dyn Fn(String) + Send + Sync>) {}"#,
            r#"fn safe(conn: Connection, id: String) {
                conn.execute("DELETE FROM users WHERE id = ?1", params![id])
                    .map_err(|error| format!("query failed: {error}"));
            }"#,
            r#"fn safe(stmt: Statement, id: String) {
                stmt.execute(params![id]).map_err(|error| format!("query failed: {error}"));
            }"#,
            r#"fn safe(conn: Connection, id: String) {
                conn.execute("DELETE FROM users WHERE id = ?1", params![format!("{id}")]);
            }"#,
        ] {
            std::fs::write(&path, source).unwrap();
            assert!(
                !scan_file_with_relative_path(&path, "query.rs", 64, false, true)
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == "rs-sql-format"),
                "parameterized statement was reported: {source}"
            );
        }
        for source in [
            r#"fn unsafe_query(conn: Connection, id: String) {
                conn.execute(&format!("DELETE FROM users WHERE id = {id}"), [])
                    .map_err(|error| format!("query failed: {error}"));
            }"#,
            r#"fn unsafe_query(conn: Connection, id: String) {
                conn.execute(&(String::from("DELETE FROM users WHERE id = ") + &id), []);
            }"#,
            r#"fn unsafe_query(conn: Connection, id: String) {
                conn.execute("INSERT INTO log(count) VALUES (?1)",
                    [conn.execute(&format!("DELETE FROM users WHERE id = '{id}'"), [])? as i64]);
            }"#,
            r#"fn unsafe_query(conn: Connection, id: String) {
                conn.execute("DELETE FROM users WHERE id = ?1", params![id]).map_err(|error| {
                    conn.execute(&format!("DELETE FROM audit WHERE id = '{id}'"), []);
                    error
                });
            }"#,
        ] {
            std::fs::write(&path, source).unwrap();
            assert!(
                scan_file_with_relative_path(&path, "query.rs", 64, false, true)
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == "rs-sql-format"),
                "statement construction was missed: {source}"
            );
        }
    }

    #[test]
    fn conditional_labels_are_not_credential_assignments() {
        let directory = tempfile::tempdir().unwrap();
        for (name, source) in [
            (
                "labels.js",
                r#"function family(path) { return path.includes('/secrets/') ? "secret" : "source-pattern"; }"#,
            ),
            (
                "labels.tsx",
                r#"function Label({ secret }) { return <span>{secret ? "Secret" : "Vulnerability"}</span>; }"#,
            ),
        ] {
            let path = directory.path().join(name);
            std::fs::write(&path, source).unwrap();
            assert!(
                scan_file_with_relative_path(&path, name, 64, true, false)
                    .findings
                    .is_empty(),
                "label was reported as a credential: {source}"
            );
        }
        let path = directory.path().join("credentials.js");
        std::fs::write(
            &path,
            r#"const config = choice ? {"secret": "7Gk9Qz2Mp4Xt8Va6"} : {};"#,
        )
        .unwrap();
        let findings =
            scan_file_with_relative_path(&path, "credentials.js", 64, true, false).findings;
        // One credential, one finding: the JSON-field rule names it and the
        // generic password rule, which matched the same value, yields to it.
        let reported: Vec<&str> = findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert_eq!(reported, ["json-credential"]);
        for (key, rule) in [
            ("password", "generic-password"),
            ("token", "generic-api-key"),
        ] {
            std::fs::write(
                &path,
                format!(
                    r#"function choose({key}) {{ return {key} ? {key} : "7Gk9Qz2Mp4Xt8Va6"; }}"#
                ),
            )
            .unwrap();
            assert!(
                scan_file_with_relative_path(&path, "credentials.js", 64, true, false)
                    .findings
                    .iter()
                    .any(|finding| finding.rule_id == rule),
                "hardcoded {key} fallback was missed"
            );
        }
    }

    #[test]
    fn arbitrary_tool_text_uses_the_scanner_secret_redaction_rules() {
        let source = format!("token = \"{CANARY}\";\nkeep this explanation");

        let safe = redact_secrets_in_text(&source);

        assert!(!safe.contains(CANARY));
        assert!(safe.contains("[REDACTED]"));
        assert!(safe.contains("keep this explanation"));
    }

    #[test]
    fn a_file_that_exceeds_its_finding_budget_reports_overflow() {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let path = directory.path().join("secrets.js");
        std::fs::write(
            &path,
            [
                "const one = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890';",
                "const two = 'ghp_1234567890ABCDEFGHIJKLMNOPQRSTUVWXYZ';",
                "const three = 'ghp_ABCDEFGHIJ1234567890KLMNOPQRSTUVWXYZ';",
            ]
            .join("\n"),
        )
        .expect("fixture");

        let outcome =
            scan_file_with_relative_path_and_limit(&path, "secrets.js", 64, true, false, 2);

        assert_eq!(
            outcome.limit_error,
            Some(FindingLimitError::PerFile { limit: 2 })
        );
        assert!(outcome
            .limit_error
            .expect("finding limit")
            .to_string()
            .contains("narrow the scan"));
    }

    #[test]
    fn a_secret_overflow_with_secrets_disabled_keeps_the_other_findings() {
        // With secret scanning off, the secret pass runs only to keep
        // credentials out of the evidence of the other findings. A file with
        // more credentials than the budget still has its vulnerabilities. The
        // bounded read reaches three of the four, so the warning names three.
        let directory = tempfile::tempdir().expect("temporary source directory");
        let path = directory.path().join("handler.py");
        let mut source = String::from("import os\nos.system(input())\n");
        for n in 0..4 {
            source.push_str(&format!("k{n} = \"AKIA{n:015}A\"\n"));
        }
        std::fs::write(&path, &source).expect("fixture");

        let outcome =
            scan_file_with_relative_path_and_limit(&path, "handler.py", 64, false, true, 2);

        assert_eq!(outcome.limit_error, None);
        let reported: Vec<&str> = outcome
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        assert_eq!(reported, ["py-os-system"]);
        assert!(
            outcome.coverage_warnings.iter().any(|warning| {
                warning.starts_with("handler.py:")
                    && warning.contains("redaction covered only the first 3")
            }),
            "{:?}",
            outcome.coverage_warnings
        );

        // With secrets on, the file is over budget, as it always was.
        let outcome =
            scan_file_with_relative_path_and_limit(&path, "handler.py", 64, true, true, 2);
        assert_eq!(
            outcome.limit_error,
            Some(FindingLimitError::PerFile { limit: 2 })
        );
        assert!(outcome.findings.is_empty());
    }

    #[test]
    fn a_file_full_of_credentials_keeps_its_vulnerability_when_secrets_are_off() {
        // The bounded read reaches `MAX + 1` values, and every one it reaches
        // is redacted: a warning that redaction stopped would be false. Past
        // that, the warning says where redaction stopped.
        let credentials = super::MAX_FINDINGS_PER_FILE + 1;
        for (unreached, redacted) in [(0_usize, None), (1, Some(credentials))] {
            let directory = tempfile::tempdir().expect("temporary source directory");
            let path = directory.path().join("handler.py");
            let mut source = String::from("import os\nos.system(input())\n");
            for n in 0..super::MAX_FINDINGS_PER_FILE + 1 + unreached {
                source.push_str(&format!("k{n} = \"AKIA{n:015}A\"\n"));
            }
            std::fs::write(&path, &source).expect("fixture");

            let outcome = scan_file_with_relative_path(&path, "handler.py", 1024, false, true);

            assert_eq!(outcome.limit_error, None);
            assert!(outcome
                .findings
                .iter()
                .any(|finding| finding.rule_id == "py-os-system"));
            let warning = outcome.coverage_warnings.iter().find(|warning| {
                warning.starts_with("handler.py:")
                    && warning.contains("redaction covered only the first")
            });
            assert_eq!(
                warning.is_some(),
                redacted.is_some(),
                "{:?}",
                outcome.coverage_warnings
            );
            if let (Some(warning), Some(redacted)) = (warning, redacted) {
                assert!(
                    warning.contains(&format!("only the first {redacted}")),
                    "{warning}"
                );
            }
        }
    }

    #[cfg(feature = "grammar-php")]
    #[test]
    fn a_php_closure_parameter_reaching_a_shell_sink_is_reported() {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let path = directory.path().join("index.php");
        for source in [
            "<?php\n$b = function ($cmd) { system($cmd); };\n",
            "<?php\n$b = fn($cmd) => system($cmd);\n",
        ] {
            std::fs::write(&path, source).expect("fixture");
            let findings =
                scan_file_with_relative_path(&path, "index.php", 64, false, true).findings;
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.rule_id == "php-shell"),
                "{source}"
            );
        }
        // The closure's parameter is its own, and a sink it never reaches
        // is given a constant.
        std::fs::write(&path, "<?php\n$b = function ($cmd) { system('ls'); };\n").expect("fixture");
        assert!(
            scan_file_with_relative_path(&path, "index.php", 64, false, true)
                .findings
                .is_empty()
        );
    }

    #[cfg(feature = "grammar-javascript")]
    #[test]
    fn a_bracketed_request_value_is_judged_like_a_dotted_one() {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let path = directory.path().join("app.js");
        for source in [
            "app.get('/', (req, res) => { res.send(req['query']['name']); });\n",
            "app.get('/', (req, res) => { res.send((req.query.name)); });\n",
        ] {
            std::fs::write(&path, source).expect("fixture");
            let findings = scan_file_with_relative_path(&path, "app.js", 64, false, true).findings;
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.rule_id == "js-reflected-xss"),
                "{source}"
            );
        }
        for source in [
            "app.get('/', (req, res) => { res.send(req[\"body\"]); });\n",
            "app.get('/', (req, res) => { res.send(req['body']); });\n",
            "app.get('/', (req, res) => { res.send((req.body)); });\n",
        ] {
            std::fs::write(&path, source).expect("fixture");
            let findings = scan_file_with_relative_path(&path, "app.js", 64, false, true).findings;
            assert!(findings.is_empty(), "{source}: {findings:?}");
        }
    }

    #[test]
    fn aggregate_finding_budget_rejects_the_first_overflow() {
        assert_eq!(
            super::ensure_run_finding_budget(2, 1, 2),
            Err(FindingLimitError::PerRun { limit: 2 })
        );
        assert_eq!(super::ensure_run_finding_budget(1, 1, 2), Ok(()));
        assert!(FindingLimitError::PerRun { limit: 2 }
            .to_string()
            .contains("narrow the scan"));
    }

    #[test]
    fn scanner_retains_all_thirty_matches_for_one_rule() {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let source_path = directory.path().join("credentials.txt");
        let source = (0..30)
            .map(|_| format!("token = \"{CANARY}\";"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&source_path, source).expect("secret fixture");

        let outcome =
            scan_file_with_relative_path(&source_path, "credentials.txt", 64, true, false);
        let matching = outcome
            .findings
            .iter()
            .filter(|finding| finding.rule_id == "generic-api-key")
            .count();

        assert_eq!(matching, 30);
    }

    #[test]
    fn readable_text_reports_only_enabled_supported_families() {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let javascript = directory.path().join("app.js");
        let text = directory.path().join("notes.txt");
        std::fs::write(&javascript, "eval(input);\n").expect("javascript fixture");
        std::fs::write(&text, "ordinary text\n").expect("text fixture");

        let both = scan_file_with_relative_path(&javascript, "app.js", 64, true, true);
        let unsupported = scan_file_with_relative_path(&text, "notes.txt", 64, false, true);
        let disabled = scan_file_with_relative_path(&javascript, "app.js", 64, false, false);

        assert_eq!(both.covered_families, ["secret", "vulnerability"]);
        assert!(unsupported.covered_families.is_empty());
        assert!(disabled.covered_families.is_empty());
    }

    #[test]
    fn committed_quality_corpus_passes_the_real_scanner_paths() {
        let suite: oxaudit_benchmark::BenchmarkSuite = serde_json::from_str(include_str!(
            "../../../benchmarks/ground-truth/source-smoke/suite.json"
        ))
        .expect("committed suite");
        for target in &suite.targets {
            let content = match target.input_path.as_str() {
                "positive.js" => {
                    include_str!("../../../benchmarks/ground-truth/source-smoke/positive.js")
                }
                "negative.js" => {
                    include_str!("../../../benchmarks/ground-truth/source-smoke/negative.js")
                }
                "python-shell-positive.py" => include_str!(
                    "../../../benchmarks/ground-truth/source-smoke/python-shell-positive.py"
                ),
                "python-shell-negative.py" => include_str!(
                    "../../../benchmarks/ground-truth/source-smoke/python-shell-negative.py"
                ),
                "c-strcpy-positive.c" => include_str!(
                    "../../../benchmarks/ground-truth/source-smoke/c-strcpy-positive.c"
                ),
                "c-strcpy-negative.c" => include_str!(
                    "../../../benchmarks/ground-truth/source-smoke/c-strcpy-negative.c"
                ),
                "go-md5-positive.go" => {
                    include_str!("../../../benchmarks/ground-truth/source-smoke/go-md5-positive.go")
                }
                "go-md5-negative.go" => {
                    include_str!("../../../benchmarks/ground-truth/source-smoke/go-md5-negative.go")
                }
                "generic-api-key-positive.txt" => include_str!(
                    "../../../benchmarks/ground-truth/source-smoke/generic-api-key-positive.txt"
                ),
                "generic-api-key-negative.txt" => include_str!(
                    "../../../benchmarks/ground-truth/source-smoke/generic-api-key-negative.txt"
                ),
                path => panic!("unwired committed fixture {path}"),
            };
            let observations = super::benchmark_observations(
                content,
                target.language.as_deref().unwrap_or(""),
                target
                    .scanner_families
                    .iter()
                    .any(|family| family == "source-pattern"),
                target
                    .scanner_families
                    .iter()
                    .any(|family| family == "secret"),
            )
            .into_iter()
            .map(
                |(rule_id, evidence_kind)| oxaudit_benchmark::ActualObservation {
                    identity: oxaudit_benchmark::ObservationIdentity {
                        rule_id: rule_id.into(),
                        artifact_path: target.input_path.clone(),
                    },
                    evidence_kind: evidence_kind.into(),
                },
            )
            .collect();
            let result = oxaudit_benchmark::judge(
                target,
                oxaudit_benchmark::ExecutionResult {
                    observations,
                    runtime_ms: 0,
                    peak_memory_bytes: None,
                },
            );
            assert_eq!(
                result.status,
                oxaudit_benchmark::TargetStatus::Passed,
                "{} failed: misses={:?}, unexpected={:?}",
                target.id,
                result.misses,
                result.unexpected
            );
        }
    }

    #[test]
    fn skipped_files_report_no_findings_or_coverage() {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let missing = directory.path().join("missing.js");
        let binary = directory.path().join("binary.js");
        let oversized = directory.path().join("oversized.js");
        std::fs::write(&binary, b"eval(input);\0binary").expect("binary fixture");
        std::fs::write(&oversized, "eval(input);\n").expect("oversized fixture");

        for outcome in [
            scan_file_with_relative_path(&missing, "missing.js", 64, true, true),
            scan_file_with_relative_path(&binary, "binary.js", 64, true, true),
            scan_file_with_relative_path(&oversized, "oversized.js", 0, true, true),
        ] {
            assert!(outcome.findings.is_empty());
            assert!(outcome.covered_families.is_empty());
        }
    }

    #[test]
    fn vulnerability_only_findings_redact_detected_credentials() {
        const PASSWORD_CANARY: &str = "VulnOnlyCanary-7D4zP9q2";
        let directory = tempfile::tempdir().expect("temporary source directory");
        let source_path = directory.path().join("app.js");
        std::fs::write(
            &source_path,
            format!("const password = \"{PASSWORD_CANARY}\";\n"),
        )
        .expect("hardcoded password fixture");

        let outcome = scan_file_with_relative_path(&source_path, "app.js", 64, false, true);

        assert_eq!(outcome.covered_families, ["vulnerability"]);
        assert!(outcome
            .findings
            .iter()
            .all(|finding| finding.category == "vulnerability"));
        let serialized = serde_json::to_string(&outcome.findings).expect("serializable findings");
        assert!(!serialized.contains(PASSWORD_CANARY));
        assert!(serialized.contains("[REDACTED]"));
    }

    /// Scan one source string and list the rules that fired.
    fn rules_firing(name: &str, source: &str) -> Vec<String> {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let path = directory.path().join(name);
        std::fs::write(&path, source).expect("fixture");
        let outcome = scan_file_with_relative_path(&path, name, 64, false, true);
        let mut rules: Vec<String> = outcome
            .findings
            .iter()
            .map(|finding| finding.rule_id.clone())
            .collect();
        rules.sort();
        rules
    }

    fn secret_rules_in_python(source: &str) -> Vec<&'static str> {
        super::benchmark_observations(source, "python", false, true)
            .into_iter()
            .map(|(rule, _)| rule)
            .collect()
    }

    #[test]
    fn prefixed_tokens_in_comments_are_reported() {
        // Built at test time so no credential-shaped literal sits in the tree.
        let token = format!("{}_{}", "ghp", "Zx9Qw3Rt7Yu1Io5Pa8Sd2Fg6Hj4Kl0Mn3Bv7");
        let rules = secret_rules_in_python(&format!("# old token = \"{token}\"\nDEBUG = False\n"));
        assert!(rules.contains(&"github-token"), "{rules:?}");
    }

    #[test]
    fn generic_passwords_in_comments_stay_suppressed() {
        let assignment = "password = \"Hq7Lm2Vx9Zr4Tp\"\n";
        // The same line as code is a finding, so the comment case below is
        // suppressed by the comment rule and not by anything else.
        assert!(secret_rules_in_python(assignment).contains(&"generic-password"));
        let rules = secret_rules_in_python(&format!("# {assignment}DEBUG = False\n"));
        assert!(!rules.contains(&"generic-password"), "{rules:?}");
    }

    /// Scan one source file beside one properties file, and list the rules
    /// that fired.
    fn rules_firing_with_config(name: &str, source: &str, properties: &str) -> Vec<String> {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let path = directory.path().join(name);
        std::fs::write(&path, source).expect("fixture");
        let config_path = directory.path().join("application.properties");
        std::fs::write(&config_path, properties).expect("properties");
        let config = ProjectConfig::from_paths([path.as_path(), config_path.as_path()]);
        let outcome = scan_file_in_project(&path, name, 64, false, true, &config);
        let mut rules: Vec<String> = outcome
            .findings
            .iter()
            .map(|finding| finding.rule_id.clone())
            .collect();
        rules.sort();
        rules
    }

    const DIGEST_FROM_CONFIG: &str = "import java.security.MessageDigest;\n\
        class Digest {\n\
        \x20 byte[] hash(java.util.Properties props, byte[] data) throws Exception {\n\
        \x20   String algorithm = props.getProperty(\"digest\", \"SHA-512\");\n\
        \x20   return MessageDigest.getInstance(algorithm).digest(data);\n\
        \x20 }\n\
        }\n";

    #[test]
    fn the_configured_algorithm_wins_over_the_default_written_in_the_source() {
        // This is the whole point of reading configuration: the source says
        // SHA-512 and the application computes MD5.
        let rules = rules_firing_with_config("Digest.java", DIGEST_FROM_CONFIG, "digest=MD5\n");
        assert!(
            rules.iter().any(|rule| rule == "java-configured-weak-hash"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_strong_configured_algorithm_is_not_reported() {
        let rules = rules_firing_with_config("Digest.java", DIGEST_FROM_CONFIG, "digest=SHA-256\n");
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn an_algorithm_no_configuration_names_is_not_reported() {
        // Without the key, the literal default is what the call returns, and
        // SHA-512 is not a finding. Nothing here may be guessed at.
        let rules = rules_firing_with_config("Digest.java", DIGEST_FROM_CONFIG, "other=MD5\n");
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn a_literal_weak_digest_is_reported_once_not_twice() {
        // `java-weak-hash` and `java-configured-weak-hash` match at the same
        // offset; the literal form supersedes.
        let rules = rules_firing(
            "Digest.java",
            "import java.security.MessageDigest;\n\
             class Digest {\n\
             \x20 byte[] hash(byte[] data) throws Exception {\n\
             \x20   return MessageDigest.getInstance(\"MD5\").digest(data);\n\
             \x20 }\n\
             }\n",
        );
        assert_eq!(rules, vec!["java-weak-hash".to_string()], "{rules:?}");
    }

    #[test]
    fn a_jdbc_template_receiver_makes_update_a_sql_sink() {
        // `update` alone is too ordinary a name to match on. On a JDBC
        // template it is a statement.
        let concatenated = "class Users {\n\
             \x20 void go(org.springframework.jdbc.core.JdbcTemplate jdbcTemplate,\n\
             \x20         javax.servlet.http.HttpServletRequest request) {\n\
             \x20   jdbcTemplate.update(\"DELETE FROM users WHERE n='\" + request.getParameter(\"n\") + \"'\");\n\
             \x20 }\n\
             }\n";
        assert!(
            rules_firing("Users.java", concatenated)
                .iter()
                .any(|rule| rule == "java-sql-helper"),
            "a template's update is a statement"
        );
        let ordinary = "class Users {\n\
             \x20 void go(Registry registry, javax.servlet.http.HttpServletRequest request) {\n\
             \x20   registry.update(request.getParameter(\"n\"));\n\
             \x20 }\n\
             }\n";
        assert!(
            !rules_firing("Users.java", ordinary)
                .iter()
                .any(|rule| rule == "java-sql-helper"),
            "anything else is just a method called update"
        );
    }

    #[test]
    fn a_nested_sink_of_one_rule_is_reported_once() {
        let rules = rules_firing(
            "Read.java",
            "import javax.servlet.http.HttpServletRequest;\n\
             class Read {\n\
             \x20 void go(HttpServletRequest request) throws Exception {\n\
             \x20   String path = \"/data/\" + request.getParameter(\"name\");\n\
             \x20   new java.io.FileInputStream(new java.io.File(path)).close();\n\
             \x20 }\n\
             }\n",
        );
        let reported = rules
            .iter()
            .filter(|rule| *rule == "java-path-traversal")
            .count();
        assert_eq!(reported, 1, "one statement, one finding: {rules:?}");
    }

    #[test]
    fn a_path_that_is_only_compared_is_not_a_traversal() {
        // Node's main-module test builds a path from argv and compares it;
        // no file is opened, so there is nothing to traverse.
        for source in [
            "import path from \"node:path\";\nimport { fileURLToPath } from \"node:url\";\n\
             if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();\n",
            "const path = require(\"path\");\nif ((path.resolve(process.argv[1])) !== __filename) process.exit(0);\n",
        ] {
            let rules = rules_firing("main.js", source);
            assert!(
                !rules.iter().any(|rule| rule == "js-path-traversal"),
                "{source}: {rules:?}"
            );
        }
    }

    #[test]
    fn a_path_built_from_argv_and_used_is_still_a_traversal() {
        // Every other use of the built path keeps the finding: passed to a
        // filesystem call, stored, or compared only after a further call.
        for source in [
            "const fs = require(\"fs\"), path = require(\"path\");\nfs.readFileSync(path.join(\"/data\", process.argv[2]));\n",
            "const path = require(\"path\");\nconst target = path.resolve(process.argv[2]);\nrequire(\"fs\").readFileSync(target);\n",
            "const path = require(\"path\");\nif (path.join(\"/data\", process.argv[2]).length === 3) open(path.join(\"/data\", process.argv[2]));\n",
        ] {
            let rules = rules_firing("main.js", source);
            assert!(
                rules.iter().any(|rule| rule == "js-path-traversal"),
                "{source}: {rules:?}"
            );
        }
    }

    #[test]
    fn the_outer_call_is_the_one_kept_when_sinks_nest() {
        // The inner constructor takes the constant root and the outer takes
        // the attacker's segment. Keeping the inner hit would report the safe
        // half of the expression and drop the unsafe one.
        let rules = rules_firing(
            "Read.java",
            "import javax.servlet.http.HttpServletRequest;\n\
             class Read {\n\
             \x20 java.io.File go(HttpServletRequest request) {\n\
             \x20   return new java.io.File(new java.io.File(\"/data\"), request.getParameter(\"n\"));\n\
             \x20 }\n\
             }\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-path-traversal"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_path_that_survives_a_containment_check_is_not_reported() {
        let rules = rules_firing(
            "Read.java",
            "import javax.servlet.http.HttpServletRequest;\n\
             class Read {\n\
             \x20 java.io.File go(HttpServletRequest request) throws Exception {\n\
             \x20   java.io.File f = new java.io.File(\"/data\", request.getParameter(\"n\"));\n\
             \x20   if (!f.getCanonicalPath().startsWith(\"/data/\")) throw new RuntimeException();\n\
             \x20   return f;\n\
             \x20 }\n\
             }\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-path-traversal"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_path_reached_only_through_a_parameter_is_not_reported() {
        // CWE-22 requires an inbound origin. Taking a path is what a file
        // helper does, and this is the trade that keeps the rule usable.
        let rules = rules_firing(
            "Read.java",
            "class Read {\n\
             \x20 java.io.File go(String name) {\n\
             \x20   return new java.io.File(\"/data/\" + name);\n\
             \x20 }\n\
             }\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-path-traversal"),
            "{rules:?}"
        );
    }

    #[test]
    fn xxe_is_reported_when_the_parser_is_left_at_its_defaults() {
        let rules = rules_firing(
            "Parse.java",
            "class Parse {\n  void go() throws Exception {\n    var f = DocumentBuilderFactory.newInstance();\n    f.newDocumentBuilder().parse(input);\n  }\n}\n",
        );
        assert!(rules.iter().any(|rule| rule == "java-xxe"), "{rules:?}");
    }

    #[test]
    fn xxe_is_not_reported_once_the_parser_is_hardened() {
        let rules = rules_firing(
            "Parse.java",
            "class Parse {\n  void go() throws Exception {\n    var f = DocumentBuilderFactory.newInstance();\n    f.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);\n    f.newDocumentBuilder().parse(input);\n  }\n}\n",
        );
        assert!(!rules.iter().any(|rule| rule == "java-xxe"), "{rules:?}");
    }

    #[test]
    fn a_comment_naming_the_fix_does_not_count_as_the_fix() {
        // The guard asks whether the hardening is *in the code*. A comment
        // mentioning `defusedxml` is a plan, not a mitigation — and this is
        // exactly how the mechanism first went wrong: a fixture's own comment
        // suppressed the finding it was written to prove.
        let rules = rules_firing(
            "parse.py",
            "# TODO: switch to defusedxml\nimport xml.sax\nparser = xml.sax.make_parser()\nparser.setFeature(feature_external_ges, True)\nparser.parse(path)\n",
        );
        assert!(rules.iter().any(|rule| rule == "py-xxe"), "{rules:?}");
    }

    #[test]
    fn python_parsers_are_reported_only_with_external_entities_on() {
        let plain = "import xml.etree.ElementTree as ET\nET.parse(path)\n";
        assert!(!rules_firing("parse.py", plain).contains(&"py-xxe".to_string()));
        let described = "# set feature_external_ges, True if needed\nimport xml.etree.ElementTree as ET\nET.parse(path)\n";
        assert!(!rules_firing("parse.py", described).contains(&"py-xxe".to_string()));
    }

    #[test]
    fn importing_the_safe_parser_does_count_as_the_fix() {
        let rules = rules_firing(
            "parse.py",
            "import defusedxml.ElementTree as ET\nET.parse(path)\n",
        );
        assert!(!rules.iter().any(|rule| rule == "py-xxe"), "{rules:?}");
    }

    #[test]
    fn a_docstring_naming_the_fix_does_not_count_as_the_fix() {
        // Only java-xxe's fix is spelled as a string literal (a feature URI);
        // for every other guarded rule a string is prose.
        let rules = rules_firing(
            "parse.py",
            "\"\"\"Untrusted XML goes through defusedxml before release.\"\"\"\nimport xml.sax\nparser = xml.sax.make_parser()\nparser.setFeature(feature_external_ges, True)\nparser.parse(path)\n",
        );
        assert!(rules.iter().any(|rule| rule == "py-xxe"), "{rules:?}");
    }

    // --------------------------------------------- newly grammared languages

    #[test]
    fn prose_about_a_sink_is_not_a_sink_in_php_ruby_and_c() {
        // These four languages shipped rules with no grammar behind them, so
        // every one of these fired. None of these files contain a live call.
        let cases = [
            (
                "a.php",
                "<?php\n// Never call eval($_GET['x']) here.\n# exec($cmd) was removed.\n$n = \"do not use system($cmd)\";\n",
            ),
            (
                "b.rb",
                "# Avoid eval(params[:x]).\n=begin\nMarshal.load(untrusted) was removed.\n=end\nN = \"never call system(cmd)\"\n",
            ),
            (
                "c.c",
                "/* strcpy(dst, src) is banned. */\n// gets(buf) must never appear.\nconst char *N = \"no sprintf(buf, fmt)\";\n",
            ),
            (
                "d.cpp",
                "// strcat(a, b) is banned.\nauto n = R\"(never call gets(buf))\";\n",
            ),
        ];
        for (name, source) in cases {
            assert_eq!(rules_firing(name, source), Vec::<String>::new(), "{name}");
        }
    }

    #[test]
    fn real_calls_in_those_languages_are_still_reported() {
        // The counterpart: suppression must not have swallowed the language.
        assert!(
            rules_firing("a.php", "<?php\nfunction f($r) { return eval($r['x']); }\n")
                .iter()
                .any(|rule| rule == "php-eval")
        );
        assert!(
            rules_firing("b.rb", "def f(params)\n  eval(params[:x])\nend\n")
                .iter()
                .any(|rule| rule == "rb-eval")
        );
        assert!(
            rules_firing("c.c", "void f(char *d, char **v) { strcpy(d, v[1]); }\n")
                .iter()
                .any(|rule| rule == "c-strcpy")
        );
    }

    #[test]
    fn an_argument_vector_is_not_a_shell_sink() {
        // The rule's own remediation says to use an argument array. Reporting
        // that form reports the fix as the defect.
        let argv = rules_firing("r.rb", "def f(d)\n  system(\"tar\", \"-czf\", d)\nend\n");
        assert!(!argv.iter().any(|rule| rule == "rb-system"), "{argv:?}");

        let shell = rules_firing("r.rb", "def f(d)\n  system(\"tar -czf #{d}\")\nend\n");
        assert!(shell.iter().any(|rule| rule == "rb-system"), "{shell:?}");
    }

    #[test]
    fn the_argv_exemption_does_not_leak_to_other_languages() {
        // C's system() takes exactly one argument and is a shell sink whatever
        // it is given, so nothing about argument shape may excuse it.
        let rules = rules_firing(
            "c.c",
            "#include <stdlib.h>\nvoid f(char **v) { system(v[1]); }\n",
        );
        assert!(rules.iter().any(|rule| rule == "c-system"), "{rules:?}");
    }

    // ------------------------------------------------ C#, Kotlin, and Swift

    #[test]
    fn prose_about_a_sink_is_not_a_sink_in_the_newest_languages() {
        let cases = [
            (
                "A.cs",
                "// Never call Process.Start(userInput) here.\n/// <summary>MD5.Create() is banned.</summary>\nclass A { string N = @\"no BinaryFormatter()\"; }\n",
            ),
            (
                "A.kt",
                "// Runtime.getRuntime().exec(cmd) is banned.\n/* DocumentBuilderFactory.newInstance() needs hardening. */\nval note = \"\"\"never call exec(cmd)\"\"\"\n",
            ),
            (
                "A.swift",
                "// URLCredential(trust: t) accepts any certificate.\n/* Insecure.MD5 is broken. */\nlet note = \"do not call arc4random()\"\n",
            ),
        ];
        for (name, source) in cases {
            assert_eq!(rules_firing(name, source), Vec::<String>::new(), "{name}");
        }
    }

    #[test]
    fn kotlin_reuses_the_jvm_rules() {
        // Kotlin calls the same APIs, so the Java rules apply verbatim rather
        // than being duplicated under new ids.
        let rules = rules_firing(
            "A.kt",
            "class A {\n    fun run(command: String) {\n        Runtime.getRuntime().exec(command)\n    }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-runtime-exec"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_kotlin_literal_argument_is_recognised_as_constant() {
        // Kotlin spells its argument list `value_arguments` with no field
        // label, so every call looked argument-less until that was handled —
        // and a literal command came back Unknown instead of Constant.
        let rules = rules_firing(
            "A.kt",
            "class A {\n    fun listing() {\n        Runtime.getRuntime().exec(\"ls -la\")\n    }\n}\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-runtime-exec"),
            "{rules:?}"
        );
    }

    #[test]
    fn formatting_a_weak_random_value_does_not_excuse_it() {
        // `.toString(36).slice(2)` supplies constant arguments to the chain,
        // and reading them cleared the finding. Nothing done to the output of
        // Math.random() makes it unpredictable.
        let rules = rules_firing(
            "a.js",
            "function createSession(user) {\n  const sessionToken = Math.random().toString(36).slice(2);\n  return sessionToken;\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "js-insecure-random"),
            "{rules:?}"
        );
    }

    #[test]
    fn naming_the_broken_algorithm_is_not_proof_of_safety() {
        // `createHash("md5")` takes exactly one argument, and it is the
        // constant naming the broken hash. Reading that as "nobody can choose
        // this value, so it is safe" suppressed the canonical weak-hash
        // finding — but only when the call stood alone, since a chained
        // `.update(data)` made the chain tainted and reported it anyway.
        let rules = rules_firing(
            "h.js",
            "const crypto = require(\"crypto\");\nfunction f() {\n  return crypto.createHash(\"md5\");\n}\n",
        );
        assert!(rules.iter().any(|rule| rule == "js-weak-hash"), "{rules:?}");
    }

    #[test]
    fn a_generator_named_only_in_a_comment_is_not_a_finding() {
        // These rules match a secret-ish name and then a generator up to 160
        // characters later, so the match *starts* in code while the generator
        // it found sits in a comment. Capture group one moves the finding to
        // the generator, which is what suppression then checks.
        let rules = rules_firing(
            "A.kt",
            "class Tokens {\n    /* Historical: this used Random() to build a session token. */\n    private val generator = java.security.SecureRandom()\n}\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "kt-insecure-random"),
            "{rules:?}"
        );
    }

    #[test]
    fn sql_built_into_a_variable_is_still_sql_injection() {
        // Found by the OWASP Benchmark, not by the corpus: java-sql-concat
        // required the concatenation to sit inside the execute call, so it
        // scored zero true positives across 272 labelled SQL injection cases.
        // Every fixture written for it beforehand happened to use the inline
        // shape, because they were written by someone who knew the pattern.
        let rules = rules_firing(
            "R.java",
            "class R {\n  void f(java.sql.Connection db, javax.servlet.http.HttpServletRequest request) throws Exception {\n    String id = request.getParameter(\"id\");\n    String sql = \"SELECT * FROM users WHERE id = \" + id;\n    db.prepareStatement(sql).executeQuery();\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-sql-concat"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_constant_query_in_a_variable_is_not_reported() {
        // The widened rule matches any prepare/execute taking an identifier,
        // so what keeps it usable is dataflow resolving that identifier. If
        // this ever regresses, the rule fires on every prepared statement
        // ever written.
        for source in [
            "class R {\n  void f(java.sql.Connection db, String id) throws Exception {\n    String sql = \"SELECT * FROM users WHERE id = ?\";\n    java.sql.PreparedStatement st = db.prepareStatement(sql);\n    st.setString(1, id);\n    st.executeQuery();\n  }\n}\n",
            "class R {\n  void f(java.sql.Connection db) throws Exception {\n    db.prepareStatement(\"SELECT 1\").executeQuery();\n  }\n}\n",
        ] {
            let rules = rules_firing("R.java", source);
            assert!(!rules.iter().any(|rule| rule == "java-sql-concat"), "{rules:?}");
        }
    }

    // --------------------------------------- weak crypto and weak randomness

    #[test]
    fn a_broken_algorithm_is_broken_whatever_the_mode() {
        // Found by the OWASP Benchmark: java-cipher-ecb reads the *mode*, so
        // `DES/CBC/PKCS5Padding` passed every check while being 56-bit DES.
        // Zero true positives across 130 labelled cases.
        let rules = rules_firing(
            "E.java",
            "class E { javax.crypto.Cipher f() throws Exception { return javax.crypto.Cipher.getInstance(\"DES/CBC/PKCS5Padding\"); } }\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-weak-cipher"),
            "{rules:?}"
        );

        let strong = rules_firing(
            "E.java",
            "class E { javax.crypto.Cipher f() throws Exception { return javax.crypto.Cipher.getInstance(\"AES/GCM/NOPADDING\"); } }\n",
        );
        assert!(strong.is_empty(), "{strong:?}");
    }

    #[test]
    fn sha1_and_sha_1_name_the_same_broken_hash() {
        for algorithm in ["SHA1", "SHA-1", "sha1", "MD5"] {
            let rules = rules_firing(
                "D.java",
                &format!("class D {{ java.security.MessageDigest f() throws Exception {{ return java.security.MessageDigest.getInstance(\"{algorithm}\"); }} }}\n"),
            );
            assert!(
                rules.iter().any(|rule| rule == "java-weak-hash"),
                "{algorithm}: {rules:?}"
            );
        }
        // The optional hyphen must not swallow the strong SHA-2 family.
        for algorithm in ["SHA-512", "SHA-256", "SHA-384"] {
            let rules = rules_firing(
                "D.java",
                &format!("class D {{ java.security.MessageDigest f() throws Exception {{ return java.security.MessageDigest.getInstance(\"{algorithm}\"); }} }}\n"),
            );
            assert!(rules.is_empty(), "{algorithm}: {rules:?}");
        }
    }

    #[test]
    fn a_weak_generator_is_reported_without_a_secret_name_nearby() {
        // java-insecure-random asks whether a *secret* came from a weak
        // generator and needs a name to decide. That question has an answer
        // only sometimes; whether the generator is cryptographic always does.
        let rules = rules_firing(
            "L.java",
            "class L { int f() { return new java.util.Random().nextInt(99); } }\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-weak-prng"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_secure_generator_is_not_reported() {
        let rules = rules_firing(
            "L.java",
            "class L { int f() throws Exception { return java.security.SecureRandom.getInstance(\"SHA1PRNG\").nextInt(99); } }\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-weak-prng"),
            "{rules:?}"
        );
    }

    #[test]
    fn the_precise_randomness_rule_supersedes_the_broad_one() {
        // Both describe the same call. Reporting both makes the reviewer
        // answer the broad question twice and dilutes the precise finding
        // with the vague one beside it.
        let rules = rules_firing(
            "S.java",
            "class S { String sessionToken() { java.util.Random r = new java.util.Random(); return Long.toString(r.nextLong()); } }\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-insecure-random"),
            "{rules:?}"
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-weak-prng"),
            "the broad rule should have been superseded: {rules:?}"
        );
    }

    #[test]
    fn a_weak_generator_survives_a_constant_in_its_chain() {
        // `new java.util.Random().nextInt(99)` was cleared by the constant 99,
        // because the exemption list named CWE-338 and this rule reports the
        // sibling number CWE-330. Nineteen findings went missing for a
        // vocabulary difference.
        let rules = rules_firing(
            "L.java",
            "class L { int f() { int n = new java.util.Random().nextInt(99); return n; } }\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-weak-prng"),
            "{rules:?}"
        );
    }

    #[test]
    fn taking_the_runtime_once_and_using_it_later_is_still_command_injection() {
        // The rule required `Runtime.getRuntime().exec(` as a single chain, so
        // the ordinary two-statement form went undetected — 93 of the OWASP
        // Benchmark's 126 labelled cases, and none of them exotic.
        let rules = rules_firing(
            "A.java",
            "class A {\n  void f(javax.servlet.http.HttpServletRequest request) throws Exception {\n    Runtime r = Runtime.getRuntime();\n    r.exec(request.getParameter(\"cmd\"));\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-runtime-exec"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_literal_command_through_a_held_runtime_is_not_reported() {
        let rules = rules_firing(
            "A.java",
            "class A {\n  void f() throws Exception {\n    Runtime r = Runtime.getRuntime();\n    r.exec(\"ls -la\");\n  }\n}\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-runtime-exec"),
            "{rules:?}"
        );
    }

    #[test]
    fn the_rule_anchors_on_acquiring_a_runtime_not_on_the_word() {
        // Widening this to proximity risks turning any nearby `.exec(` into a
        // command-injection finding. `RuntimeException` in a catch clause is
        // the shape that would do it, so the anchor requires a Runtime to
        // actually be obtained.
        let rules = rules_firing(
            "A.java",
            "class A {\n  void f(QueryEngine engine, String query) {\n    try { engine.start(); }\n    catch (RuntimeException error) { engine.exec(query); }\n  }\n}\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-runtime-exec"),
            "{rules:?}"
        );
    }

    // ------------------------------------ values the analysis can settle

    #[test]
    fn java_a_shadowed_parameter_name_keeps_its_input_finding() {
        // Java rejects a local redeclaration of a parameter, but the parser can
        // retain this incomplete edit without a syntax error. A local proof
        // must not override the enclosing function's parameter classification.
        let source = r#"class ParameterQuery {
            void run(java.sql.Statement statement, String input) throws Exception {
                String input = "SELECT 1";
                statement.execute(input);
            }
        }"#;
        assert!(rules_firing("ParameterQuery.java", source)
            .iter()
            .any(|rule| rule == "java-sql-concat"));
    }

    #[test]
    fn java_joined_boolean_values_do_not_select_a_safe_query_branch() {
        let source = r#"class JoinedBooleanQuery {
            void run(java.sql.Statement statement, String input, boolean choose) throws Exception {
                boolean allowed;
                if (choose) allowed = true;
                else allowed = false;
                String sql;
                if (allowed) sql = "SELECT 1";
                else sql = input;
                statement.execute(sql);
            }
        }"#;
        assert!(rules_firing("JoinedBooleanQuery.java", source)
            .iter()
            .any(|rule| rule == "java-sql-concat"));
    }

    #[test]
    fn java_string_interpolation_keeps_the_query_finding() {
        // The Java grammar can recognize interpolation even without a
        // template processor. Both shapes must retain the input finding.
        for expression in [
            r#""SELECT * FROM people WHERE name = '\{input}'""#,
            r#"STR."SELECT * FROM people WHERE name = '\{input}'""#,
        ] {
            let source = format!(
                r#"class InterpolatedQuery {{
                void run(java.sql.Statement statement, String input) throws Exception {{
                    String sql = {expression};
                    statement.execute(sql);
                }}
            }}"#
            );
            assert!(
                rules_firing("InterpolatedQuery.java", &source)
                    .iter()
                    .any(|rule| rule == "java-sql-concat"),
                "{expression}"
            );
        }
    }

    #[test]
    fn java_constant_branch_excludes_unreachable_input_from_queries() {
        let source = r#"class LocalQuery {
            void run(java.sql.Statement statement, String input) throws Exception {
                int limit = 13;
                String query;
                if ((5 * 9) - limit > 30) query = "SELECT 1";
                else query = input;
                statement.execute(query);
            }
        }"#;
        assert!(!rules_firing("LocalQuery.java", source)
            .iter()
            .any(|rule| rule == "java-sql-concat"));
    }

    #[test]
    fn java_constant_ternary_excludes_unreachable_input_from_ldap() {
        let source = r#"class LocalDirectory {
            void run(javax.naming.directory.DirContext context, String input) throws Exception {
                int window = 7;
                String filter = window * 3 == 21 ? "(uid=guest)" : input;
                context.search("ou=people", filter, new javax.naming.directory.SearchControls());
            }
        }"#;
        assert!(!rules_firing("LocalDirectory.java", source)
            .iter()
            .any(|rule| rule == "java-ldap-injection"));
    }

    #[test]
    fn java_unconditional_overwrite_replaces_input_before_xpath() {
        let source = r#"class LocalPath {
            void run(javax.xml.xpath.XPath xpath, String input, org.w3c.dom.Document document) throws Exception {
                String expression = input;
                expression = "/people/person";
                xpath.evaluate(expression, document);
            }
        }"#;
        assert!(!rules_firing("LocalPath.java", source)
            .iter()
            .any(|rule| rule == "java-xpath-injection"));
    }

    #[test]
    fn java_every_branch_replacing_input_with_literals_is_safe() {
        let source = r#"class LocalCommand {
            void run(boolean useVersion, String input) throws Exception {
                String command = input;
                if (useVersion) command = "java -version";
                else command = "java --help";
                Runtime.getRuntime().exec(command);
            }
        }"#;
        assert!(!rules_firing("LocalCommand.java", source)
            .iter()
            .any(|rule| rule == "java-runtime-exec"));
    }

    #[test]
    fn java_local_value_proofs_keep_unsafe_and_unknown_paths() {
        // Each declaration changes a different boundary of the same proof:
        // selected input, unknown branch, integer wraparound, mutation, scope,
        // unknown return values, and a branch that might leave input intact.
        for body in [
            r#"int limit = 14; String query; if ((5 * 9) - limit > 31) query = "SELECT 1"; else query = input;"#,
            r#"String query = choose ? "SELECT 1" : input;"#,
            r#"int count = 2147483647; String query = count + 1 < 0 ? input : "SELECT 1";"#,
            r#"int count = 3; count++; String query = count == 3 ? "SELECT 1" : input;"#,
            r#"int count = 3; while (choose) { count++; } String query = count == 3 ? "SELECT 1" : input;"#,
            r#"String query = input; { class Inner { String query = "SELECT 1"; } }"#,
            r#"String query = values.get("fixed-key");"#,
            r#"String query = "SELECT 1"; query = values.get("fixed-key");"#,
            r#"String query = values.query;"#,
            r#"String query = input; if (choose) query = "SELECT 1";"#,
            r#"String query = "SELECT 1"; query += input;"#,
            r#"int count = 0; String[] slots = {"unused"}; slots[count++] = input; String query = count == 0 ? "SELECT 1" : input;"#,
            r#"String query = input; while (choose) { query = "SELECT 1"; }"#,
            r#"String query = input; try { query = "SELECT 1"; } catch (Exception exception) { query = input; }"#,
        ] {
            let source = format!(
                r#"class LocalQuery {{
                void run(java.sql.Statement statement, String input, boolean choose, Values values) throws Exception {{
                    {body}
                    statement.execute(query);
                }}
            }}"#
            );
            assert!(
                rules_firing("LocalQuery.java", &source)
                    .iter()
                    .any(|rule| rule == "java-sql-concat"),
                "{body}"
            );
        }
    }

    #[test]
    fn a_flags_constant_beside_the_argument_does_not_flip_the_verdict() {
        // One unresolved argument makes a whole call unresolved, so a static
        // constant sitting next to the argument a rule cares about used to
        // decide the outcome: `execute(sql, RETURN_GENERATED_KEYS)` reported
        // where `execute(sql)` did not, for no difference in the SQL.
        let rules = rules_firing(
            "R.java",
            "class R {\n  void f(java.sql.Statement st) throws Exception {\n    String sql = \"SELECT * FROM users WHERE id = 1\";\n    st.execute(sql, java.sql.Statement.RETURN_GENERATED_KEYS);\n  }\n}\n",
        );
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn a_member_that_could_hold_input_keeps_its_unknown() {
        // The constant rule is a naming convention, so it is drawn tightly:
        // only SCREAMING_SNAKE_CASE. `config.userInput` must not qualify.
        let rules = rules_firing(
            "R.java",
            "class R {\n  void f(java.sql.Statement st, Config config) throws Exception {\n    String sql = \"SELECT * FROM users WHERE id = \" + config.userInput;\n    st.execute(sql);\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-sql-concat"),
            "{rules:?}"
        );
    }

    #[test]
    fn an_array_of_literals_is_a_constant() {
        let rules = rules_firing(
            "R.java",
            "class R {\n  void f() throws Exception {\n    Runtime r = Runtime.getRuntime();\n    r.exec(new String[] {\"ls\", \"-la\"});\n  }\n}\n",
        );
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn an_array_holding_one_tainted_element_is_tainted() {
        let rules = rules_firing(
            "R.java",
            "class R {\n  void f(javax.servlet.http.HttpServletRequest request) throws Exception {\n    Runtime r = Runtime.getRuntime();\n    r.exec(new String[] {\"sh\", \"-c\", request.getParameter(\"cmd\")});\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-runtime-exec"),
            "{rules:?}"
        );
    }

    #[test]
    fn an_accessor_taking_a_constant_key_is_not_a_constant() {
        // The guard on a change that was tried and reverted. Treating an
        // unmodelled callee as a function of its arguments removes 28 false
        // SQL reports from the OWASP Benchmark and hides 11 real injections,
        // because `get("id")` takes a constant key and returns request data.
        // If this test ever starts failing, that trade has been made again.
        let rules = rules_firing(
            "R.java",
            "class R {\n  void f(java.sql.Statement st, Params params) throws Exception {\n    String sql = \"SELECT * FROM users WHERE id = \" + params.get(\"id\");\n    st.execute(sql);\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-sql-concat"),
            "{rules:?}"
        );
    }

    // ------------------------------------------- XSS, LDAP, and XPath

    #[test]
    fn an_unescaped_value_written_to_the_response_is_reported() {
        let rules = rules_firing(
            "S.java",
            "class S {\n  void f(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {\n    response.getWriter().println(request.getParameter(\"q\"));\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-xss-response"),
            "{rules:?}"
        );
    }

    #[test]
    fn an_html_encoder_clears_the_response_sink() {
        // encodeForHTML escapes markup and nothing else, so it excuses this
        // sink and would not excuse a command or a query.
        let rules = rules_firing(
            "S.java",
            "class S {\n  void f(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {\n    response.getWriter().println(org.owasp.esapi.ESAPI.encoder().encodeForHTML(request.getParameter(\"q\")));\n  }\n}\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-xss-response"),
            "{rules:?}"
        );
    }

    /// A servlet `doPost` with `body` after the request has been read into
    /// `param`, plus any `helpers` declared beside it.
    fn servlet(body: &str, helpers: &str) -> String {
        format!(
            "class S {{\n  public void doPost(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {{\n    String param = request.getParameter(\"q\");\n    {body}\n  }}\n  {helpers}\n}}\n"
        )
    }

    #[test]
    fn a_same_file_helper_returning_an_encoded_value_clears_the_response_sink() {
        let helper = "private static String clean(javax.servlet.http.HttpServletRequest request, String param) { String bar = org.owasp.esapi.ESAPI.encoder().encodeForHTML(param); return bar; }";
        let cleared = servlet(
            "String bar = clean(request, param);\n    response.getWriter().print(bar);",
            helper,
        );
        assert!(!rules_firing("S.java", &cleared)
            .iter()
            .any(|rule| rule == "java-xss-response"));
        // An HTML encoder says nothing about a query.
        let query = format!(
            "class Q {{\n  void run(java.sql.Statement statement, String input) throws Exception {{\n    String sql = \"SELECT * FROM t WHERE name = '\" + clean(input) + \"'\";\n    statement.execute(sql);\n  }}\n  {}\n}}\n",
            "private static String clean(String param) { return org.owasp.esapi.ESAPI.encoder().encodeForHTML(param); }"
        );
        assert!(rules_firing("Q.java", &query)
            .iter()
            .any(|rule| rule == "java-sql-concat"));
    }

    #[test]
    fn a_helper_with_one_raw_return_keeps_the_finding() {
        let helper = "private static String clean(String param) { if (param.isEmpty()) return param; return org.owasp.esapi.ESAPI.encoder().encodeForHTML(param); }";
        let source = servlet("response.getWriter().print(clean(param));", helper);
        assert!(rules_firing("S.java", &source)
            .iter()
            .any(|rule| rule == "java-xss-response"));
    }

    #[test]
    fn a_text_preserving_conversion_keeps_an_encoded_value_clear_but_a_rewrite_does_not() {
        let encoded = "String bar = org.owasp.esapi.ESAPI.encoder().encodeForHTML(param);\n    ";
        let converted = servlet(
            &format!("{encoded}response.getWriter().write(bar.toCharArray(), 0, bar.length());"),
            "",
        );
        assert!(!rules_firing("S.java", &converted)
            .iter()
            .any(|rule| rule == "java-xss-response"));
        // Un-escaping after the encoder undoes it.
        let rewritten = servlet(
            &format!("{encoded}response.getWriter().print(bar.replace(\"&lt;\", \"<\"));"),
            "",
        );
        assert!(rules_firing("S.java", &rewritten)
            .iter()
            .any(|rule| rule == "java-xss-response"));
    }

    #[test]
    fn a_file_built_from_constants_is_not_a_traversal_but_one_from_the_request_is() {
        // `'\\'` is a Java character literal, which used to read as unknown.
        let constant = servlet(
            "String name = Utils.TESTFILES_DIR.replace('\\\\', '/') + \"report.txt\";\n    java.io.FileInputStream in = new java.io.FileInputStream(new java.io.File(name));",
            "",
        );
        assert!(!rules_firing("S.java", &constant)
            .iter()
            .any(|rule| rule == "java-path-traversal"));
        let requested = servlet(
            "String name = Utils.TESTFILES_DIR + param;\n    java.io.FileInputStream in = new java.io.FileInputStream(new java.io.File(name));",
            "",
        );
        assert!(rules_firing("S.java", &requested)
            .iter()
            .any(|rule| rule == "java-path-traversal"));
    }

    #[test]
    fn a_process_built_from_a_list_of_constants_is_not_command_injection() {
        let build = |last: &str| {
            servlet(
                &format!("java.util.List<String> argList = new java.util.ArrayList<String>();\n    argList.add(\"sh\"); argList.add(\"-c\"); argList.add({last});\n    ProcessBuilder pb = new ProcessBuilder(argList);\n    pb.start();"),
                "",
            )
        };
        assert!(!rules_firing("S.java", &build("\"echo hello\""))
            .iter()
            .any(|rule| rule == "java-process-builder"));
        assert!(rules_firing("S.java", &build("\"echo \" + param"))
            .iter()
            .any(|rule| rule == "java-process-builder"));
    }

    #[test]
    fn every_argument_to_a_writer_counts() {
        // `format(Locale.US, param, obj)` puts the format string second, and
        // an attacker-controlled format string reads the argument list. Fixing
        // this rule to a single argument position cost 71 true positives.
        let rules = rules_firing(
            "S.java",
            "class S {\n  void f(javax.servlet.http.HttpServletRequest request, javax.servlet.http.HttpServletResponse response) throws Exception {\n    Object[] obj = {\"a\", \"b\"};\n    response.getWriter().format(java.util.Locale.US, request.getParameter(\"q\"), obj);\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-xss-response"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_placeholder_ldap_filter_is_not_the_defect() {
        // The remediation this rule recommends. The value bound to {0} is
        // attacker-controlled exactly as it should be, so reading every
        // argument reported the fix.
        let rules = rules_firing(
            "D.java",
            "class D {\n  void f(javax.naming.directory.DirContext ctx, javax.servlet.http.HttpServletRequest request) throws Exception {\n    String filter = \"(&(objectclass=person)(uid={0}))\";\n    Object[] args = {request.getParameter(\"uid\")};\n    ctx.search(\"dc=example,dc=com\", filter, args, new javax.naming.directory.SearchControls());\n  }\n}\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-ldap-injection"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_concatenated_ldap_filter_is_reported() {
        let rules = rules_firing(
            "D.java",
            "class D {\n  void f(javax.naming.directory.DirContext ctx, javax.servlet.http.HttpServletRequest request) throws Exception {\n    String filter = \"(&(objectclass=person)(uid=\" + request.getParameter(\"uid\") + \"))\";\n    ctx.search(\"dc=example,dc=com\", filter, new javax.naming.directory.SearchControls());\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-ldap-injection"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_constant_xpath_expression_survives_a_document_parameter() {
        // The document is a parameter and so not constant, but it is not the
        // injection vector — the expression is.
        let rules = rules_firing(
            "E.java",
            "class E {\n  void f(org.w3c.dom.Document document) throws Exception {\n    javax.xml.xpath.XPath xpath = javax.xml.xpath.XPathFactory.newInstance().newXPath();\n    String expression = \"/Employees/Employee[@id='fixed']\";\n    xpath.evaluate(expression, document);\n  }\n}\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-xpath-injection"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_concatenated_xpath_expression_is_reported() {
        let rules = rules_firing(
            "E.java",
            "class E {\n  void f(javax.servlet.http.HttpServletRequest request, org.w3c.dom.Document document) throws Exception {\n    javax.xml.xpath.XPath xpath = javax.xml.xpath.XPathFactory.newInstance().newXPath();\n    String expression = \"/Employees/Employee[@id='\" + request.getParameter(\"id\") + \"']\";\n    xpath.evaluate(expression, document);\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-xpath-injection"),
            "{rules:?}"
        );
    }

    // ------------------------------- secure cookies and trust boundaries

    #[test]
    fn a_cookie_with_secure_switched_off_is_reported() {
        // The constant `false` is the whole finding, so CWE-614 has to be
        // exempt from argument-based clearing. It was not, and the rule
        // scored zero on all 36 labelled cases until it was.
        let rules = rules_firing(
            "S.java",
            "class S {\n  void f(javax.servlet.http.HttpServletResponse response) {\n    javax.servlet.http.Cookie c = new javax.servlet.http.Cookie(\"sid\", \"x\");\n    c.setSecure(false);\n    response.addCookie(c);\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-insecure-cookie"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_secure_cookie_is_not_reported() {
        let rules = rules_firing(
            "S.java",
            "class S {\n  void f(javax.servlet.http.HttpServletResponse response) {\n    javax.servlet.http.Cookie c = new javax.servlet.http.Cookie(\"sid\", \"x\");\n    c.setSecure(true);\n    c.setHttpOnly(true);\n    response.addCookie(c);\n  }\n}\n",
        );
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn a_request_chosen_session_key_is_reported() {
        let rules = rules_firing(
            "P.java",
            "class P {\n  void f(javax.servlet.http.HttpServletRequest request) {\n    request.getSession().setAttribute(request.getParameter(\"key\"), \"10340\");\n  }\n}\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "java-trust-boundary"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_request_value_under_a_fixed_key_is_not_reported() {
        // The Benchmark labels this vulnerable and oxAudit deliberately does
        // not report it. Storing a request value in the session under a key
        // the application chose is what every login form does; reporting it
        // costs 50 true positives there and would produce a rule nobody
        // leaves switched on, which is the same trade already made for
        // path traversal and SSRF.
        let rules = rules_firing(
            "P.java",
            "class P {\n  void f(javax.servlet.http.HttpServletRequest request) {\n    request.getSession().setAttribute(\"userId\", request.getParameter(\"id\"));\n  }\n}\n",
        );
        assert!(
            !rules.iter().any(|rule| rule == "java-trust-boundary"),
            "{rules:?}"
        );
    }

    // ------------------------------------------------------------ IaC rules

    /// Scan one workflow file under `.github/workflows/` and list the rules
    /// that fired — `rules_firing` cannot, because workflow detection is
    /// directory-based and the helper writes into a flat temp dir.
    fn workflow_rules_firing(name: &str, source: &str) -> Vec<String> {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let workflows = directory.path().join(".github").join("workflows");
        std::fs::create_dir_all(&workflows).expect("workflow directory");
        let path = workflows.join(name);
        std::fs::write(&path, source).expect("fixture");
        let outcome = scan_file_with_relative_path(&path, name, 64, false, true);
        let mut rules: Vec<String> = outcome
            .findings
            .iter()
            .map(|finding| finding.rule_id.clone())
            .collect();
        rules.sort();
        rules
    }

    #[test]
    fn dockerfile_rules_fire_on_the_dangerous_shapes() {
        let rules = rules_firing(
            "Dockerfile",
            "FROM node AS build\n\
             RUN curl -sSL https://example.com/install.sh | sh\n\
             ADD https://example.com/release.tar.gz /opt/app/\n\
             COPY .env /app/.env\n",
        );
        for expected in [
            "dockerfile-unpinned-base",
            "dockerfile-curl-pipe-shell",
            "dockerfile-add-url",
            "dockerfile-secret-copy",
        ] {
            assert!(
                rules.iter().any(|rule| rule == expected),
                "missing {expected}: {rules:?}"
            );
        }
    }

    #[test]
    fn dockerfile_rules_stand_down_on_pinned_verified_shapes() {
        let rules = rules_firing(
            "Dockerfile",
            "FROM node:20.11.1-alpine\n\
             FROM scratch\n\
             FROM ubuntu@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n\
             RUN curl --proto '=https' -sSf https://example.com/tool.tar.gz -o tool.tar.gz\n\
             ADD app.jar /opt/app/app.jar\n\
             COPY .env.example /app/.env.example\n\
             COPY package.json /app/package.json\n",
        );
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn terraform_rules_fire_on_misconfigured_resources() {
        let rules = rules_firing(
            "main.tf",
            "resource \"aws_s3_bucket\" \"uploads\" {\n  acl = \"public-read\"\n}\n\
             resource \"aws_db_instance\" \"postgres\" {\n  publicly_accessible = true\n}\n\
             data \"aws_iam_policy_document\" \"d\" {\n  statement {\n    actions = [\"*\"]\n  }\n}\n\
             resource \"aws_security_group\" \"web\" {\n  ingress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
        );
        for expected in [
            "tf-open-s3-bucket",
            "tf-public-rds",
            "tf-iam-wildcard",
            "tf-sg-open-cidr",
        ] {
            assert!(
                rules.iter().any(|rule| rule == expected),
                "missing {expected}: {rules:?}"
            );
        }
    }

    #[test]
    fn terraform_rules_stand_down_on_hardened_resources() {
        // The egress block carries the open CIDR; only ingress matters, and
        // the rule must not reach across the block boundary to find it.
        let rules = rules_firing(
            "main.tf",
            "resource \"aws_s3_bucket\" \"uploads\" {\n  acl = \"private\"\n}\n\
             resource \"aws_db_instance\" \"postgres\" {\n  publicly_accessible = false\n}\n\
             data \"aws_iam_policy_document\" \"d\" {\n  statement {\n    actions   = [\"s3:GetObject\", \"s3:ListBucket\"]\n    resources = [\"arn:aws:s3:::uploads\"]\n  }\n}\n\
             resource \"aws_security_group\" \"web\" {\n  ingress {\n    cidr_blocks = [\"10.0.0.0/8\"]\n  }\n  egress {\n    cidr_blocks = [\"0.0.0.0/0\"]\n  }\n}\n",
        );
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn kubernetes_rules_fire_on_privileged_shapes() {
        let rules = rules_firing(
            "deployment.yaml",
            "spec:\n  containers:\n    - name: app\n      securityContext:\n        privileged: true\n        allowPrivilegeEscalation: true\n  hostNetwork: true\n  volumes:\n    - name: sock\n      hostPath:\n        path: /var/run/docker.sock\n",
        );
        for expected in [
            "k8s-privileged-container",
            "k8s-allow-privilege-escalation",
            "k8s-host-network",
            "k8s-host-path",
        ] {
            assert!(
                rules.iter().any(|rule| rule == expected),
                "missing {expected}: {rules:?}"
            );
        }
    }

    #[test]
    fn kubernetes_rules_stand_down_on_hardened_manifests() {
        let rules = rules_firing(
            "deployment.yaml",
            "spec:\n  containers:\n    - name: app\n      securityContext:\n        privileged: false\n        allowPrivilegeEscalation: false\n        runAsNonRoot: true\n  hostNetwork: false\n  volumes:\n    - name: config\n      configMap:\n        name: app-config\n",
        );
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn workflow_rules_fire_on_mutable_refs_and_shell_interpolation() {
        let rules = workflow_rules_firing(
            "build.yml",
            "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@main\n      - run: echo ${{ github.event.issue.title }}\n",
        );
        for expected in ["gha-unpinned-action", "gha-script-injection"] {
            assert!(
                rules.iter().any(|rule| rule == expected),
                "missing {expected}: {rules:?}"
            );
        }
    }

    fn injection_fires(source: &str) -> bool {
        workflow_rules_firing("ci.yml", source)
            .iter()
            .any(|rule| rule == "gha-script-injection")
    }

    #[test]
    fn workflow_injection_fires_in_flow_style_steps() {
        assert!(injection_fires(
            "on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - {name: Echo, run: \"echo ${{ github.event.issue.title }}\"}\n"
        ));
        assert!(injection_fires(
            "on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - { run: echo ${{ github.event.issue.title }} }\n"
        ));
        // A JS/jq object literal inside a block-level `run:` is still the
        // script, not a flow mapping.
        assert!(injection_fires(
            "on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: jq -n '{title: \"${{ github.event.issue.title }}\"}' > payload.json\n"
        ));
        // A flow-style `with:` input is not a script.
        assert!(!injection_fires(
            "on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - {uses: actions/labeler@v5, with: {title: \"${{ github.event.issue.title }}\"}}\n"
        ));
    }

    #[test]
    fn workflow_injection_fires_inside_block_scripts() {
        assert!(injection_fires(
            "on: pull_request_target\njobs:\n  greet:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Greet\n        run: |\n          echo \"Thanks\"\n          echo \"${{ github.event.pull_request.title }}\"\n"
        ));
    }

    #[test]
    fn workflow_injection_fires_on_quoted_and_head_ref_forms() {
        // GitHub expands the expression before the shell parses the script,
        // so the quotes are part of the attacker's input, not protection.
        assert!(injection_fires(
            "jobs:\n  a:\n    steps:\n      - run: echo \"${{ github.event.issue.title }}\"\n"
        ));
        assert!(injection_fires(
            "jobs:\n  a:\n    steps:\n      - run: git checkout ${{ github.head_ref }}\n"
        ));
    }

    #[test]
    fn workflow_injection_fires_in_github_script() {
        assert!(injection_fires(
            "jobs:\n  a:\n    steps:\n      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea\n        with:\n          script: |\n            const body = \"${{ github.event.comment.body }}\"\n"
        ));
    }

    #[test]
    fn workflow_injection_fires_in_nested_script_lines() {
        // Shell control flow, a continued command, a JS object key and a
        // heredoc line all sit inside the run:/script: block even though
        // their own text is indented under other script lines.
        for script in [
            "        run: |\n          if true; then\n            echo \"${{ github.event.issue.title }}\"\n          fi\n",
            "        run: |\n          gh pr comment 1 \\\n            --body \"${{ github.event.comment.body }}\"\n",
            "        run: |\n          cat <<EOF > notes.md\n          title: ${{ github.event.issue.title }}\n          EOF\n",
            "        with:\n          script: |\n            github.rest.issues.createComment({\n              body: `${{ github.event.comment.body }}`\n            })\n",
        ] {
            let workflow = format!("jobs:\n  a:\n    steps:\n      - name: step\n{script}");
            assert!(injection_fires(&workflow), "{workflow}");
        }
    }

    #[test]
    fn workflow_injection_matches_contexts_case_insensitively() {
        assert!(injection_fires(
            "jobs:\n  a:\n    steps:\n      - run: echo ${{ GitHub.Event.issue.title }}\n"
        ));
    }

    #[test]
    fn workflow_expressions_outside_scripts_stay_quiet() {
        assert!(!injection_fires(
            "jobs:\n  a:\n    if: ${{ github.event.pull_request.draft == false }}\n    steps:\n      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n        with:\n          ref: ${{ github.head_ref }}\n      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: |\n          echo \"$TITLE\"\n"
        ));
    }

    #[test]
    fn workflow_rules_stand_down_on_pinned_actions_and_bound_expressions() {
        let rules = workflow_rules_firing(
            "build.yml",
            "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/setup-node@a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0\n      - uses: ./local/action\n      - env:\n          TITLE: ${{ github.event.issue.title }}\n        run: echo \"$TITLE\"\n",
        );
        assert!(rules.is_empty(), "{rules:?}");
    }

    #[test]
    fn line_anchored_infra_rules_see_past_a_trailing_comment() {
        // A comment after the value is not part of it, and does not turn the
        // line into a different shape.
        let rules = rules_firing("Dockerfile", "FROM node AS build # runtime base\n");
        assert!(
            rules.iter().any(|rule| rule == "dockerfile-unpinned-base"),
            "{rules:?}"
        );

        let rules = rules_firing(
            "deployment.yaml",
            "spec:\n  containers:\n    - name: app\n      securityContext:\n        privileged: true # the build needs the device\n  hostNetwork: true   # node exporter\n  volumes:\n    - name: sock\n      hostPath: # node socket\n        path: /var/run/docker.sock\n",
        );
        for expected in [
            "k8s-privileged-container",
            "k8s-host-network",
            "k8s-host-path",
        ] {
            assert!(
                rules.iter().any(|rule| rule == expected),
                "missing {expected}: {rules:?}"
            );
        }

        let rules = workflow_rules_firing(
            "build.yml",
            "jobs:\n  build:\n    steps:\n      - uses: actions/checkout@main # pinned once the release settles\n",
        );
        assert!(
            rules.iter().any(|rule| rule == "gha-unpinned-action"),
            "{rules:?}"
        );
    }
}
