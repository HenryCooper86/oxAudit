use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Scanning (source code + secrets)
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct ScanOptions {
    pub path: String,
    pub include_git: bool,
    pub follow_symlinks: bool,
    pub max_file_size_kb: u64,
    pub scan_secrets: bool,
    pub scan_vulnerabilities: bool,
    pub extra_ignored_dirs: Vec<String>,
    #[serde(default)]
    pub ignore_invalid_policy: bool,
    /// Pack files applied to this run only, without installing them into
    /// the managed store — the GUI face of the CLI's `--rule-pack-file`.
    #[serde(default)]
    pub extra_rule_pack_files: Vec<String>,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            path: String::new(),
            include_git: false,
            follow_symlinks: false,
            max_file_size_kb: 1024,
            scan_secrets: true,
            scan_vulnerabilities: true,
            extra_ignored_dirs: Vec::new(),
            ignore_invalid_policy: false,
            extra_rule_pack_files: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummary {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub coverage_warnings: Vec<String>,
    #[serde(default)]
    pub git_context: Option<crate::git_context::GitEvidence>,
    pub path: String,
    pub files_scanned: usize,
    pub files_skipped: usize,
    pub bytes_scanned: u64,
    pub duration_ms: u64,
    pub secrets_found: usize,
    pub vulnerabilities_found: usize,
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    /// rule_id -> number of matches
    pub rules_fired: std::collections::BTreeMap<String, usize>,
}

/// How far oxAudit could qualify a pattern match.
///
/// A regex over raw text cannot tell code from a sentence about code. When a
/// grammar is available the match is checked against the parse tree and this is
/// `Syntax`; when it is not, the match stands on text alone and this is `Text`.
///
/// Reported rather than hidden, because a reviewer deciding how much to trust a
/// finding should be told which of the two produced it. Defaults to `Text` so
/// findings persisted before the distinction existed do not claim a
/// verification that never happened.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum AnalysisTier {
    /// The rule matched file text; no grammar was available for the language.
    #[default]
    Text,
    /// A grammar parsed the file and the match sits in code, not in a comment
    /// or a string literal.
    Syntax,
    /// The dataflow analysis could not decide whether the value reaching the
    /// sink is attacker-controlled — a weakness class that is only worth
    /// reporting when it is. Reported rather than suppressed, because a false
    /// negative in a security scanner is worse than a false positive.
    Unknown,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Finding {
    pub id: String,
    /// "secret" | "vulnerability"
    pub category: String,
    pub rule_id: String,
    pub rule_name: String,
    /// critical | high | medium | low | info
    pub severity: String,
    pub title: String,
    pub description: String,
    pub file_path: String,
    pub line: usize,
    pub column: usize,
    /// the matched snippet (truncated)
    pub match_text: String,
    /// a few lines of surrounding source context
    pub context: String,
    pub language: String,
    pub cwe: Option<String>,
    /// This finding's weakness class (CWE) is represented in CISA's Known
    /// Exploited Vulnerabilities catalog — attackers are actively exploiting
    /// this *kind* of bug in the wild. A source finding has no CVE, so this is
    /// a class-level signal, not a per-finding one. EPSS, being CVE-keyed, does
    /// not apply.
    #[serde(default)]
    pub cwe_exploited: bool,
    /// How many exploited CVEs share this finding's CWE.
    #[serde(default)]
    pub cwe_exploited_count: usize,
    pub recommendation: String,
    /// Shannon entropy of the matched secret value (secrets only)
    pub entropy: Option<f32>,
    /// reserved for live verification (None = not verified)
    pub verified: Option<bool>,
    /// Whether a grammar qualified this match or it stands on text alone.
    #[serde(default)]
    pub analysis: AnalysisTier,
    /// What the dataflow analysis worked out, phrased as answers to the
    /// falsification gates.
    ///
    /// Suggestions, never decisions: the review form starts from these and a
    /// person submits it. Empty when the analysis had nothing to contribute.
    #[serde(default)]
    pub analysis_gates: Vec<crate::triage::gates::GateNote>,
    /// The finding sits inside a region the language marks as test-only — a
    /// Rust `#[cfg(test)]` module, a JUnit `@Test` method, a `def test_*`.
    ///
    /// Recorded by the scanner because it is the only stage holding the parse
    /// tree; the path classifier consumes it. Separate from `scope` so that
    /// precedence stays in one place: a `#[cfg(test)]` module inside
    /// `node_modules` is still somebody else's code first.
    ///
    /// Not serialized: it is an in-process hand-off, and by the time a finding
    /// reaches the UI or a report the answer has already been folded into
    /// `scope` and `scope_reason`, which say the same thing more usefully.
    #[serde(skip)]
    pub in_test_region: bool,
    #[serde(default)]
    pub observation_run_id: String,
    #[serde(default)]
    pub resolved_by_run_id: Option<String>,
    #[serde(default)]
    pub fingerprint_version: u16,
    #[serde(default)]
    pub fingerprint: String,
    #[serde(default)]
    pub scope: Option<crate::findings::domain::FindingScope>,
    #[serde(default)]
    pub scope_reason: Option<String>,
    #[serde(default)]
    pub review: Option<crate::findings::domain::ReviewRecord>,
    #[serde(default)]
    pub review_history: Vec<crate::findings::domain::ReviewRecord>,
    #[serde(default)]
    pub diff_status: Option<crate::findings::domain::DiffStatus>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ScanResult {
    pub summary: ScanSummary,
    pub findings: Vec<Finding>,
}

// ---------------------------------------------------------------------------
// Dependency / application scanning
// ---------------------------------------------------------------------------

// The lockfile parsers build these; they live in `oxaudit-parsers` so the
// parsers can be fuzzed without the GUI crate. The path records are only
// named by tests here, but they belong to the same vocabulary.
#[allow(unused_imports)]
pub use oxaudit_parsers::models::{
    Dependency, DependencyOccurrence, DependencyPath, DependencyStep,
};

/// Raw, matching-package OSV affected entries preserve every range/event and version.
/// None means historical or missing matching identity, never proof of a safe upgrade.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AffectedEvidence {
    pub ecosystem: String,
    pub package_name: String,
    pub records: Vec<serde_json::Value>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Vulnerability {
    #[serde(default)]
    pub occurrence: DependencyOccurrence,
    #[serde(default)]
    pub affected_evidence: Option<AffectedEvidence>,
    /// OSV id, e.g. GHSA-xxxx or CVE-xxxx
    pub id: String,
    pub aliases: Vec<String>,
    pub summary: String,
    pub details: String,
    pub severity: Option<String>,
    pub cvss_score: Option<f32>,
    /// EPSS probability of exploitation in the next 30 days, `[0, 1]`.
    #[serde(default)]
    pub epss: Option<f64>,
    /// EPSS percentile against all scored CVEs, `[0, 1]`.
    #[serde(default)]
    pub epss_percentile: Option<f64>,
    /// In CISA's Known Exploited Vulnerabilities catalog.
    #[serde(default)]
    pub known_exploited: bool,
    /// Named in a ransomware campaign, per KEV.
    #[serde(default)]
    pub ransomware: bool,
    /// Public exploit code exists for this CVE (Exploit-DB).
    #[serde(default)]
    pub public_exploit: bool,
    /// Whether the project's own source references this package.
    #[serde(default)]
    pub direct_usage: crate::reachability::DirectUsage,
    pub ecosystem: String,
    pub package_name: String,
    pub installed_version: String,
    pub fixed_versions: Vec<String>,
    pub affected_range: Option<String>,
    /// Functions the advisory names as affected (RustSec records carry
    /// these; most ecosystems do not — empty means none were named, and
    /// nothing is inferred). See docs/reachability-scoping.md.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_functions: Vec<String>,
    /// The subset of `affected_functions` this project's own Rust sources
    /// reference by literal path. Literal matching, not a call graph — both
    /// error directions are stated in the scoping doc.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_functions: Vec<String>,
    pub references: Vec<String>,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub lockfile: String,
    /// Set when `.oxaudit/advisory-policy.json` (or `--advisory-policy`)
    /// dismisses this advisory: still reported, never gating.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<crate::findings::advisory_policy::AdvisoryReview>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub enum AdvisoryCoverage {
    /// Every queryable package received a complete OSV advisory result.
    Complete,
    /// Older saved projections did not persist advisory coverage.
    #[default]
    Unknown,
}

fn unknown_dependency_source() -> String {
    "unknown".into()
}

/// Optional ranking signals are not advisory coverage. Legacy fields default unknown.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct EnrichmentStatus {
    pub status: String,
    pub checked_at_ms: Option<u64>,
    pub poc_cache_updated_at_ms: Option<u64>,
    pub warnings: Vec<String>,
}
impl Default for EnrichmentStatus {
    fn default() -> Self {
        Self {
            status: "unknown".into(),
            checked_at_ms: None,
            poc_cache_updated_at_ms: None,
            warnings: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct DepScanSummary {
    /// Limits of the static inventory, distinct from complete advisory responses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inventory_notes: Vec<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub advisory_fetched_at_ms: Option<u64>,
    #[serde(default = "unknown_dependency_source")]
    pub advisory_source: String,
    #[serde(default)]
    pub enrichment: EnrichmentStatus,
    pub path: String,
    pub lockfiles_found: Vec<String>,
    pub packages_found: usize,
    pub packages_queried: usize,
    #[serde(default)]
    pub advisory_coverage: AdvisoryCoverage,
    /// Honest local matching limits or discarded invalid offline receipts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advisory_notes: Vec<String>,
    pub vulnerabilities_found: usize,
    pub duration_ms: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct DependencyScanResult {
    pub summary: DepScanSummary,
    pub dependencies: Vec<Dependency>,
    pub vulnerabilities: Vec<Vulnerability>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct LockfileInfo {
    pub path: String,
    pub kind: String,
    pub packages: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_error: Option<String>,
}

// ---------------------------------------------------------------------------
// CVE research
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CveItem {
    pub id: String,
    pub severity: Option<String>,
    pub cvss_score: Option<f32>,
    pub description: String,
    pub published: Option<String>,
    pub modified: Option<String>,
    pub affected_products: Vec<String>,
    pub references: Vec<String>,
    pub cwes: Vec<String>,
    /// EPSS probability of exploitation in the next 30 days, `[0, 1]`.
    #[serde(default)]
    pub epss: Option<f64>,
    /// EPSS percentile against all scored CVEs, `[0, 1]`.
    #[serde(default)]
    pub epss_percentile: Option<f64>,
    /// In CISA's Known Exploited Vulnerabilities catalog.
    #[serde(default)]
    pub known_exploited: bool,
    /// Named in a ransomware campaign, per KEV.
    #[serde(default)]
    pub ransomware: bool,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CveSearchResult {
    pub total: usize,
    pub items: Vec<CveItem>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CveDetail {
    pub item: CveItem,
    pub raw: serde_json::Value,
    pub osv: Option<serde_json::Value>,
    /// One line per exploitation-signal source (KEV, EPSS) that could not be
    /// checked. Always present: empty means every source answered, so an
    /// absent signal is known to be absent rather than merely unevaluated.
    pub enrichment_warnings: Vec<String>,
}

// ---------------------------------------------------------------------------
// AI assistant
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct AiSettings {
    pub enabled: bool,
    pub base_url: String,
    pub model: String,
    pub temperature: f32,
    pub timeout_secs: u64,
    pub max_tokens: u32,
    #[serde(default = "default_context_window")]
    pub context_window: u32,
    pub system_prompt: String,
}

fn default_context_window() -> u32 {
    128_000
}

impl Default for AiSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            base_url: "https://api.openai.com/v1".into(),
            model: "gpt-4o-mini".into(),
            temperature: 0.2,
            timeout_secs: 120,
            max_tokens: 2048,
            context_window: default_context_window(),
            system_prompt: DEFAULT_SYSTEM_PROMPT.into(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct CredentialPresence {
    pub ai_api_key: bool,
    pub nvd_api_key: bool,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(
    tag = "action",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum CredentialMutation {
    Unchanged,
    Replace { value: String },
    Delete,
}

impl Drop for CredentialMutation {
    fn drop(&mut self) {
        if let Self::Replace { value } = self {
            zeroize::Zeroize::zeroize(value);
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSettingsRequest {
    pub settings: AppSettings,
    pub ai_api_key: CredentialMutation,
    pub nvd_api_key: CredentialMutation,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SaveSettingsResult {
    pub settings: AppSettings,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TestAiRequest {
    pub settings: AiSettings,
    pub ai_api_key: CredentialMutation,
}

pub const DEFAULT_SYSTEM_PROMPT: &str = "You are oxAudit, an expert application security engineer \
and vulnerability researcher embedded in a desktop security tool. You help developers and security \
analysts understand vulnerabilities, exploit details, remediation steps and CVE research. Be precise, \
concrete and actionable. When analyzing code, reference exact lines and suggest specific fixes. \
Never invent CVEs or exploit details you are not confident about — say so when you are uncertain.";

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct ScanSettings {
    pub max_file_size_kb: u64,
    pub follow_symlinks: bool,
    pub include_git: bool,
    pub ignored_dirs: Vec<String>,
    pub scan_secrets: bool,
    pub scan_vulnerabilities: bool,
}

impl Default for ScanSettings {
    fn default() -> Self {
        Self {
            max_file_size_kb: 1024,
            follow_symlinks: false,
            include_git: false,
            ignored_dirs: default_ignored_dirs(),
            scan_secrets: true,
            scan_vulnerabilities: true,
        }
    }
}

pub fn default_ignored_dirs() -> Vec<String> {
    [
        "node_modules",
        "vendor",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        ".output",
        "out",
        "coverage",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "Pods",
        ".gradle",
        ".idea",
        ".vscode",
        ".svn",
        ".hg",
        "bower_components",
        "jspm_packages",
        ".cache",
        ".parcel-cache",
        "env",
        ".env",
        "site-packages",
        "lib64",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum EditorPreference {
    #[default]
    System,
    Vscode,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct AppSettings {
    pub editor: EditorPreference,
    pub ai: AiSettings,
    pub scan: ScanSettings,
    pub credentials: CredentialPresence,
    pub theme: String,
    /// Explicit path to a cve-bin-tool executable. Empty means "find it on
    /// PATH". Defaulted so settings files written before binary scanning
    /// existed still load.
    #[serde(default)]
    pub binary_scanner_path: Option<String>,
    /// How cve-bin-tool runs: "auto" | "native" | "docker". Docker is often the
    /// runtime that works, since our image carries the upstream NVD fix.
    #[serde(default)]
    pub binary_scanner_runtime: Option<String>,
    /// Explicit grype path. Empty means "find it on PATH".
    #[serde(default)]
    pub grype_path: Option<String>,
    /// Extra hosts the assistant's `web_fetch` tool may read from, on top of
    /// the advisory sources in `agent::egress::DEFAULT_ALLOWED_HOSTS`. Entries
    /// may be bare hosts or pasted URLs. Defaulted so settings files written
    /// before the egress policy existed still load.
    #[serde(default)]
    pub agent_allowed_fetch_hosts: Vec<String>,
    /// Limits for Template scans against live targets. Defaulted so settings
    /// files written before live scanning existed still load. Values are
    /// clamped to their allowed ranges when a scan uses them; an invalid
    /// proxy fails that scan with a clear error. The per-run authorization
    /// acknowledgement is never stored here.
    #[serde(default)]
    pub live_scan: LiveScanSettings,
}

/// Live-target scan limits (Settings > Live scanning).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct LiveScanSettings {
    /// Requests per second across the whole run (1..=1000).
    pub requests_per_second: u32,
    /// Requests in flight to one host (1..=100).
    pub per_host_concurrency: u32,
    /// Connect and overall timeout of one attempt, in seconds (1..=120).
    pub timeout_seconds: u32,
    /// Response cap per request, in KiB (1..=32768).
    pub max_response_kb: u32,
    /// Outbound attempts per run; reaching it makes the run Incomplete.
    pub max_requests: u64,
    /// An explicit http:// or https:// proxy for HTTP templates. Proxy
    /// environment variables are never read.
    pub proxy: Option<String>,
}

/// Accepted ranges of the live-scan numbers (inclusive).
pub const LIVE_RPS_RANGE: (u64, u64) = (1, 1000);
pub const LIVE_PER_HOST_RANGE: (u64, u64) = (1, 100);
pub const LIVE_TIMEOUT_SECONDS_RANGE: (u64, u64) = (1, 120);
pub const LIVE_RESPONSE_KB_RANGE: (u64, u64) = (1, 32 * 1024);

impl LiveScanSettings {
    /// Checks the settings as they are about to be saved. Saving rejects
    /// rather than clamps, so what is stored is what the user chose; a file
    /// written by another version is still loaded as is and clamped (with a
    /// note) when a scan uses it. The proxy text is never echoed: it may
    /// hold a credential.
    pub fn validate(&self) -> Result<(), String> {
        let check = |name: &str, value: u64, (low, high): (u64, u64)| {
            if (low..=high).contains(&value) {
                Ok(())
            } else {
                Err(format!(
                    "The live-scan {name} must be between {low} and {high}; {value} was given."
                ))
            }
        };
        check(
            "requests per second",
            u64::from(self.requests_per_second),
            LIVE_RPS_RANGE,
        )?;
        check(
            "concurrent requests per host",
            u64::from(self.per_host_concurrency),
            LIVE_PER_HOST_RANGE,
        )?;
        check(
            "timeout in seconds",
            u64::from(self.timeout_seconds),
            LIVE_TIMEOUT_SECONDS_RANGE,
        )?;
        check(
            "response cap in KiB",
            u64::from(self.max_response_kb),
            LIVE_RESPONSE_KB_RANGE,
        )?;
        check("request budget", self.max_requests, (1, u64::MAX))?;
        if let Some(text) = self
            .proxy
            .as_deref()
            .map(str::trim)
            .filter(|p| !p.is_empty())
        {
            let url = reqwest::Url::parse(text)
                .map_err(|error| format!("The live-scan proxy is not a valid URL ({error})."))?;
            if !matches!(url.scheme(), "http" | "https") {
                return Err(format!(
                    "The live-scan proxy must be an http:// or https:// URL, not {}://.",
                    url.scheme()
                ));
            }
            if url.host_str().is_none_or(str::is_empty) {
                return Err("The live-scan proxy URL has no host.".into());
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Err("The live-scan proxy URL carries a user name or password; credentials in the proxy URL are not supported because settings are not a secret store. Use a proxy that does not need credentials in its URL.".into());
            }
        }
        Ok(())
    }
}

impl Default for LiveScanSettings {
    fn default() -> Self {
        Self {
            requests_per_second: 50,
            per_host_concurrency: 10,
            timeout_seconds: 10,
            max_response_kb: 4096,
            max_requests: 100_000,
            proxy: None,
        }
    }
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            editor: EditorPreference::default(),
            ai: AiSettings::default(),
            scan: ScanSettings::default(),
            credentials: CredentialPresence::default(),
            theme: "dark".into(),
            binary_scanner_path: None,
            binary_scanner_runtime: None,
            grype_path: None,
            agent_allowed_fetch_hosts: Vec::new(),
            live_scan: LiveScanSettings::default(),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ChatRequest {
    pub messages: Vec<ChatMessage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    /// Client-chosen id used to aggregate per-conversation token/cost usage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
    /// When `false`, a turn that would otherwise compact the conversation is
    /// sent as-is instead, so a "retry with full context" can force the whole
    /// history through after the user raises the window or switches models.
    #[serde(default = "default_allow_compaction")]
    pub allow_compaction: bool,
}

fn default_allow_compaction() -> bool {
    true
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct StreamStarted {
    pub run_id: String,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Usage {
    pub prompt_tokens: u32,
    pub completion_tokens: u32,
    pub total_tokens: u32,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct ChatResponse {
    pub content: String,
    pub model: Option<String>,
    pub usage: Option<Usage>,
}

#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct AiStatus {
    pub ok: bool,
    pub message: String,
    pub model: Option<String>,
    pub latency_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_request_defaults_to_allowing_compaction() {
        // Older clients that never send `allowCompaction` must still get
        // auto-compaction, so the flag is opt-out rather than opt-in.
        let request: ChatRequest = serde_json::from_str(
            r#"{"messages":[{"role":"user","content":"hi"}],"conversationId":"c1"}"#,
        )
        .expect("deserialize without allowCompaction");
        assert!(request.allow_compaction);

        let request: ChatRequest = serde_json::from_str(
            r#"{"messages":[{"role":"user","content":"hi"}],"allowCompaction":false}"#,
        )
        .expect("deserialize with explicit false");
        assert!(!request.allow_compaction);
    }

    #[test]
    fn old_dependency_projections_default_to_unknown_advisory_coverage() {
        let summary: DepScanSummary = serde_json::from_str(
            r#"{"path":"/project","lockfilesFound":[],"packagesFound":0,"packagesQueried":0,"vulnerabilitiesFound":0,"durationMs":0}"#,
        )
        .expect("old projection remains readable");
        assert_eq!(summary.advisory_source, "unknown");
        assert_eq!(summary.enrichment.status, "unknown");
        assert!(summary.run_id.is_none());

        assert!(matches!(
            summary.advisory_coverage,
            AdvisoryCoverage::Unknown
        ));
    }
}
