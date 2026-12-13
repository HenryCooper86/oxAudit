//! Attaching CVEs to natively detected components.
//!
//! The native scanner produces an inventory; this turns it into a scan. It
//! deliberately does not build a local vulnerability database — that is the
//! single decision that makes cve-bin-tool unusable on a fresh machine, since
//! it refuses to start until a gigabyte has downloaded. oxAudit already has a
//! rate-limited, cached NVD client and an OSV client, and a scan produces tens
//! of components rather than hundreds of thousands.
//!
//! **Two sources, each used where it is authoritative.** This is not
//! redundancy; a detection can only be answered by one of them:
//!
//! - A component found by **signature** carries a vendor and an upstream
//!   version, which is exactly the shape of a CPE — so it goes to **NVD**.
//! - A component found by the **ELF package note** carries a distribution
//!   package name and a packaged version, with no CPE vendor at all — so it
//!   goes to **OSV**, whose distribution ecosystems are keyed on precisely
//!   that.
//!
//! Sending either to the other returns nothing. Measured against the live
//! APIs: `virtualMatchString=cpe:2.3:a:openssl:openssl:3.0.2` returns 56 CVEs,
//! while the same query with `*` in the vendor position returns none — NVD does
//! not treat it as a wildcard, so there is no CPE query for a component whose
//! vendor we do not know. Conversely OSV answers
//! `{"ecosystem":"Debian","name":"curl","version":"7.88.1-10+deb12u5"}` with 68
//! entries, and answers nothing at all for an upstream version.

use std::collections::HashMap;

use serde_json::Value;

use super::scan::Detection;
use crate::binscan::report::{normalize_severity, BinaryVulnerability};
use crate::models::Dependency;

/// Identifies where a CVE came from, on the component's vulnerability list.
pub const SOURCE_NVD: &str = "NVD";
pub const SOURCE_OSV: &str = "OSV";

/// How a component is keyed for enrichment: the same key `scan::fold` groups on.
pub type ComponentKey = (String, String);

pub fn component_key(product: &str, version: &str) -> ComponentKey {
    (product.to_ascii_lowercase(), version.to_string())
}

/// One component, with everything needed to ask about it.
#[derive(Debug, Clone, PartialEq)]
pub struct ComponentQuery {
    pub key: ComponentKey,
    pub vendor: String,
    pub product: String,
    /// Upstream version — what NVD's CPE data is keyed on.
    pub version: String,
    /// Packaged version — what OSV's distribution ecosystems compare against.
    pub raw_version: String,
    pub ecosystem: Option<String>,
    /// The name OSV knows this by, which is the distribution's package name and
    /// not necessarily the canonical product. `libzstd` for `zstandard`.
    pub osv_name: Option<String>,
}

/// Map an ELF package note's `type`/`os` onto an OSV ecosystem.
///
/// Returns `None` for a distribution OSV does not carry, which is honest: it
/// leads to "not queried" rather than "no vulnerabilities found", and those are
/// very different statements to put in front of someone auditing firmware.
///
/// The release is deliberately left off. OSV accepts a bare `Debian` and
/// answers across every release, which is what we want — the note says which
/// distribution built the binary, never which release it is running on, and
/// guessing one would narrow the answer on no evidence.
pub fn osv_ecosystem(kind: &str, os: &str) -> Option<String> {
    let os = os.trim().to_ascii_lowercase();
    let ecosystem = match os.as_str() {
        "debian" => "Debian",
        "ubuntu" => "Ubuntu",
        "alpine" => "Alpine",
        "rocky linux" | "rocky" => "Rocky Linux",
        "almalinux" | "alma" => "AlmaLinux",
        "wolfi" => "Wolfi",
        "chainguard" => "Chainguard",
        "mageia" => "Mageia",
        "photon os" | "photon" => "Photon OS",
        "opensuse" => "openSUSE",
        "suse" | "sles" => "SUSE",
        _ => {
            // Some builders leave `os` empty and only set `type`. `deb` alone
            // is not enough to name an ecosystem — Debian and Ubuntu are
            // different answers — so this stays unqueried rather than guessing.
            let _ = kind;
            return None;
        }
    };
    Some(ecosystem.to_string())
}

/// A CPE 2.3 match string for NVD's `virtualMatchString`, or `None` when the
/// component cannot be expressed as one.
///
/// The inputs are read out of a scanned binary, so they are attacker-influenced
/// and go into a URL. Rather than escape, anything outside the character set a
/// real CPE uses is refused — a component we cannot name precisely is one we
/// cannot query precisely either, so nothing is lost by declining.
pub fn cpe_match_string(vendor: &str, product: &str, version: &str) -> Option<String> {
    fn component(raw: &str) -> Option<String> {
        let value = raw.trim().to_ascii_lowercase();
        if value.is_empty() {
            return None;
        }
        let valid = value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
        let starts_well = value.starts_with(|c: char| c.is_ascii_alphanumeric());
        (valid && starts_well).then_some(value)
    }

    let vendor = component(vendor)?;
    let product = component(product)?;
    // NVD files a pre-release under the release it leads to (`253~rc1`).
    let version = component(version.split('~').next().unwrap_or(version))?;
    // Operating systems and firmware OSes live under CPE part `o`, while
    // libraries and applications live under `a`.
    let part = if matches!(
        (vendor.as_str(), product.as_str()),
        ("openwrt", "openwrt") | ("linux", "linux_kernel") | ("alpine", "alpine_linux")
    ) {
        'o'
    } else {
        'a'
    };
    Some(format!("cpe:2.3:{part}:{vendor}:{product}:{version}"))
}

/// Pull the fields the UI renders out of an NVD `cves/2.0` response.
///
/// Preferring CVSS v3.1 over v2 matters: the two disagree by design, and an
/// unlabelled mixture of the two makes a severity column meaningless. Where
/// only v2 exists it is used and labelled as such.
pub fn parse_nvd(json: &Value) -> Vec<BinaryVulnerability> {
    let mut out = Vec::new();
    let Some(entries) = json.get("vulnerabilities").and_then(Value::as_array) else {
        return out;
    };

    for entry in entries {
        let Some(cve) = entry.get("cve") else {
            continue;
        };
        let Some(id) = cve.get("id").and_then(Value::as_str) else {
            continue;
        };

        let metrics = cve.get("metrics");
        let preferred = [
            "cvssMetricV40",
            "cvssMetricV31",
            "cvssMetricV30",
            "cvssMetricV2",
        ]
        .into_iter()
        .find_map(|key| {
            metrics?
                .get(key)
                .and_then(Value::as_array)
                .and_then(|list| list.first())
        });

        let data = preferred.and_then(|metric| metric.get("cvssData"));
        let score = data
            .and_then(|d| d.get("baseScore"))
            .and_then(Value::as_f64);
        let vector = data
            .and_then(|d| d.get("vectorString"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let cvss_version = data
            .and_then(|d| d.get("version"))
            .and_then(Value::as_str)
            .map(str::to_string);
        // v3 puts the rating in cvssData; v2 puts it on the metric itself.
        let severity = data
            .and_then(|d| d.get("baseSeverity"))
            .and_then(Value::as_str)
            .or_else(|| {
                preferred
                    .and_then(|m| m.get("baseSeverity"))
                    .and_then(Value::as_str)
            })
            .map(normalize_severity)
            .unwrap_or_else(|| "unknown".to_string());

        out.push(BinaryVulnerability {
            cve_id: id.to_string(),
            severity,
            score,
            cvss_version,
            cvss_vector: vector,
            source: SOURCE_NVD.to_string(),
            remarks: None,
            epss_probability: None,
            epss_percentile: None,
            known_exploited: false,
            ransomware: false,
            public_exploit: false,
            fixed_in: None,
            review: None,
        });
    }
    out
}

/// The CVE id inside an OSV identifier.
///
/// OSV names its distribution records `DEBIAN-CVE-2022-4899`, `UBUNTU-CVE-…`
/// and so on, and those records carry no aliases.
pub fn cve_id_from_osv(id: &str) -> String {
    if let Some(index) = id.find("CVE-") {
        let candidate = &id[index..];
        let looks_like_a_cve = candidate
            .strip_prefix("CVE-")
            .map(|rest| {
                let mut parts = rest.splitn(2, '-');
                let year = parts.next().unwrap_or_default();
                let number = parts.next().unwrap_or_default();
                year.len() == 4
                    && year.chars().all(|c| c.is_ascii_digit())
                    && !number.is_empty()
                    && number.chars().all(|c| c.is_ascii_digit())
            })
            .unwrap_or(false);
        if looks_like_a_cve {
            return candidate.to_string();
        }
    }
    id.to_string()
}

/// Convert an OSV result into the shape the binary-scan UI renders.
///
/// `fixed_in` is the reason this path is worth having beyond coverage: OSV
/// reports the version that carries the fix, and cve-bin-tool never does.
pub fn from_osv(vulnerability: &crate::models::Vulnerability) -> BinaryVulnerability {
    // Prefer an explicit CVE alias. Distribution records have no `aliases`
    // array at all, so the number has to come out of the id itself — and it
    // must, because DEBIAN-CVE-2022-4899 is not something a user can look up
    // anywhere.
    let cve_id = vulnerability
        .aliases
        .iter()
        .find(|alias| alias.starts_with("CVE-"))
        .cloned()
        .unwrap_or_else(|| cve_id_from_osv(&vulnerability.id));

    BinaryVulnerability {
        cve_id,
        severity: vulnerability
            .severity
            .as_deref()
            .map(normalize_severity)
            .unwrap_or_else(|| "unknown".to_string()),
        score: vulnerability.cvss_score.map(f64::from),
        cvss_version: None,
        cvss_vector: None,
        source: SOURCE_OSV.to_string(),
        remarks: None,
        epss_probability: None,
        epss_percentile: None,
        known_exploited: false,
        ransomware: false,
        public_exploit: false,
        fixed_in: vulnerability.fixed_versions.first().cloned(),
        review: None,
    }
}

/// Build the query list from raw detections.
///
/// Detections with no version are dropped: there is no useful question to ask
/// about "some OpenSSL". They still appear as components, so the finding is not
/// lost — it simply cannot be enriched.
pub fn queries_from(detections: &[Detection]) -> Vec<ComponentQuery> {
    let mut seen: HashMap<ComponentKey, ComponentQuery> = HashMap::new();
    // The name OSV knows a package by: its source package where the
    // distribution files advisories that way, its own name otherwise.
    let osv_name = |detection: &Detection| match (&detection.source_package, &detection.ecosystem) {
        (Some(source), Some(ecosystem))
            if super::os_packages::files_advisories_under_source(ecosystem) =>
        {
            Some(source.clone())
        }
        _ => detection.package_name.clone(),
    };

    for detection in detections {
        let Some(version) = detection.version.as_deref().filter(|v| !v.is_empty()) else {
            continue;
        };
        let key = component_key(&detection.product, version);
        let entry = seen.entry(key.clone()).or_insert_with(|| ComponentQuery {
            key,
            vendor: detection.vendor.clone(),
            product: detection.product.clone(),
            version: version.to_string(),
            raw_version: detection
                .raw_version
                .clone()
                .unwrap_or_else(|| version.to_string()),
            ecosystem: detection.ecosystem.clone(),
            osv_name: osv_name(detection),
        });
        // One file may be seen by both detectors. Keep whichever fact the other
        // lacks, so a component detected by note *and* signature can be asked
        // about both ways.
        if entry.vendor.is_empty() && !detection.vendor.is_empty() {
            entry.vendor = detection.vendor.clone();
        }
        if entry.ecosystem.is_none() {
            entry.ecosystem = detection.ecosystem.clone();
        }
        if entry.osv_name.is_none() {
            entry.osv_name = osv_name(detection);
        }
        if entry.raw_version == entry.version {
            // A packaged version is strictly more useful to OSV than an
            // upstream one, so a note's version wins over a signature's.
            if let Some(raw) = detection.raw_version.as_deref() {
                if raw != version {
                    entry.raw_version = raw.to_string();
                }
            }
        }
    }

    let mut queries: Vec<ComponentQuery> = seen.into_values().collect();
    queries.sort_by(|a, b| a.key.cmp(&b.key));
    queries
}

/// The OSV dependencies for one query, when it names an ecosystem: one per
/// ecosystem the identity spans (both RHEL content streams; one otherwise).
fn osv_dependencies_for(query: &ComponentQuery) -> Vec<Dependency> {
    let Some(ecosystem) = query.ecosystem.as_deref() else {
        return Vec::new();
    };
    super::os_packages::osv_query_ecosystems(ecosystem)
        .into_iter()
        .map(|ecosystem| Dependency {
            license: None,
            occurrence: Default::default(),
            ecosystem,
            // OSV's distribution ecosystems key on the distribution's own
            // package name; the canonical product would match nothing.
            name: query
                .osv_name
                .clone()
                .unwrap_or_else(|| query.product.clone()),
            version: query.raw_version.clone(),
            lockfile: String::new(),
        })
        .collect()
}

/// Add vulnerabilities to a component, once each: a RHEL package asked about
/// in both content streams can hear about the same advisory twice.
fn record(
    found: &mut HashMap<ComponentKey, Vec<BinaryVulnerability>>,
    key: &ComponentKey,
    vulnerabilities: impl Iterator<Item = BinaryVulnerability>,
) {
    let entry = found.entry(key.clone()).or_default();
    for vulnerability in vulnerabilities {
        if !entry.contains(&vulnerability) {
            entry.push(vulnerability);
        }
    }
}

/// One OSV lookup per distinct question, with every component that asked it.
///
/// Several binaries built from one source (`libssl3`, `libcrypto3` from
/// `openssl`) ask OSV the same thing; the answer belongs to all of them.
pub(crate) fn osv_lookups(queries: &[ComponentQuery]) -> Vec<(Dependency, Vec<ComponentKey>)> {
    let mut lookups: Vec<(Dependency, Vec<ComponentKey>)> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for query in queries {
        for dependency in osv_dependencies_for(query) {
            let key = crate::deps::osv::dependency_query_key(&dependency);
            match index.get(&key) {
                Some(&at) => lookups[at].1.push(query.key.clone()),
                None => {
                    index.insert(key, lookups.len());
                    lookups.push((dependency, vec![query.key.clone()]));
                }
            }
        }
    }
    lookups
}

/// Answer the OSV half of the queries from a local advisory database, with no
/// network at all.
///
/// Coverage is stated, never implied: ecosystems the database does not carry
/// (a bare `Debian` from an ELF package note when only one release was
/// downloaded, an undownloaded release) are named in a note rather than
/// silently answering nothing. A bare distribution query reads every
/// release's advisories, as OSV's online API does. CPE-keyed
/// components have no offline source — NVD is online-only — so callers
/// running offline say that separately.
pub fn enrich_local(
    db: &crate::advisories::store::AdvisoryDb,
    queries: &[ComponentQuery],
) -> Enrichment {
    let mut found: HashMap<ComponentKey, Vec<BinaryVulnerability>> = HashMap::new();
    let mut notes = Vec::new();

    let available: std::collections::BTreeSet<String> =
        db.ecosystems().unwrap_or_default().into_iter().collect();
    let mut covered: Vec<(&ComponentQuery, Dependency)> = Vec::new();
    let mut uncovered_names: Vec<String> = Vec::new();
    // Components, not per-stream queries: a RHEL package missing two streams
    // is one component the database cannot fully answer.
    let mut uncovered_components: std::collections::HashSet<&ComponentKey> =
        std::collections::HashSet::new();
    for (query, dependency) in queries.iter().flat_map(|query| {
        osv_dependencies_for(query)
            .into_iter()
            .map(move |d| (query, d))
    }) {
        if available.iter().any(|scope| {
            crate::advisories::versioning::ecosystem_within(scope, &dependency.ecosystem)
        }) {
            covered.push((query, dependency));
        } else {
            uncovered_components.insert(&query.key);
            if !uncovered_names.contains(&dependency.ecosystem) {
                uncovered_names.push(dependency.ecosystem.clone());
            }
        }
    }
    let uncovered_count = uncovered_components.len();

    let mut incomplete = false;

    if !covered.is_empty() {
        // Each distinct (ecosystem, name, version) is matched once, however
        // many binaries share it.
        let mut seen = std::collections::HashSet::new();
        let dependencies: Vec<Dependency> = covered
            .iter()
            .map(|(_, d)| d)
            .filter(|d| seen.insert(crate::deps::osv::dependency_query_key(d)))
            .cloned()
            .collect();
        match crate::advisories::matching::query_local(db, &dependencies) {
            Ok(outcome) => {
                for (query, dependency) in &covered {
                    if let Some(vulnerabilities) = outcome
                        .results
                        .get(&crate::deps::osv::dependency_query_key(dependency))
                    {
                        record(&mut found, &query.key, vulnerabilities.iter().map(from_osv));
                    }
                }
                notes.extend(outcome.notes.warnings());
            }
            Err(error) => {
                incomplete = true;
                notes.push(format!("local advisory matching did not complete: {error}"))
            }
        }
    }

    if uncovered_count > 0 {
        uncovered_names.sort();
        notes.push(format!(
            "{uncovered_count} component query(ies) name ecosystem(s) the advisory database does not carry ({}); download them with `advisory-db update --ecosystem …` or scan online",
            uncovered_names.join(", ")
        ));
    }

    Enrichment {
        found,
        notes,
        incomplete: incomplete || uncovered_count > 0,
    }
}

/// Fold two records of one CVE into the richer one. The severity is the
/// higher rating, with the score and vector that rate it; everything else —
/// OSV's fix version, NVD's CVSS, either source's exploitation evidence — is
/// kept from whichever has it. The first record keeps its source and review.
fn merge(existing: &mut BinaryVulnerability, incoming: BinaryVulnerability) {
    if severity_rank(&incoming.severity) > severity_rank(&existing.severity) {
        existing.severity.clone_from(&incoming.severity);
        existing.score = incoming.score;
        existing.cvss_version.clone_from(&incoming.cvss_version);
        existing.cvss_vector.clone_from(&incoming.cvss_vector);
    } else if existing.score.is_none() {
        existing.score = incoming.score;
        existing.cvss_version.clone_from(&incoming.cvss_version);
        existing.cvss_vector.clone_from(&incoming.cvss_vector);
    }
    if existing.fixed_in.is_none() {
        existing.fixed_in = incoming.fixed_in;
    }
    if existing.remarks.is_none() {
        existing.remarks = incoming.remarks;
    }
    if existing.epss_probability.is_none() {
        existing.epss_probability = incoming.epss_probability;
        existing.epss_percentile = incoming.epss_percentile;
    }
    existing.known_exploited |= incoming.known_exploited;
    existing.ransomware |= incoming.ransomware;
    existing.public_exploit |= incoming.public_exploit;
}

/// Attach vulnerabilities to a result and recompute its counts.
///
/// Takes the whole result rather than its components so the summary cannot be
/// left stale: a caller who attached CVEs and forgot to re-tally would produce
/// a report whose headline numbers say zero while the list below shows
/// findings.
///
/// De-duplicates by CVE id within a component: NVD and OSV overlap, and the
/// same CVE arriving twice would inflate every number in the summary.
pub fn apply(
    result: &mut crate::binscan::report::BinaryScanResult,
    mut found: HashMap<ComponentKey, Vec<BinaryVulnerability>>,
) {
    for component in result.components.iter_mut() {
        let key = component_key(&component.product, &component.version);
        let Some(vulnerabilities) = found.remove(&key) else {
            continue;
        };
        for vulnerability in vulnerabilities {
            match component
                .vulnerabilities
                .iter_mut()
                .find(|existing| existing.cve_id == vulnerability.cve_id)
            {
                // NVD and OSV describe one CVE in different detail.
                Some(existing) => merge(existing, vulnerability),
                None => component.vulnerabilities.push(vulnerability),
            }
        }
        // Most severe first, so the badge and the list agree.
        component.vulnerabilities.sort_by(|a, b| {
            severity_rank(&b.severity)
                .cmp(&severity_rank(&a.severity))
                .then(a.cve_id.cmp(&b.cve_id))
        });
    }
    result.summary = crate::binscan::report::summarize(&result.components);
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

// --- the network layer -----------------------------------------------------

/// Most components we will ask NVD about in one scan.
///
/// Without an API key NVD allows five requests per thirty seconds, so each
/// query costs about six seconds of wall clock. A firmware image with two
/// hundred components would take twenty minutes. The cap bounds that, and
/// whatever it excludes is *reported* rather than quietly dropped — a scan that
/// looks complete but is not is the failure mode this whole module exists to
/// avoid.
pub const MAX_NVD_QUERIES: usize = 100;

pub struct Enrichment {
    pub found: HashMap<ComponentKey, Vec<BinaryVulnerability>>,
    /// Things the user needs to know that are not failures: a rate-limit
    /// warning, a cap, a source that did not answer.
    pub notes: Vec<String>,
    /// A source could not answer something it was asked, so the inventory's
    /// vulnerabilities are only partly evaluated.
    pub incomplete: bool,
}

/// Which components no advisory source can be asked about. Counted whatever
/// else could be, so a note never depends on the query list being non-empty.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AdvisoryCoverage {
    /// Components with no version: there is no question to ask about them.
    pub versionless: usize,
    /// Components with a version that name neither a CPE vendor nor an OSV
    /// ecosystem.
    pub unqueryable: usize,
}

pub fn advisory_coverage(
    components: &[crate::binscan::report::BinaryComponent],
    queries: &[ComponentQuery],
) -> AdvisoryCoverage {
    AdvisoryCoverage {
        versionless: components
            .iter()
            .filter(|component| component.version.is_empty())
            .count(),
        unqueryable: queries
            .iter()
            .filter(|query| {
                query.ecosystem.is_none()
                    && cpe_match_string(&query.vendor, &query.product, &query.version).is_none()
            })
            .count(),
    }
}

/// NVD's page size: the API caps `resultsPerPage` at 2000, and a page of 200
/// is a few hundred kilobytes.
const NVD_PAGE_SIZE: usize = 200;
/// Most pages read for one component. Ten thousand records is past anything
/// short of a CPE that matches half a product family, and without an API key
/// each page costs six seconds.
const MAX_NVD_PAGES: usize = 50;

/// Where the next page of an NVD answer starts, or `None` once every record
/// has been read or the page budget ends the search. An empty page ends it
/// too: an answer that promises more than it returns must not loop.
fn next_nvd_start(total: usize, start: usize, received: usize, pages: usize) -> Option<usize> {
    let consumed = start + received;
    if received == 0 || consumed >= total {
        return None;
    }
    (pages < MAX_NVD_PAGES).then_some(consumed)
}

/// How many OSV lookups an image scan keeps in flight. OSV is not
/// rate-limited the way NVD is; a handful in parallel turns minutes into
/// seconds for images full of Go binaries without hammering the API.
pub(crate) const OSV_CONCURRENCY: usize = 8;

/// Run `query` for every lookup, up to [`OSV_CONCURRENCY`] at a time, and
/// return the results in lookup order. A lookup not started because the scan
/// was cancelled is `None`.
pub(crate) async fn run_osv_lookups<V, F, Fut>(
    lookups: &[(Dependency, Vec<ComponentKey>)],
    cancel: &std::sync::atomic::AtomicBool,
    on_progress: &(dyn Fn(String) + Send + Sync),
    query: F,
) -> Vec<Option<Result<Vec<V>, String>>>
where
    F: Fn(Dependency) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<V>, String>>,
{
    use futures::stream::{self, StreamExt};
    use std::sync::atomic::Ordering;
    let total = lookups.len();
    // The futures are built in a plain loop (not inside a stream combinator)
    // so they stay `Send` for the commands that spawn this work. An async
    // block does nothing until polled, so the cancellation check and the
    // request both happen only when `buffered` starts it.
    let mut pending = Vec::with_capacity(total);
    for (index, (dependency, _)) in lookups.iter().enumerate() {
        let request = query(dependency.clone());
        let label = format!(
            "OSV {}/{}: {} {}",
            index + 1,
            total,
            dependency.name,
            dependency.version
        );
        pending.push(async move {
            if cancel.load(Ordering::Relaxed) {
                return None;
            }
            on_progress(label);
            Some(request.await)
        });
    }
    // `buffered` keeps input order, so findings and notes stay deterministic
    // however the requests interleave.
    stream::iter(pending)
        .buffered(OSV_CONCURRENCY)
        .collect()
        .await
}

/// Ask both sources about every component they can answer for.
///
/// A failure in one source is a note, not an error. The two see different
/// things, so half an answer is worth far more than none.
pub async fn enrich(
    state: &crate::cve::CveState,
    cache_dir: &std::path::Path,
    nvd_api_key: Option<&str>,
    queries: &[ComponentQuery],
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    on_progress: std::sync::Arc<dyn Fn(String) + Send + Sync>,
) -> Enrichment {
    use std::sync::atomic::Ordering;

    let mut found: HashMap<ComponentKey, Vec<BinaryVulnerability>> = HashMap::new();
    let mut notes = Vec::new();
    let mut incomplete = false;

    // OSV first, one request per distribution package.
    //
    // Not the batch endpoint, even though it would be a single request:
    // `/v1/querybatch` answers with ids and modification times only, so every
    // record comes back with no severity, no CVSS vector and no fixed version.
    // Measured, that turns four real Debian findings into four entries rated
    // "unknown" with no remediation — worse than useless, because a summary
    // reading "0 critical, 0 high" invites the reader to relax. OSV is fast and
    // is not rate-limited the way NVD is, so the extra requests are cheap.
    let lookups = osv_lookups(queries);
    if !lookups.is_empty() {
        let results = run_osv_lookups(
            &lookups,
            &cancel,
            on_progress.as_ref(),
            |dependency| async move {
                state
                    .osv
                    .query_package(&dependency.ecosystem, &dependency.name, &dependency.version)
                    .await
            },
        )
        .await;
        let completed = results.iter().filter(|result| result.is_some()).count();
        for ((dependency, keys), result) in lookups.iter().zip(results) {
            match result {
                Some(Ok(vulnerabilities)) => {
                    for key in keys {
                        record(&mut found, key, vulnerabilities.iter().map(from_osv));
                    }
                }
                Some(Err(error)) => {
                    incomplete = true;
                    notes.push(format!(
                        "OSV lookup for {} {} failed: {error}",
                        dependency.name, dependency.version
                    ))
                }
                None => {}
            }
        }
        if completed < lookups.len() {
            notes.push(format!(
                "cancelled after {completed} of {} OSV lookups; results are partial",
                lookups.len()
            ));
        }
    }

    // NVD second: one throttled request per component.
    let askable: Vec<(&ComponentQuery, String)> = queries
        .iter()
        .filter_map(|query| {
            cpe_match_string(&query.vendor, &query.product, &query.version).map(|cpe| (query, cpe))
        })
        .collect();

    if askable.len() > MAX_NVD_QUERIES {
        notes.push(format!(
            "{} components could be looked up in NVD; only the first {} were, to stay inside its rate limit. Set an NVD API key in Settings to raise it.",
            askable.len(),
            MAX_NVD_QUERIES
        ));
    }
    if !askable.is_empty() && nvd_api_key.is_none() {
        notes.push(
            "No NVD API key is set, so lookups are limited to five requests per thirty seconds. Setting one in Settings makes this roughly ten times faster."
                .to_string(),
        );
    }

    let total = askable.len().min(MAX_NVD_QUERIES);
    'lookups: for (index, (query, cpe)) in askable.into_iter().take(MAX_NVD_QUERIES).enumerate() {
        if cancel.load(Ordering::Relaxed) {
            notes.push(format!(
                "cancelled after {index} of {total} NVD lookups; results are partial"
            ));
            break;
        }
        on_progress(format!(
            "NVD {}/{}: {} {}",
            index + 1,
            total,
            query.product,
            query.version
        ));
        // NVD answers a page at a time; a component as widely filed as curl
        // has more records than one page, and the later pages hold real CVEs.
        let (mut start, mut pages, mut unread) = (0, 0, 0);
        loop {
            if cancel.load(Ordering::Relaxed) {
                notes.push(format!(
                    "cancelled during NVD lookup {} of {total}; results are partial",
                    index + 1
                ));
                break 'lookups;
            }
            match state
                .nvd_get(
                    &[
                        ("virtualMatchString", cpe.clone()),
                        ("resultsPerPage", NVD_PAGE_SIZE.to_string()),
                        ("startIndex", start.to_string()),
                    ],
                    nvd_api_key,
                )
                .await
            {
                Ok(json) => {
                    let parsed = parse_nvd(&json);
                    let page_len = parsed.len();
                    pages += 1;
                    let records = json
                        .get("totalResults")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    unread = records.saturating_sub((start + page_len) as u64) as usize;
                    if !parsed.is_empty() {
                        found.entry(query.key.clone()).or_default().extend(parsed);
                    }
                    match next_nvd_start(records as usize, start, page_len, pages) {
                        Some(next) => start = next,
                        None => break,
                    }
                }
                Err(error) => {
                    // A source that did not answer leaves this component unevaluated.
                    incomplete = true;
                    notes.push(format!(
                        "NVD lookup for {} {} failed: {error}",
                        query.product, query.version
                    ));
                    break;
                }
            }
        }
        if unread > 0 {
            incomplete = true;
            notes.push(format!(
                "NVD lookup for {} {} stopped after {pages} page(s) with {unread} record(s) unread; those CVEs are not evaluated",
                query.product, query.version
            ));
        }
    }

    // Exploitation signal: rank the CVEs just found by whether they are known
    // to be exploited (CISA KEV) and their EPSS score. This finds no new CVEs;
    // it answers "which of these do I fix first?", which is the question a scan
    // with dozens of findings actually raises.
    let cve_ids: Vec<String> = found
        .values()
        .flatten()
        .map(|v| v.cve_id.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !cve_ids.is_empty() && !cancel.load(Ordering::Relaxed) {
        on_progress(format!(
            "checking {} CVE(s) against CISA KEV, EPSS, and public exploits",
            cve_ids.len()
        ));
        let (kev, epss, mut signal_notes) = crate::exploit::fetch(&state.http, &cve_ids).await;
        notes.append(&mut signal_notes);
        let (poc, mut poc_notes) = crate::exploit::fetch_poc_set(&state.http, cache_dir).await;
        notes.append(&mut poc_notes);
        let mut exploited = 0usize;
        for vulnerability in found.values_mut().flatten() {
            let signal = crate::exploit::combine(&kev, &epss, &vulnerability.cve_id);
            vulnerability.known_exploited = signal.known_exploited;
            vulnerability.ransomware = signal.ransomware;
            vulnerability.epss_probability = signal.epss.or(vulnerability.epss_probability);
            vulnerability.epss_percentile =
                signal.epss_percentile.or(vulnerability.epss_percentile);
            vulnerability.public_exploit = poc.has(&vulnerability.cve_id);
            if signal.known_exploited {
                exploited += 1;
            }
        }
        if exploited > 0 {
            notes.push(format!(
                "{exploited} of the CVEs found are in CISA's Known Exploited Vulnerabilities catalog."
            ));
        }
    }

    Enrichment {
        found,
        notes,
        incomplete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binscan::report::BinaryComponent;

    #[test]
    fn a_debian_package_note_names_an_osv_ecosystem() {
        assert_eq!(osv_ecosystem("deb", "Debian").as_deref(), Some("Debian"));
        assert_eq!(osv_ecosystem("deb", "ubuntu").as_deref(), Some("Ubuntu"));
        assert_eq!(osv_ecosystem("apk", "Alpine").as_deref(), Some("Alpine"));
    }

    #[test]
    fn an_unknown_distribution_is_not_queried_rather_than_guessed() {
        // "not queried" and "no vulnerabilities" must not look the same to
        // someone auditing firmware.
        assert_eq!(osv_ecosystem("deb", ""), None);
        assert_eq!(osv_ecosystem("rpm", "Some Vendor OS"), None);
    }

    #[test]
    fn a_cpe_needs_a_vendor_so_a_package_note_alone_cannot_make_one() {
        // Measured: NVD does not treat `*` in the vendor position as a
        // wildcard, so there is no query to fall back to.
        assert_eq!(cpe_match_string("", "zstd", "1.5.7"), None);
        // NVD knows the release a pre-release leads to, not Debian's `~`.
        assert_eq!(
            cpe_match_string("systemd_project", "systemd", "253~rc1").as_deref(),
            Some("cpe:2.3:a:systemd_project:systemd:253")
        );
        assert_eq!(
            cpe_match_string("openssl", "openssl", "3.0.2").as_deref(),
            Some("cpe:2.3:a:openssl:openssl:3.0.2")
        );
    }

    #[test]
    fn a_cpe_is_lowercased_the_way_nvd_keys_them() {
        assert_eq!(
            cpe_match_string("OpenSSL", "OpenSSL", "3.0.2").as_deref(),
            Some("cpe:2.3:a:openssl:openssl:3.0.2")
        );
    }

    #[test]
    fn a_component_name_carrying_url_or_cpe_syntax_is_refused() {
        // Product and version are read out of a scanned binary, so they are
        // attacker-influenced and end up in a request URL.
        assert_eq!(cpe_match_string("openssl", "openssl", "3.0.2&x=1"), None);
        assert_eq!(cpe_match_string("openssl", "open:ssl", "3.0.2"), None);
        assert_eq!(cpe_match_string("openssl", "openssl", "3.0.2 OR 1"), None);
        assert_eq!(cpe_match_string("openssl", "../../etc", "3.0.2"), None);
        assert_eq!(cpe_match_string("openssl", "-leading", "3.0.2"), None);
    }

    const REAL_NVD: &str = include_str!("../../../tests/fixtures/nvd_cpe_openssl.json");

    #[test]
    fn a_real_nvd_response_parses() {
        // Captured from services.nvd.nist.gov for
        // virtualMatchString=cpe:2.3:a:openssl:openssl:3.0.2.
        let json: Value = serde_json::from_str(REAL_NVD).expect("valid JSON");
        let parsed = parse_nvd(&json);

        assert_eq!(parsed.len(), 2, "the fixture holds two CVEs");
        let first = &parsed[0];
        assert!(first.cve_id.starts_with("CVE-"));
        assert_eq!(first.source, SOURCE_NVD);
        assert!(first.score.is_some());
        assert!(first.cvss_vector.is_some());
        assert!(
            first.severity.chars().all(|c| c.is_lowercase()),
            "NVD reports HIGH; the UI renders lowercase: {}",
            first.severity
        );
    }

    #[test]
    fn cvss_v31_is_preferred_over_v2_where_both_exist() {
        // The fixture's first entry carries both. Mixing the two scales in one
        // column would make the severity meaningless — v2 rates it 5.0 and
        // v3.1 rates the same CVE 7.5.
        let json: Value = serde_json::from_str(REAL_NVD).expect("valid JSON");
        let parsed = parse_nvd(&json);
        assert_eq!(parsed[0].cvss_version.as_deref(), Some("3.1"));
        assert_eq!(parsed[0].score, Some(7.5));
        assert_eq!(parsed[0].severity, "high");
    }

    #[test]
    fn a_response_with_no_vulnerabilities_yields_none_rather_than_failing() {
        let empty: Value = serde_json::json!({ "totalResults": 0, "vulnerabilities": [] });
        assert!(parse_nvd(&empty).is_empty());
        assert!(parse_nvd(&serde_json::json!({})).is_empty());
    }

    fn osv_vulnerability(
        id: &str,
        aliases: &[&str],
        fixed: &[&str],
    ) -> crate::models::Vulnerability {
        crate::models::Vulnerability {
            occurrence: Default::default(),
            affected_evidence: None,
            id: id.to_string(),
            aliases: aliases.iter().map(|a| a.to_string()).collect(),
            summary: String::new(),
            details: String::new(),
            severity: Some("HIGH".into()),
            cvss_score: Some(7.5),
            epss: None,
            epss_percentile: None,
            known_exploited: false,
            ransomware: false,
            public_exploit: false,
            direct_usage: Default::default(),
            ecosystem: "Debian".into(),
            package_name: "curl".into(),
            installed_version: "7.88.1-10+deb12u5".into(),
            fixed_versions: fixed.iter().map(|f| f.to_string()).collect(),
            affected_range: None,
            affected_functions: Vec::new(),
            referenced_functions: Vec::new(),
            references: Vec::new(),
            published: None,
            modified: None,
            lockfile: String::new(),
            review: None,
        }
    }

    #[test]
    fn an_osv_distribution_id_is_reported_under_its_cve_alias() {
        // OSV names these DEBIAN-CVE-2024-11053; the CVE id is what a user can
        // actually look up.
        let converted = from_osv(&osv_vulnerability(
            "DEBIAN-CVE-2024-11053",
            &["CVE-2024-11053"],
            &["8.11.1-1"],
        ));
        assert_eq!(converted.cve_id, "CVE-2024-11053");
        assert_eq!(converted.fixed_in.as_deref(), Some("8.11.1-1"));
        assert_eq!(converted.severity, "high");
        assert_eq!(converted.source, SOURCE_OSV);
    }

    #[test]
    fn an_osv_entry_with_no_cve_alias_keeps_its_own_id() {
        let converted = from_osv(&osv_vulnerability("GHSA-abcd-1234", &[], &[]));
        assert_eq!(converted.cve_id, "GHSA-abcd-1234");
        assert_eq!(converted.fixed_in, None);
    }

    #[test]
    fn a_distribution_record_with_no_aliases_still_yields_a_cve_id() {
        // Debian's OSV records carry no `aliases` array at all, so the id is
        // the only place the CVE number appears. DEBIAN-CVE-2022-4899 is not
        // something a user can look up anywhere.
        let converted = from_osv(&osv_vulnerability("DEBIAN-CVE-2022-4899", &[], &[]));
        assert_eq!(converted.cve_id, "CVE-2022-4899");
    }

    #[test]
    fn reading_a_cve_id_out_of_an_osv_id_is_conservative() {
        assert_eq!(cve_id_from_osv("DEBIAN-CVE-2022-4899"), "CVE-2022-4899");
        assert_eq!(cve_id_from_osv("UBUNTU-CVE-2024-56433"), "CVE-2024-56433");
        assert_eq!(cve_id_from_osv("CVE-2024-56433"), "CVE-2024-56433");
        // Not CVE-shaped: left exactly as it is rather than mangled into
        // something that looks like a real identifier.
        assert_eq!(cve_id_from_osv("GHSA-abcd-1234"), "GHSA-abcd-1234");
        assert_eq!(
            cve_id_from_osv("PYSEC-2021-CVE-bogus"),
            "PYSEC-2021-CVE-bogus"
        );
        assert_eq!(cve_id_from_osv("RUSTSEC-2021-0001"), "RUSTSEC-2021-0001");
    }

    fn detection(
        vendor: &str,
        product: &str,
        version: Option<&str>,
        raw: Option<&str>,
        ecosystem: Option<&str>,
    ) -> Detection {
        Detection {
            vendor: vendor.to_string(),
            product: product.to_string(),
            version: version.map(str::to_string),
            raw_version: raw.map(str::to_string),
            ecosystem: ecosystem.map(str::to_string),
            package_name: ecosystem.map(|_| product.to_string()),
            source_package: None,
            path: "/fw/lib/x.so".into(),
            source: super::super::scan::DetectionSource::Content,
            truncated: false,
        }
    }

    fn lookup(name: &str) -> (Dependency, Vec<ComponentKey>) {
        (
            Dependency {
                license: None,
                occurrence: Default::default(),
                ecosystem: "Debian:12".into(),
                name: name.into(),
                version: "1.0".into(),
                lockfile: String::new(),
            },
            vec![component_key(name, "1.0")],
        )
    }

    #[tokio::test]
    async fn osv_lookups_run_concurrently_and_keep_their_order() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::Arc;
        let lookups: Vec<_> = (0..12).map(|i| lookup(&format!("pkg{i}"))).collect();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let results = run_osv_lookups(
            &lookups,
            &AtomicBool::new(false),
            &|_| {},
            |dependency: Dependency| {
                let (in_flight, peak) = (in_flight.clone(), peak.clone());
                async move {
                    let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    // Later lookups finish first, so order is not completion order.
                    let index: u64 = dependency.name.trim_start_matches("pkg").parse().unwrap();
                    tokio::time::sleep(std::time::Duration::from_millis(40 - index * 3)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    if dependency.name == "pkg3" {
                        Err::<Vec<String>, String>("upstream timeout".into())
                    } else {
                        Ok(vec![dependency.name.clone()])
                    }
                }
            },
        )
        .await;
        assert!(peak.load(Ordering::SeqCst) > 1, "lookups overlapped");
        assert!(peak.load(Ordering::SeqCst) <= OSV_CONCURRENCY);
        assert_eq!(results.len(), 12);
        for (index, result) in results.iter().enumerate() {
            match (index, result) {
                (3, Some(Err(error))) => assert_eq!(error, "upstream timeout"),
                (index, Some(Ok(names))) => assert_eq!(names, &[format!("pkg{index}")]),
                other => panic!("unexpected {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_cancelled_scan_starts_no_further_osv_lookups() {
        use std::sync::atomic::AtomicBool;
        let lookups: Vec<_> = (0..5).map(|i| lookup(&format!("pkg{i}"))).collect();
        let results = run_osv_lookups(
            &lookups,
            &AtomicBool::new(true),
            &|_| {},
            |_dependency: Dependency| async { Ok::<Vec<String>, String>(Vec::new()) },
        )
        .await;
        assert!(results.iter().all(Option::is_none));
    }

    #[test]
    fn binaries_from_one_source_share_one_lookup() {
        // libssl3 and libcrypto3 both come from source `openssl`: OSV is asked
        // once, and the answer belongs to both components.
        let mut libssl = detection(
            "",
            "libssl3",
            Some("3.1.4-r5"),
            Some("3.1.4-r5"),
            Some("Alpine:v3.19"),
        );
        libssl.package_name = Some("openssl".into());
        let mut libcrypto = detection(
            "",
            "libcrypto3",
            Some("3.1.4-r5"),
            Some("3.1.4-r5"),
            Some("Alpine:v3.19"),
        );
        libcrypto.package_name = Some("openssl".into());
        let queries = queries_from(&[libssl, libcrypto]);
        assert_eq!(queries.len(), 2, "two components");

        let lookups = osv_lookups(&queries);
        assert_eq!(lookups.len(), 1, "{lookups:?}");
        let (dependency, keys) = &lookups[0];
        assert_eq!(dependency.name, "openssl");
        assert_eq!(dependency.version, "3.1.4-r5");
        let mut products: Vec<&str> = keys.iter().map(|key| key.0.as_str()).collect();
        products.sort();
        assert_eq!(products, ["libcrypto3", "libssl3"]);
    }

    #[test]
    fn a_component_seen_by_both_detectors_can_be_asked_about_both_ways() {
        // The package note knows the ecosystem and the packaged version; the
        // signature knows the CPE vendor. Losing either halves the coverage.
        let queries = queries_from(&[
            detection(
                "",
                "curl",
                Some("8.14.1"),
                Some("8.14.1-2+deb13u4"),
                Some("Debian"),
            ),
            detection("haxx", "curl", Some("8.14.1"), Some("8.14.1"), None),
        ]);

        assert_eq!(queries.len(), 1);
        assert_eq!(queries[0].vendor, "haxx");
        assert_eq!(queries[0].ecosystem.as_deref(), Some("Debian"));
        assert_eq!(queries[0].raw_version, "8.14.1-2+deb13u4");
        assert!(
            cpe_match_string(&queries[0].vendor, &queries[0].product, &queries[0].version)
                .is_some()
        );
    }

    #[test]
    fn a_versionless_detection_produces_no_query() {
        // There is no useful question to ask about "some OpenSSL", but it stays
        // a component, so the finding is not lost.
        assert!(queries_from(&[detection("openssl", "openssl", None, None, None)]).is_empty());
    }

    #[test]
    fn osv_is_asked_using_the_packaged_version_not_the_upstream_one() {
        // Debian's OSV entries compare against 8.14.1-2+deb13u4. Asking with
        // the upstream 8.14.1 matches nothing, silently.
        let queries = queries_from(&[detection(
            "",
            "curl",
            Some("8.14.1"),
            Some("8.14.1-2+deb13u4"),
            Some("Debian"),
        )]);
        let deps: Vec<_> = queries.iter().flat_map(osv_dependencies_for).collect();
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].version, "8.14.1-2+deb13u4");
        assert_eq!(deps[0].ecosystem, "Debian");
    }

    #[test]
    fn a_component_without_an_ecosystem_is_left_out_of_the_osv_batch() {
        let queries = queries_from(&[detection("openssl", "openssl", Some("3.0.2"), None, None)]);
        assert!(queries
            .iter()
            .flat_map(osv_dependencies_for)
            .next()
            .is_none());
    }

    fn scan_result(components: Vec<BinaryComponent>) -> crate::binscan::report::BinaryScanResult {
        crate::binscan::report::BinaryScanResult {
            target: "/fw".into(),
            components,
            summary: Default::default(),
            database_last_updated: None,
            duration_ms: 0,
            scanners: vec!["oxaudit".into()],
            semantic_analysis: None,
            apk_issues: Vec::new(),
        }
    }

    fn component(product: &str, version: &str) -> BinaryComponent {
        BinaryComponent {
            vendor: String::new(),
            product: product.into(),
            version: version.into(),
            ecosystem: None,
            purl: None,
            paths: vec!["/fw/lib/x.so".into()],
            vulnerabilities: Vec::new(),
            detected_by: vec!["oxaudit".into()],
        }
    }

    fn vulnerability(id: &str, severity: &str, source: &str) -> BinaryVulnerability {
        BinaryVulnerability {
            cve_id: id.into(),
            severity: severity.into(),
            score: None,
            cvss_version: None,
            cvss_vector: None,
            source: source.into(),
            remarks: None,
            epss_probability: None,
            epss_percentile: None,
            known_exploited: false,
            ransomware: false,
            public_exploit: false,
            fixed_in: None,
            review: None,
        }
    }

    #[test]
    fn the_same_cve_from_both_sources_is_recorded_once() {
        // NVD and OSV overlap heavily. Counting a CVE twice inflates every
        // number in the summary.
        let mut result = scan_result(vec![component("curl", "8.14.1")]);
        let mut found = HashMap::new();
        found.insert(
            component_key("curl", "8.14.1"),
            vec![
                vulnerability("CVE-2024-11053", "medium", SOURCE_NVD),
                vulnerability("CVE-2024-11053", "medium", SOURCE_OSV),
                vulnerability("CVE-2024-7264", "low", SOURCE_OSV),
            ],
        );
        apply(&mut result, found);

        assert_eq!(result.components[0].vulnerabilities.len(), 2);
        assert_eq!(
            result.summary.vulnerabilities, 2,
            "the summary must not double-count either"
        );
    }

    #[test]
    fn an_nvd_record_is_not_suppressed_by_an_unrated_osv_one() {
        // Debian's OSV records routinely carry no severity. The same CVE from
        // NVD does, with a CVSS vector — and OSV alone knows the fix.
        let mut result = scan_result(vec![component("curl", "8.14.1")]);
        let mut unrated = vulnerability("CVE-2024-11053", "unknown", SOURCE_OSV);
        unrated.fixed_in = Some("8.14.1-1".into());
        let mut rated = vulnerability("CVE-2024-11053", "critical", SOURCE_NVD);
        rated.score = Some(9.8);
        rated.cvss_version = Some("3.1".into());
        rated.cvss_vector = Some("CVSS:3.1/AV:N".into());
        let mut found = HashMap::new();
        found.insert(
            component_key("curl", "8.14.1"),
            vec![unrated, rated.clone()],
        );
        apply(&mut result, found);
        let cves = &result.components[0].vulnerabilities;
        assert_eq!(cves.len(), 1);
        assert_eq!(cves[0].severity, "critical");
        assert_eq!(cves[0].score, Some(9.8));
        assert_eq!(cves[0].cvss_vector.as_deref(), Some("CVSS:3.1/AV:N"));
        assert_eq!(cves[0].fixed_in.as_deref(), Some("8.14.1-1"));
        assert_eq!(
            cves[0].source, SOURCE_OSV,
            "the first record keeps its source"
        );

        // In the other order the rating is already right; the fix is still kept.
        let mut result = scan_result(vec![component("curl", "8.14.1")]);
        let mut found = HashMap::new();
        let mut unrated = vulnerability("CVE-2024-11053", "unknown", SOURCE_OSV);
        unrated.fixed_in = Some("8.14.1-1".into());
        found.insert(component_key("curl", "8.14.1"), vec![rated, unrated]);
        apply(&mut result, found);
        let cves = &result.components[0].vulnerabilities;
        assert_eq!(cves.len(), 1);
        assert_eq!(cves[0].severity, "critical");
        assert_eq!(cves[0].fixed_in.as_deref(), Some("8.14.1-1"));
        assert_eq!(result.summary.vulnerabilities, 1);
    }

    #[test]
    fn a_two_page_nvd_answer_is_read_to_its_end() {
        // 450 records at 200 a page: 0, 200, 400, then the 50 that remain.
        let (mut start, mut pages, mut consumed) = (0, 0, 0);
        loop {
            let received = NVD_PAGE_SIZE.min(450 - consumed);
            consumed += received;
            pages += 1;
            match next_nvd_start(450, start, received, pages) {
                Some(next) => start = next,
                None => break,
            }
        }
        assert_eq!((pages, consumed), (3, 450));
        assert_eq!(
            next_nvd_start(200, 0, 200, 1),
            None,
            "one page is all of it"
        );
        assert_eq!(next_nvd_start(900, 0, 0, 1), None, "an empty page ends it");
    }

    #[test]
    fn the_nvd_page_budget_stops_and_says_what_is_unread() {
        let (mut start, mut pages, mut consumed) = (0, 0, 0);
        loop {
            consumed += NVD_PAGE_SIZE;
            pages += 1;
            match next_nvd_start(100_000, start, NVD_PAGE_SIZE, pages) {
                Some(next) => start = next,
                None => break,
            }
        }
        assert_eq!(pages, MAX_NVD_PAGES);
        assert_eq!(consumed, MAX_NVD_PAGES * NVD_PAGE_SIZE);
        assert!(consumed < 100_000, "the search stopped with records left");
    }

    #[test]
    fn components_no_source_can_be_asked_about_are_counted() {
        let query = |vendor: &str, ecosystem: Option<&str>| ComponentQuery {
            key: component_key("widget", "1.0"),
            vendor: vendor.into(),
            product: "widget".into(),
            version: "1.0".into(),
            raw_version: "1.0".into(),
            ecosystem: ecosystem.map(str::to_string),
            osv_name: None,
        };
        let components = [component("busybox", ""), component("widget", "1.0")];
        assert_eq!(
            advisory_coverage(&components, &[query("", None)]),
            AdvisoryCoverage {
                versionless: 1,
                unqueryable: 1
            }
        );
        // An empty query list is exactly the case that must still say it.
        assert_eq!(advisory_coverage(&components, &[]).versionless, 1);
        let askable = [query("acme", None), query("", Some("Debian:12"))];
        assert_eq!(advisory_coverage(&components, &askable).unqueryable, 0);
    }

    #[test]
    fn the_severity_buckets_always_sum_to_the_total() {
        // Debian's OSV records routinely carry no CVSS. If an unrated finding
        // is counted in the total but in no bucket, an exported report looks
        // like findings went missing between the two numbers.
        let mut result = scan_result(vec![component("shadow", "4.17.4")]);
        let mut found = HashMap::new();
        found.insert(
            component_key("shadow", "4.17.4"),
            vec![
                vulnerability("CVE-2013-4235", "medium", SOURCE_OSV),
                vulnerability("CVE-2024-56433", "low", SOURCE_OSV),
                vulnerability("CVE-2007-5686", "unknown", SOURCE_OSV),
            ],
        );
        apply(&mut result, found);

        let s = &result.summary;
        assert_eq!(s.unknown, 1);
        assert_eq!(
            s.critical + s.high + s.medium + s.low + s.unknown,
            s.vulnerabilities
        );
    }

    #[test]
    fn the_summary_is_recomputed_rather_than_left_at_zero() {
        // Attaching findings without re-tallying gives a report whose headline
        // says clean while the list below shows CVEs.
        let mut result = scan_result(vec![component("openssl", "3.0.2")]);
        let mut found = HashMap::new();
        found.insert(
            component_key("openssl", "3.0.2"),
            vec![
                vulnerability("CVE-1", "critical", SOURCE_NVD),
                vulnerability("CVE-2", "high", SOURCE_NVD),
                vulnerability("CVE-3", "low", SOURCE_OSV),
            ],
        );
        apply(&mut result, found);

        assert_eq!(result.summary.components, 1);
        assert_eq!(result.summary.vulnerabilities, 3);
        assert_eq!(result.summary.critical, 1);
        assert_eq!(result.summary.high, 1);
        assert_eq!(result.summary.low, 1);
    }

    #[test]
    fn vulnerabilities_are_ordered_most_severe_first() {
        let mut result = scan_result(vec![component("openssl", "3.0.2")]);
        let mut found = HashMap::new();
        found.insert(
            component_key("openssl", "3.0.2"),
            vec![
                vulnerability("CVE-3", "low", SOURCE_NVD),
                vulnerability("CVE-1", "critical", SOURCE_NVD),
                vulnerability("CVE-2", "medium", SOURCE_NVD),
            ],
        );
        apply(&mut result, found);

        let order: Vec<&str> = result.components[0]
            .vulnerabilities
            .iter()
            .map(|v| v.cve_id.as_str())
            .collect();
        assert_eq!(order, vec!["CVE-1", "CVE-2", "CVE-3"]);
    }

    #[test]
    fn a_component_with_no_results_keeps_an_empty_list_rather_than_being_dropped() {
        let mut result = scan_result(vec![
            component("zstd", "1.5.7"),
            component("curl", "8.14.1"),
        ]);
        let mut found = HashMap::new();
        found.insert(
            component_key("curl", "8.14.1"),
            vec![vulnerability("CVE-1", "high", SOURCE_NVD)],
        );
        apply(&mut result, found);

        assert_eq!(result.components.len(), 2);
        assert!(result.components[0].vulnerabilities.is_empty());
        assert_eq!(result.components[1].vulnerabilities.len(), 1);
        assert_eq!(
            result.summary.components, 2,
            "a component with no CVEs is still a component"
        );
    }

    #[test]
    fn matching_is_case_insensitive_on_the_product_name() {
        // fold() lowercases its key; a mismatch here would silently attach
        // nothing to a component whose signature capitalizes differently.
        let mut result = scan_result(vec![component("OpenSSL", "3.0.2")]);
        let mut found = HashMap::new();
        found.insert(
            component_key("openssl", "3.0.2"),
            vec![vulnerability("CVE-1", "high", SOURCE_NVD)],
        );
        apply(&mut result, found);
        assert_eq!(result.components[0].vulnerabilities.len(), 1);
    }

    fn advisory_db_fixture(ecosystem: &str, package: &str) -> crate::advisories::store::AdvisoryDb {
        let mut db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
        let record = serde_json::json!({
            "id": "CVE-2099-1111",
            "aliases": ["GHSA-fixture"],
            "severity": [{ "type": "CVSS_V3",
                "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
            "affected": [{
                "package": { "ecosystem": ecosystem, "name": package },
                "ranges": [{ "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": "2.40.0-1"}] }]
            }]
        });
        let packages = vec![(ecosystem.to_string(), package.to_string())];
        db.insert_record("CVE-2099-1111", None, &record, &packages)
            .unwrap();
        db.finish_update(&[ecosystem.to_string()], 500, 500)
            .unwrap();
        db
    }

    fn query(ecosystem: Option<&str>, product: &str, raw_version: &str) -> ComponentQuery {
        ComponentQuery {
            key: component_key(product, raw_version),
            vendor: String::new(),
            product: product.to_string(),
            version: raw_version.to_string(),
            raw_version: raw_version.to_string(),
            ecosystem: ecosystem.map(String::from),
            osv_name: Some(product.to_string()),
        }
    }

    #[test]
    fn local_enrichment_answers_covered_ecosystems_from_the_database() {
        let db = advisory_db_fixture("Debian:12", "libc6");
        let queries = vec![query(Some("Debian:12"), "libc6", "2.36-9+deb12u3")];

        let enrichment = enrich_local(&db, &queries);
        assert!(enrichment.notes.is_empty(), "{:?}", enrichment.notes);
        let found = enrichment
            .found
            .get(&queries[0].key)
            .expect("libc6 answered");
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].cve_id, "CVE-2099-1111");
        assert_eq!(found[0].source, SOURCE_OSV);
        assert_eq!(found[0].fixed_in.as_deref(), Some("2.40.0-1"));
        assert_eq!(found[0].severity, "critical");
        assert!((found[0].score.unwrap() - 9.8).abs() < 0.01);
    }

    #[test]
    fn local_enrichment_states_ecosystems_the_database_does_not_carry() {
        let db = advisory_db_fixture("Debian:12", "libc6");
        // A bare `Debian` is what an ELF package note produces; the dump
        // bucket only has release-qualified ecosystems, so this cannot be
        // answered and must say so.
        let queries = vec![
            query(Some("Debian"), "libzstd", "1.5.4+dfsg-1"),
            query(Some("Debian"), "curl", "7.88.1-10"),
        ];

        let enrichment = enrich_local(&db, &queries);
        assert!(enrichment.found.is_empty());
        assert_eq!(enrichment.notes.len(), 1);
        assert!(
            enrichment.notes[0].contains("2 component"),
            "{:?}",
            enrichment.notes
        );
        assert!(
            enrichment.notes[0].contains("Debian"),
            "{:?}",
            enrichment.notes
        );
    }

    #[test]
    fn a_rhel_component_missing_streams_is_counted_once() {
        // Only baseos is in the database; the component is still one
        // component, not one per missing stream.
        let db = advisory_db_fixture("Red Hat:enterprise_linux:9::baseos", "openssl-libs");
        let queries = vec![query(
            Some("Red Hat:enterprise_linux:9"),
            "openssl-libs",
            "1:3.0.1-1.el9",
        )];
        let enrichment = enrich_local(&db, &queries);
        assert_eq!(enrichment.notes.len(), 1, "{:?}", enrichment.notes);
        assert!(
            enrichment.notes[0].starts_with("1 component"),
            "{:?}",
            enrichment.notes
        );
        assert!(
            enrichment.notes[0].contains("::appstream"),
            "{:?}",
            enrichment.notes
        );
    }

    #[test]
    fn local_enrichment_skips_packages_the_ranges_say_are_fixed() {
        let db = advisory_db_fixture("Debian:12", "libc6");
        let queries = vec![query(Some("Debian:12"), "libc6", "2.40.0-1")];
        let enrichment = enrich_local(&db, &queries);
        assert!(enrichment.found.is_empty());
        assert!(enrichment.notes.is_empty(), "{:?}", enrichment.notes);
    }
}
