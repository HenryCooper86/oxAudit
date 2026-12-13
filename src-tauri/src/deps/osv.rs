use crate::models::{Dependency, Vulnerability};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

const OSV_BASE: &str = "https://api.osv.dev/v1";
const MAX_RESPONSE_BYTES: usize = 32 * 1024 * 1024;
const MAX_QUERY_PAGES: usize = 64;
const MAX_PACKAGE_ADVISORIES: usize = 10_000;
const MAX_BATCH_MATCHES: usize = 100_000;

// Shared with the lockfile parsers, whose `source` values it reads.
pub use oxaudit_parsers::models::{is_queryable_dependency, queryable_dependencies};

pub fn dependency_query_key(dependency: &Dependency) -> String {
    format!(
        "{}\u{0}{}\u{0}{}",
        dependency.ecosystem, dependency.name, dependency.version
    )
}

pub fn query_keys(deps: &[Dependency]) -> Vec<String> {
    queryable_dependencies(deps)
        .map(dependency_query_key)
        .collect()
}

fn validate_query_count(count: usize) -> Result<(), String> {
    let limit = crate::deps::lockfiles::MAX_DEPENDENCIES;
    if count > limit {
        Err(format!(
            "resource limit: OSV query exceeds {limit} dependencies"
        ))
    } else {
        Ok(())
    }
}

/// A batch response only identifies advisory ids. Every one must have a full
/// record before the scan can present the batch as an advisory result; omitting
/// an unavailable detail record would turn a known candidate into a false
/// "no vulnerabilities" result.
fn ensure_advisory_records_complete(
    required_ids: &std::collections::BTreeSet<String>,
    records: &std::collections::HashMap<String, Value>,
) -> Result<(), String> {
    let missing = required_ids
        .iter()
        .filter(|id| !records.contains_key(*id))
        .take(5)
        .cloned()
        .collect::<Vec<_>>();
    if missing.is_empty() {
        for id in required_ids {
            if id.trim().is_empty()
                || records[id].get("id").and_then(Value::as_str) != Some(id.as_str())
            {
                return Err(format!("OSV advisory detail coverage is incomplete: record identity does not match requested advisory {id}"));
            }
        }
        return Ok(());
    }

    Err(format!(
        "OSV advisory detail coverage is incomplete; missing record(s): {}",
        missing.join(", "),
    ))
}

struct AdvisoryPage<'a> {
    vulns: &'a [Value],
    next_token: Option<&'a str>,
}

fn decode_advisory_page(response: &Value) -> Result<AdvisoryPage<'_>, String> {
    let object = response.as_object().ok_or_else(|| {
        "OSV result must be an object; advisory coverage is incomplete".to_string()
    })?;
    let next_token = object
        .get("next_page_token")
        .map(|token| {
            token.as_str().ok_or_else(|| {
                "OSV pagination token must be a string; advisory coverage is incomplete".to_string()
            })
        })
        .transpose()?
        .filter(|token| !token.is_empty());
    if next_token.is_some_and(|token| token.len() > 4096) {
        return Err("resource limit: OSV pagination token exceeds 4096 bytes; advisory coverage is incomplete".into());
    }
    let vulns = object
        .get("vulns")
        .map(|vulns| {
            vulns.as_array().map(Vec::as_slice).ok_or_else(|| {
                "OSV vulns must be an array; advisory coverage is incomplete".to_string()
            })
        })
        .transpose()?
        .unwrap_or(&[]);
    for vuln in vulns {
        if vuln
            .get("id")
            .and_then(Value::as_str)
            .is_none_or(|id| id.trim().is_empty())
        {
            return Err(
                "OSV advisory requires a nonempty string id; advisory coverage is incomplete"
                    .into(),
            );
        }
    }
    Ok(AdvisoryPage { vulns, next_token })
}

/// Result order corresponds exactly to query order, including on later pages.
/// Tokens are validated here and followed before coverage is complete.
pub(super) fn decode_batch_results(
    response: &Value,
    expected_count: usize,
) -> Result<&[Value], String> {
    let results = response
        .get("results")
        .and_then(Value::as_array)
        .ok_or_else(|| "OSV batch response is missing its results array".to_string())?;
    if results.len() != expected_count {
        return Err(format!("OSV batch response returned {} results for {expected_count} queries; advisory coverage is incomplete", results.len()));
    }
    for result in results {
        decode_advisory_page(result)?;
    }
    Ok(results)
}

/// Enforce the same decompressed body limit with or without Content-Length.
async fn read_osv_json(mut response: reqwest::Response) -> Result<Value, String> {
    if !response.status().is_success() {
        return Err(format!("OSV returned {}", response.status()));
    }
    let limit_error = || {
        format!("resource limit: OSV response exceeds {MAX_RESPONSE_BYTES} bytes; advisory coverage is incomplete")
    };
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(limit_error());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| format!("OSV response read failed: {error}"))?
    {
        if chunk.len() > MAX_RESPONSE_BYTES - body.len() {
            return Err(limit_error());
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|error| format!("OSV response parse failed: {error}"))
}

pub struct OsvClient {
    pub http: reqwest::Client,
}

impl OsvClient {
    pub fn new(http: reqwest::Client) -> Self {
        Self { http }
    }

    /// Query OSV for a single package@version.
    pub async fn query_package(
        &self,
        ecosystem: &str,
        name: &str,
        version: &str,
    ) -> Result<Vec<Vulnerability>, String> {
        if ecosystem == "unknown" {
            return Ok(Vec::new());
        }
        let body = serde_json::json!({
            "package": { "ecosystem": ecosystem, "name": name },
            "version": version
        });
        let records = self
            .query_records_at(&format!("{OSV_BASE}/query"), body)
            .await?;
        Ok(parse_vulns(records, ecosystem, name, version))
    }

    /// Batch query OSV (up to 1000 per request). Returns a map keyed by
    /// "ecosystem\0name\0version" with any found vulnerabilities.
    ///
    /// The batch endpoint answers with `id` and `modified` only — no aliases,
    /// severity, CVSS, fixed versions, or details. Use [`Self::resolve_full`]
    /// (or [`Self::query_batch_full`]) to turn the candidates into full
    /// records.
    pub async fn query_batch(
        &self,
        deps: &[Dependency],
    ) -> Result<std::collections::HashMap<String, Vec<Vulnerability>>, String> {
        self.query_batch_at(deps, &format!("{OSV_BASE}/querybatch"))
            .await
    }

    async fn query_batch_at(
        &self,
        deps: &[Dependency],
        url: &str,
    ) -> Result<std::collections::HashMap<String, Vec<Vulnerability>>, String> {
        let queryable: Vec<&Dependency> = queryable_dependencies(deps).collect();
        validate_query_count(queryable.len())?;
        let mut out: HashMap<String, Vec<Vulnerability>> = HashMap::new();
        let mut total_matches = 0;
        for chunk in queryable.chunks(1000) {
            let mut pending: Vec<(usize, Option<String>)> =
                (0..chunk.len()).map(|index| (index, None)).collect();
            let mut seen_tokens = vec![HashSet::new(); chunk.len()];
            let mut seen_ids = vec![HashSet::new(); chunk.len()];
            for _ in 0..MAX_QUERY_PAGES {
                let queries: Vec<Value> = pending
                    .iter()
                    .map(|(index, token)| {
                        let dep = chunk[*index];
                        let mut query = serde_json::json!({
                            "package": { "ecosystem": dep.ecosystem, "name": dep.name },
                            "version": dep.version
                        });
                        if let Some(token) = token {
                            query["page_token"] = serde_json::json!(token);
                        }
                        query
                    })
                    .collect();
                let response = self
                    .post_json(url, &serde_json::json!({"queries": queries}))
                    .await?;
                let results = decode_batch_results(&response, pending.len())?;
                let mut next_pending = Vec::new();
                for ((index, _), result) in pending.iter().zip(results) {
                    let dep = chunk[*index];
                    let page = decode_advisory_page(result)?;
                    let mut unique = Vec::new();
                    for record in page.vulns {
                        let id = record["id"].as_str().expect("validated advisory id");
                        if seen_ids[*index].insert(id.to_owned()) {
                            total_matches += 1;
                            if seen_ids[*index].len() > MAX_PACKAGE_ADVISORIES
                                || total_matches > MAX_BATCH_MATCHES
                            {
                                return Err("resource limit: OSV advisory match count exceeded; advisory coverage is incomplete".into());
                            }
                            unique.push(record.clone());
                        }
                    }
                    if !unique.is_empty() {
                        out.entry(dependency_query_key(dep))
                            .or_default()
                            .extend(parse_vulns(unique, &dep.ecosystem, &dep.name, &dep.version));
                    }
                    if let Some(token) = page.next_token {
                        if !seen_tokens[*index].insert(token.to_owned()) {
                            return Err("OSV returned a repeated pagination token; advisory coverage is incomplete".into());
                        }
                        next_pending.push((*index, Some(token.to_owned())));
                    }
                }
                pending = next_pending;
                if pending.is_empty() {
                    break;
                }
            }
            if !pending.is_empty() {
                return Err(format!("resource limit: OSV query exceeds {MAX_QUERY_PAGES} pages; advisory coverage is incomplete"));
            }
        }
        Ok(out)
    }

    /// Replace batch-returned skeletons with full OSV records.
    ///
    /// The batch answers which advisories affect which packages, and nothing
    /// else — the skeletons it returns carry no aliases (so no CVE, and no
    /// KEV/EPSS/public-exploit signal), no severity, no CVSS vector, and no
    /// fixed versions. Full records are fetched per advisory id, deduplicated
    /// so a GHSA shared by twenty packages costs one request, with bounded
    /// concurrency and a hard cap so a pathological result cannot run away.
    pub async fn resolve_full(
        &self,
        candidates: &std::collections::HashMap<String, Vec<Vulnerability>>,
        deps: &[Dependency],
    ) -> Result<std::collections::HashMap<String, Vec<Vulnerability>>, String> {
        const MAX_ADVISORY_IDS: usize = 600;
        let by_key: std::collections::HashMap<String, &Dependency> = deps
            .iter()
            .map(|dep| (dependency_query_key(dep), dep))
            .collect();
        let mut ids = std::collections::BTreeSet::new();
        for vulns in candidates.values() {
            for vuln in vulns {
                ids.insert(vuln.id.clone());
            }
            if ids.len() > MAX_ADVISORY_IDS {
                return Err(format!(
                    "OSV advisory detail coverage is incomplete: more than {MAX_ADVISORY_IDS} unique advisory records require resolution"
                ));
            }
        }

        let mut records: std::collections::HashMap<String, Value> =
            std::collections::HashMap::new();
        let id_list: Vec<&String> = ids.iter().collect();
        for chunk in id_list.chunks(20) {
            let fetched = futures::future::join_all(chunk.iter().map(|id| {
                let client = self;
                async move { ((*id).clone(), client.get_vuln(id).await) }
            }))
            .await;
            for (id, fetched) in fetched {
                let record = fetched
                    .map_err(|error| {
                        format!("OSV advisory detail lookup failed for {id}: {error}")
                    })?
                    .ok_or_else(|| format!("OSV advisory detail record is unavailable for {id}"))?;
                records.insert(id, record);
            }
        }
        ensure_advisory_records_complete(&ids, &records)?;

        let mut out = std::collections::HashMap::new();
        for (key, skeletons) in candidates {
            let Some(dep) = by_key.get(key) else { continue };
            let full: Vec<Value> = skeletons
                .iter()
                .filter_map(|skeleton| records.get(&skeleton.id).cloned())
                .collect();
            if !full.is_empty() {
                out.insert(
                    key.clone(),
                    parse_vulns(full, &dep.ecosystem, &dep.name, &dep.version),
                );
            }
        }
        Ok(out)
    }

    /// [`Self::query_batch`] followed by [`Self::resolve_full`]: one call that
    /// returns full advisory records for every affected package.
    pub async fn query_batch_full(
        &self,
        deps: &[Dependency],
    ) -> Result<std::collections::HashMap<String, Vec<Vulnerability>>, String> {
        let candidates = self.query_batch(deps).await?;
        self.resolve_full(&candidates, deps).await
    }

    /// Fetch the full OSV record for an id (e.g. GHSA-xxxx or CVE-xxxx).
    /// Returns Ok(None) when OSV does not know the id.
    pub async fn get_vuln(&self, id: &str) -> Result<Option<Value>, String> {
        let url = format!("{OSV_BASE}/vulns/{}", urlencode(id));
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("OSV request failed: {e}"))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            return Err(format!("OSV returned {}", resp.status()));
        }
        read_osv_json(resp).await.map(Some)
    }

    /// Search all known vulnerabilities for a package (no version).
    pub async fn search_package(&self, ecosystem: &str, name: &str) -> Result<Vec<Value>, String> {
        if ecosystem == "unknown" {
            return Ok(Vec::new());
        }
        let body = serde_json::json!({
            "package": { "ecosystem": ecosystem, "name": name }
        });
        self.query_records_at(&format!("{OSV_BASE}/query"), body)
            .await
    }

    async fn query_records_at(&self, url: &str, mut body: Value) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        let mut seen_ids = HashSet::new();
        let mut seen_tokens = HashSet::new();
        for _ in 0..MAX_QUERY_PAGES {
            let response = self.post_json(url, &body).await?;
            let page = decode_advisory_page(&response)?;
            for record in page.vulns {
                let id = record["id"].as_str().expect("validated advisory id");
                if seen_ids.insert(id.to_owned()) {
                    if seen_ids.len() > MAX_PACKAGE_ADVISORIES {
                        return Err("resource limit: OSV package advisory count exceeded; advisory coverage is incomplete".into());
                    }
                    out.push(record.clone());
                }
            }
            match page.next_token {
                None => return Ok(out),
                Some(token) => {
                    if !seen_tokens.insert(token.to_owned()) {
                        return Err("OSV returned a repeated pagination token; advisory coverage is incomplete".into());
                    }
                    body["page_token"] = serde_json::json!(token);
                }
            }
        }
        Err(format!("resource limit: OSV query exceeds {MAX_QUERY_PAGES} pages; advisory coverage is incomplete"))
    }

    async fn post_json(&self, url: &str, body: &Value) -> Result<Value, String> {
        let response = self
            .http
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|error| {
                tracing::warn!(%error, "OSV transport error");
                format!("OSV request failed: {error}")
            })?;
        read_osv_json(response).await
    }
}

fn urlencode(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// Convert raw OSV vuln objects into our Vulnerability model. Shared by the
/// network client and the local advisory database so both produce identical
/// findings and evidence.
pub(crate) fn parse_vulns(
    raw: Vec<Value>,
    ecosystem: &str,
    package_name: &str,
    installed_version: &str,
) -> Vec<Vulnerability> {
    let mut out = Vec::new();
    for v in raw {
        let id = v
            .get("id")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let aliases = v
            .get("aliases")
            .and_then(|a| a.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();
        let summary = v
            .get("summary")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let details = v
            .get("details")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let published = v
            .get("published")
            .and_then(|x| x.as_str())
            .map(String::from);
        let modified = v.get("modified").and_then(|x| x.as_str()).map(String::from);
        let references = v
            .get("references")
            .and_then(|r| r.as_array())
            .map(|r| {
                r.iter()
                    .filter_map(|x| x.get("url").and_then(|u| u.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        // Keep matching package entries intact: ranges and explicit versions are a union.
        // Display strings are descriptive only; consumers must use structured evidence.
        let normalized_pkg =
            crate::advisories::versioning::normalize_package(ecosystem, package_name);
        let records = v
            .get("affected")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|aff| {
                let entry_eco = aff
                    .pointer("/package/ecosystem")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let entry_name = aff
                    .pointer("/package/name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                crate::advisories::versioning::ecosystem_within(ecosystem, entry_eco)
                    && crate::advisories::versioning::normalize_package(ecosystem, entry_name)
                        == normalized_pkg
            })
            .cloned()
            .collect::<Vec<_>>();
        // severity: prefer CVSS score, fall back to top-level or matching affected[].database_specific.severity
        let (severity, cvss_score) = extract_cvss(&v, &records);
        let affected_evidence = if records.is_empty() {
            None
        } else {
            Some(crate::models::AffectedEvidence {
                ecosystem: ecosystem.into(),
                package_name: package_name.into(),
                records: records.clone(),
            })
        };
        let mut fixed = Vec::new();
        let mut range_parts = Vec::new();
        let mut affected_functions = Vec::new();
        for aff in &records {
            // RustSec names affected functions in ecosystem_specific — the
            // one OSV database that does (docs/reachability-scoping.md).
            // Two spellings exist across record ages.
            if let Some(specific) = aff.get("ecosystem_specific") {
                for source in [
                    specific.get("affected_functions"),
                    specific.pointer("/affects/functions"),
                ] {
                    if let Some(names) = source.and_then(Value::as_array) {
                        for name in names {
                            if let Some(name) = name.as_str() {
                                let name = name.trim();
                                if !name.is_empty()
                                    && !affected_functions.iter().any(|existing| existing == name)
                                {
                                    affected_functions.push(name.to_string());
                                }
                            }
                        }
                    }
                }
            }
            for range in aff
                .get("ranges")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let kind = range
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown");
                let mut events = Vec::new();
                for event in range
                    .get("events")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(fix) = event.get("fixed").and_then(Value::as_str) {
                        fixed.push(fix.to_owned());
                    }
                    events.push(event.to_string());
                }
                range_parts.push(format!("{kind}: {}", events.join(" → ")));
            }
        }
        fixed.sort();
        fixed.dedup();

        out.push(Vulnerability {
            occurrence: Default::default(),
            affected_evidence,
            id,
            aliases,
            summary,
            details,
            severity,
            cvss_score,
            epss: None,
            epss_percentile: None,
            known_exploited: false,
            ransomware: false,
            public_exploit: false,
            direct_usage: Default::default(),
            ecosystem: ecosystem.to_string(),
            package_name: package_name.to_string(),
            installed_version: installed_version.to_string(),
            fixed_versions: fixed,
            affected_functions,
            referenced_functions: Vec::new(),
            affected_range: if range_parts.is_empty() {
                None
            } else {
                Some(range_parts.join(", "))
            },
            references,
            published,
            modified,
            lockfile: String::new(),
            review: None,
        });
    }
    out
}

fn extract_cvss(v: &Value, matching_records: &[Value]) -> (Option<String>, Option<f32>) {
    // OSV severity array: prefer CVSS v4 > v3 > v2 over arbitrary array order.
    if let Some(sev) = v.get("severity").and_then(|s| s.as_array()) {
        let mut best: Option<(u8, f32)> = None;
        for s in sev {
            let kind = s.get("type").and_then(|x| x.as_str()).unwrap_or("");
            let score_str = s.get("score").and_then(|x| x.as_str()).unwrap_or("");
            let score = score_str
                .parse::<f32>()
                .ok()
                .or_else(|| cvss_vector_to_score(score_str));
            if let Some(score) = score {
                let rank = if kind.eq_ignore_ascii_case("CVSS_V4")
                    || score_str.starts_with("CVSS:4")
                {
                    3
                } else if kind.eq_ignore_ascii_case("CVSS_V3") || score_str.starts_with("CVSS:3") {
                    2
                } else {
                    1
                };
                if best.is_none_or(|(best_rank, _)| rank > best_rank) {
                    best = Some((rank, score));
                }
            }
        }
        if let Some((_, score)) = best {
            return (Some(score_to_severity(score)), Some(score));
        }
    }
    // Fallback 1: top-level database_specific.severity (e.g. GHSA "HIGH"/"MODERATE")
    if let Some(sev) = v
        .pointer("/database_specific/severity")
        .and_then(|x| x.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        return (Some(normalize_osv_severity(sev)), None);
    }
    // Fallback 2: matching affected[].database_specific.severity
    let fallback_slice: &[Value] = if !matching_records.is_empty() {
        matching_records
    } else {
        v.get("affected")
            .and_then(|a| a.as_array())
            .map(Vec::as_slice)
            .unwrap_or(&[])
    };
    for aff in fallback_slice {
        if let Some(sev) = aff
            .pointer("/database_specific/severity")
            .and_then(|x| x.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            return (Some(normalize_osv_severity(sev)), None);
        }
    }
    (None, None)
}

fn normalize_osv_severity(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "moderate" => "medium".to_string(),
        other => other.to_string(),
    }
}

/// Compute the CVSS base score from a vector string (v3.x or v2.0).
pub fn cvss_vector_to_score(vector: &str) -> Option<f32> {
    let v = vector.trim();
    if v.starts_with("CVSS:3") || v.starts_with("CVSS3") {
        cvss31_base(v)
    } else if v.starts_with("AV:") || v.starts_with("CVSS:2") || v.starts_with("CVSS2") {
        cvss2_base(v)
    } else {
        None
    }
}

/// CVSS v3.0/3.1 base score (spec formulas, no environmental/temporal).
fn cvss31_base(v: &str) -> Option<f32> {
    let mut metrics = std::collections::HashMap::new();
    for part in v.split('/') {
        if let Some((k, val)) = part.split_once(':') {
            metrics.insert(
                k.trim().to_ascii_uppercase(),
                val.trim().to_ascii_uppercase(),
            );
        }
    }
    let get = |k: &str| metrics.get(k).map(|s| s.as_str());

    let av = match get("AV")? {
        "N" => 0.85f32,
        "A" => 0.62,
        "L" => 0.55,
        "P" => 0.20,
        _ => return None,
    };
    let ac = match get("AC")? {
        "L" => 0.77f32,
        "H" => 0.44,
        _ => return None,
    };
    let ui = match get("UI")? {
        "N" => 0.85f32,
        "R" => 0.62,
        _ => return None,
    };
    let scope_changed = get("S")? == "C";
    let pr = match (get("PR")?, scope_changed) {
        ("N", _) => 0.85f32,
        ("L", false) => 0.62,
        ("L", true) => 0.68,
        ("H", false) => 0.27,
        ("H", true) => 0.50,
        _ => return None,
    };
    let c = match get("C")? {
        "H" => 0.56f32,
        "L" => 0.22,
        "N" => 0.0,
        _ => return None,
    };
    let i = match get("I")? {
        "H" => 0.56f32,
        "L" => 0.22,
        "N" => 0.0,
        _ => return None,
    };
    let a = match get("A")? {
        "H" => 0.56f32,
        "L" => 0.22,
        "N" => 0.0,
        _ => return None,
    };

    let iss = 1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a);
    if iss <= 0.0 {
        return Some(0.0);
    }
    let exploitability = 8.22 * av * ac * pr * ui;
    let base = if scope_changed {
        let impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02).powi(15);
        (1.08 * (impact + exploitability)).min(10.0)
    } else {
        (6.42 * iss + exploitability).min(10.0)
    };
    // round up to one decimal (per spec)
    Some((base * 10.0).ceil() / 10.0)
}

/// CVSS v2.0 base score.
fn cvss2_base(v: &str) -> Option<f32> {
    let mut metrics = std::collections::HashMap::new();
    for part in v.split('/') {
        if let Some((k, val)) = part.split_once(':') {
            metrics.insert(
                k.trim().to_ascii_uppercase(),
                val.trim().to_ascii_uppercase(),
            );
        }
    }
    let get = |k: &str| metrics.get(k).map(|s| s.as_str());

    let av = match get("AV")? {
        "N" => 1.0f32,
        "A" => 0.646,
        "L" => 0.395,
        _ => return None,
    };
    let ac = match get("AC")? {
        "L" => 0.71f32,
        "M" => 0.61,
        "H" => 0.35,
        _ => return None,
    };
    let au = match get("AU")? {
        "M" => 0.45f32,
        "S" => 0.56,
        "N" => 0.704,
        _ => return None,
    };
    let c = match get("C")? {
        "C" => 0.66f32,
        "P" => 0.275,
        "N" => 0.0,
        _ => return None,
    };
    let i = match get("I")? {
        "C" => 0.66f32,
        "P" => 0.275,
        "N" => 0.0,
        _ => return None,
    };
    let a = match get("A")? {
        "C" => 0.66f32,
        "P" => 0.275,
        "N" => 0.0,
        _ => return None,
    };

    let impact = 10.41 * (1.0 - (1.0 - c) * (1.0 - i) * (1.0 - a));
    let exploitability = 20.0 * av * ac * au;
    let f = if impact == 0.0 { 0.0 } else { 1.176 };
    let base = (0.6 * impact + 0.4 * exploitability - 1.5) * f;
    // round to one decimal (standard rounding)
    Some((base * 10.0).round() / 10.0)
}

pub fn score_to_severity(score: f32) -> String {
    match score {
        s if s >= 9.0 => "critical".into(),
        s if s >= 7.0 => "high".into(),
        s if s >= 4.0 => "medium".into(),
        s if s > 0.0 => "low".into(),
        _ => "info".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_registry_occurrences_are_queryable() {
        let registry = Dependency {
            ecosystem: "PyPI".into(),
            name: "example".into(),
            version: "1.0.0".into(),
            lockfile: "uv.lock".into(),
            license: None,
            occurrence: Default::default(),
        };
        assert!(is_queryable_dependency(&registry));
        for source in ["git", "local", "url"] {
            let mut dependency = registry.clone();
            dependency.occurrence.source = Some(source.into());
            assert!(!is_queryable_dependency(&dependency), "{source}");
        }
        let mut workspace = registry.clone();
        workspace.occurrence.local_workspace = true;
        assert!(
            !is_queryable_dependency(&workspace),
            "workspace members are project code, not registry releases"
        );
    }

    #[test]
    fn fixes_match_queried_package_and_preserve_every_interval() {
        let result = super::parse_vulns(
            vec![serde_json::json!({"id":"OSV-test","affected":[
              {"package":{"ecosystem":"npm","name":"other"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"9.0.0"}]}]},
              {"package":{"ecosystem":"npm","name":"target"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.1"},{"introduced":"2.0.0"},{"fixed":"2.0.1"}]}]}
            ]})],
            "npm",
            "target",
            "1.0.0",
        );
        assert_eq!(result[0].fixed_versions, vec!["1.0.1", "2.0.1"]);
        let evidence = result[0].affected_evidence.as_ref().unwrap();
        assert_eq!(evidence.records.len(), 1);
        assert_eq!(
            evidence.records[0]["ranges"][0]["events"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert_eq!(evidence.records[0]["package"]["name"], "target");
        let decoded: crate::models::Vulnerability =
            serde_json::from_value(serde_json::to_value(&result[0]).unwrap()).unwrap();
        assert_eq!(decoded.affected_evidence.unwrap().records, evidence.records);
    }

    #[test]
    fn cvss31_vectors() {
        // well-known vectors from NVD calculator
        assert_eq!(
            cvss_vector_to_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Some(9.8)
        );
        assert_eq!(
            cvss_vector_to_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"),
            Some(5.3)
        );
        // scope-changed example (CVE-2020-0601 style vector)
        assert_eq!(
            cvss_vector_to_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"),
            Some(9.6)
        );
    }

    #[test]
    fn oversized_osv_batches_are_rejected_before_chunking() {
        assert!(validate_query_count(crate::deps::lockfiles::MAX_DEPENDENCIES).is_ok());
        let error = validate_query_count(crate::deps::lockfiles::MAX_DEPENDENCIES + 1)
            .expect_err("oversized batch");
        assert!(error.contains("resource limit"), "{error}");
    }

    #[test]
    fn query_keys_and_count_match_the_dependencies_sent_to_osv() {
        let dependency = |ecosystem: &str, name: &str, version: &str| Dependency {
            license: None,
            occurrence: Default::default(),
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
            lockfile: "fixture.lock".into(),
        };
        let deps = vec![
            dependency("npm", "complete", "1.0.0"),
            dependency("unknown", "ignored", "1.0.0"),
            dependency("npm", "", "1.0.0"),
            dependency("npm", "no-version", ""),
        ];

        let sent = queryable_dependencies(&deps).collect::<Vec<_>>();
        assert_eq!(sent.len(), 1);
        assert_eq!(query_keys(&deps), vec![dependency_query_key(sent[0])]);
    }

    #[test]
    fn missing_advisory_detail_cannot_be_rendered_as_an_empty_result() {
        let required = ["GHSA-present", "GHSA-missing"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        let records = std::collections::HashMap::from([(
            "GHSA-present".to_owned(),
            serde_json::json!({ "id": "GHSA-present" }),
        )]);

        let error = ensure_advisory_records_complete(&required, &records)
            .expect_err("a batch candidate must never disappear when detail lookup fails");

        assert!(error.contains("incomplete"), "{error}");
        assert!(error.contains("GHSA-missing"), "{error}");
    }

    #[test]
    fn batch_response_requires_exactly_one_result_per_query() {
        let exact = serde_json::json!({ "results": [{}, {}] });
        assert_eq!(
            decode_batch_results(&exact, 2)
                .expect("exact response")
                .len(),
            2
        );

        for response in [
            serde_json::json!({}),
            serde_json::json!({ "results": [{}] }),
            serde_json::json!({ "results": [{}, {}, {}] }),
        ] {
            let error = decode_batch_results(&response, 2).expect_err("incomplete response");
            assert!(
                error.contains("incomplete") || error.contains("missing"),
                "{error}"
            );
        }
    }

    #[test]
    fn batch_page_preserves_its_next_token_for_the_pagination_loop() {
        let response = serde_json::json!({
            "results": [{ "next_page_token": "more-results" }],
        });

        let results = decode_batch_results(&response, 1).expect("valid page");
        assert_eq!(results[0]["next_page_token"], "more-results");
    }

    #[test]
    fn batch_response_rejects_malformed_package_results_and_advisory_ids() {
        for result in [
            serde_json::json!(null),
            serde_json::json!([]),
            serde_json::json!({"vulns": {}}),
            serde_json::json!({"vulns": null}),
            serde_json::json!({"next_page_token": null}),
            serde_json::json!({"next_page_token": 5}),
            serde_json::json!({"next_page_token": false}),
            serde_json::json!({"vulns": [null]}),
            serde_json::json!({"vulns": [{}]}),
            serde_json::json!({"vulns": [{"id": 5}]}),
            serde_json::json!({"vulns": [{"id": ""}]}),
            serde_json::json!({"vulns": [{"id": "  "}]}),
        ] {
            let response = serde_json::json!({"results": [result]});
            assert!(
                decode_batch_results(&response, 1).is_err(),
                "accepted {response}"
            );
        }
        for result in [
            serde_json::json!({}),
            serde_json::json!({"vulns": []}),
            serde_json::json!({"next_page_token": "", "vulns": [{"id": "GHSA-valid"}]}),
        ] {
            assert!(decode_batch_results(&serde_json::json!({"results": [result]}), 1).is_ok());
        }
    }

    #[test]
    fn resolved_advisory_record_must_identify_the_requested_id() {
        let required = std::collections::BTreeSet::from(["GHSA-requested".into()]);
        for record in [
            serde_json::json!(null),
            serde_json::json!({}),
            serde_json::json!({"id": ""}),
            serde_json::json!({"id": " "}),
            serde_json::json!({"id": 3}),
            serde_json::json!({"id": "GHSA-other"}),
        ] {
            let records = std::collections::HashMap::from([("GHSA-requested".into(), record)]);
            assert!(
                ensure_advisory_records_complete(&required, &records).is_err(),
                "accepted {records:?}"
            );
        }
        let records = std::collections::HashMap::from([(
            "GHSA-requested".into(),
            serde_json::json!({"id": "GHSA-requested"}),
        )]);
        assert!(ensure_advisory_records_complete(&required, &records).is_ok());
    }

    #[test]
    fn cvss2_vectors() {
        assert_eq!(
            cvss_vector_to_score("AV:N/AC:L/Au:N/C:P/I:P/A:P"),
            Some(7.5)
        );
        assert_eq!(
            cvss_vector_to_score("AV:L/AC:H/Au:N/C:C/I:C/A:C"),
            Some(6.2)
        );
    }

    #[test]
    fn parses_real_osv_record() {
        // Committed provider fixture: this test always runs offline.
        let json: Value =
            serde_json::from_str(include_str!("../../tests/fixtures/osv_lodash.json")).unwrap();
        let vulns = parse_vulns(
            json["vulns"].as_array().unwrap().clone(),
            "npm",
            "lodash",
            "4.17.15",
        );
        assert_eq!(vulns.len(), 1);
        assert_eq!(vulns[0].id, "GHSA-35jh-r3h4-6jhm");
        assert_eq!(vulns[0].severity.as_deref(), Some("high"));
        assert_eq!(vulns[0].cvss_score, Some(7.2));
        assert_eq!(vulns[0].fixed_versions, ["4.17.21"]);
        assert!(vulns[0].aliases.iter().any(|id| id == "CVE-2021-23337"));
        assert!(!vulns[0].details.is_empty());
    }

    #[test]
    fn rustsec_affected_functions_extract_from_matching_records_only() {
        let result = super::parse_vulns(
            vec![serde_json::json!({
                "id": "RUSTSEC-2023-0018",
                "affected": [
                    { "package": { "ecosystem": "crates.io", "name": "other" } },
                    { "package": { "ecosystem": "crates.io", "name": "remove_dir_all" },
                      "ecosystem_specific": { "affects": { "functions": [
                          "remove_dir_all::remove_dir_all",
                          "remove_dir_all::remove_dir_contents"
                      ] } } }
                ]
            })],
            "crates.io",
            "remove_dir_all",
            "5.0.0",
        );
        assert_eq!(
            result[0].affected_functions,
            vec![
                "remove_dir_all::remove_dir_all".to_string(),
                "remove_dir_all::remove_dir_contents".to_string()
            ]
        );
        // The other-package record carried no ecosystem_specific: nothing
        // inferred for it.
        let result = super::parse_vulns(
            vec![serde_json::json!({
                "id": "GHSA-none",
                "affected": [{ "package": { "ecosystem": "crates.io", "name": "remove_dir_all" } }]
            })],
            "crates.io",
            "remove_dir_all",
            "5.0.0",
        );
        assert!(result[0].affected_functions.is_empty());
    }
}

#[cfg(test)]
#[path = "osv_http_tests.rs"]
mod http_tests;
