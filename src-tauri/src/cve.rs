use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::deps::osv::{score_to_severity, OsvClient};
use crate::exploit::EpssScore;
use crate::models::{CveDetail, CveItem, CveSearchResult};

const NVD_BASE: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const EPSS_URL: &str = "https://api.first.org/data/v1/epss";
const CACHE_TTL: Duration = Duration::from_secs(15 * 60);
/// How long a fetched KEV catalog is reused.
const KEV_TTL: Duration = Duration::from_secs(60 * 60);
/// How long a failed KEV fetch is remembered before the next attempt — long
/// enough that a burst of lookups during an outage does not hammer CISA,
/// short enough that the catalog comes back as soon as the feed does.
const KEV_FAILURE_RETRY: Duration = Duration::from_secs(60);
/// NVD counts requests against a window of this length.
const NVD_WINDOW: Duration = Duration::from_secs(30);
/// NVD rejects a `lastModStartDate`/`lastModEndDate` pair further apart than
/// this many days.
const MAX_RECENT_DAYS: u64 = 120;

/// Shared state for NVD rate limiting + caching. Managed as its own Tauri state
/// so async commands can hold a reference across awaits (no MutexGuard crossing
/// an await point).
pub struct CveState {
    pub http: reqwest::Client,
    pub osv: OsvClient,
    /// (timestamp, count) of requests in the current 30s window
    pub window: Mutex<(Instant, usize)>,
    pub cache: Mutex<HashMap<String, (Instant, CveSearchResult)>>,
    /// Raw NVD JSON cache keyed by sorted query parameters so repeated CPE
    /// lookups across scans/components avoid redundant NVD calls.
    nvd_raw_cache: Mutex<HashMap<String, (Instant, Value)>>,
    /// The CISA KEV catalog, fetched at most once an hour. Research is
    /// interactive — a user opens several CVEs in a session — so re-downloading
    /// 1,671 entries per lookup would be wasteful. Only a successfully
    /// fetched catalog is stored here.
    pub kev: Mutex<Option<(Instant, crate::exploit::KevSet)>>,
    /// The last KEV failure, kept for [`KEV_FAILURE_RETRY`]. Never stored as
    /// an empty catalog: "could not check" must not read as "nothing exploited".
    kev_failure: Mutex<Option<(Instant, String)>>,
    /// Where each source is fetched from. Fixed in production; tests point
    /// them at a local server so a failure can be served on demand.
    kev_url: String,
    nvd_base: String,
    epss_url: String,
    /// Where a fetched catalog is kept between processes, when the caller
    /// has a private directory for it. `None` keeps the catalog in memory
    /// only, so a run without storage leaves nothing behind.
    kev_cache: Option<std::path::PathBuf>,
}

/// File name of the on-disk KEV catalog inside a cache directory.
const KEV_CACHE_FILE: &str = "kev-catalog.json";
/// The published catalog is a little over a megabyte; refuse anything that
/// could not be one.
const MAX_KEV_CACHE_BYTES: u64 = 32 * 1024 * 1024;

impl CveState {
    pub fn new(http: reqwest::Client) -> Self {
        Self {
            http: http.clone(),
            osv: OsvClient::new(http),
            window: Mutex::new((Instant::now(), 0)),
            cache: Mutex::new(HashMap::new()),
            nvd_raw_cache: Mutex::new(HashMap::new()),
            kev: Mutex::new(None),
            kev_failure: Mutex::new(None),
            kev_url: crate::exploit::KEV_URL.to_string(),
            nvd_base: NVD_BASE.to_string(),
            epss_url: EPSS_URL.to_string(),
            kev_cache: None,
        }
    }

    /// Keep the fetched KEV catalog in `directory` for [`KEV_TTL`], so a
    /// later process (the next CLI run against the same database) does not
    /// download it again. The directory is the caller's private storage.
    pub fn with_kev_cache(mut self, directory: &std::path::Path) -> Self {
        self.kev_cache = Some(directory.join(KEV_CACHE_FILE));
        self
    }

    /// Point the KEV fetch at a test server.
    #[cfg(test)]
    pub(crate) fn with_kev_url(mut self, url: String) -> Self {
        self.kev_url = url;
        self
    }

    /// The catalog from the on-disk cache, when one is configured, fresh and
    /// parses. Anything else is a miss: the catalog is fetched as usual.
    fn cached_kev(&self) -> Option<crate::exploit::KevSet> {
        let path = self.kev_cache.as_deref()?;
        let metadata = std::fs::symlink_metadata(path).ok()?;
        if !metadata.is_file() || metadata.len() > MAX_KEV_CACHE_BYTES {
            return None;
        }
        // A modification time in the future is not "fresh".
        let age = metadata.modified().ok()?.elapsed().ok()?;
        if age >= KEV_TTL {
            return None;
        }
        let body = std::fs::read_to_string(path).ok()?;
        crate::exploit::KevSet::parse(&body).ok()
    }

    /// Store a fetched catalog for later processes. Best-effort: a cache
    /// that cannot be written costs a download next time, nothing else.
    fn store_kev(&self, body: &str) {
        let Some(path) = self.kev_cache.as_deref() else {
            return;
        };
        let _ = crate::exploit::write_cache(path, body.as_bytes());
    }

    /// The KEV catalog, from the hour-long cache or freshly fetched.
    ///
    /// A failure is an `Err` with the reason, never an empty set: callers
    /// treat KEV as enrichment and carry on, but they must be able to say
    /// the signal was unavailable rather than imply nothing is exploited.
    /// Failures are not cached as a catalog; they are remembered only for
    /// [`KEV_FAILURE_RETRY`].
    pub(crate) async fn kev_set(&self) -> Result<crate::exploit::KevSet, String> {
        if let Some((fetched, set)) = self.kev.lock().unwrap().as_ref() {
            if fetched.elapsed() < KEV_TTL {
                return Ok(set.clone());
            }
        }
        if let Some((failed, reason)) = self.kev_failure.lock().unwrap().as_ref() {
            if failed.elapsed() < KEV_FAILURE_RETRY {
                return Err(reason.clone());
            }
        }
        if let Some(set) = self.cached_kev() {
            *self.kev.lock().unwrap() = Some((Instant::now(), set.clone()));
            return Ok(set);
        }
        match self.fetch_kev().await {
            Ok(set) => {
                *self.kev.lock().unwrap() = Some((Instant::now(), set.clone()));
                *self.kev_failure.lock().unwrap() = None;
                Ok(set)
            }
            Err(reason) => {
                *self.kev_failure.lock().unwrap() = Some((Instant::now(), reason.clone()));
                Err(reason)
            }
        }
    }

    async fn fetch_kev(&self) -> Result<crate::exploit::KevSet, String> {
        let response = self
            .http
            .get(&self.kev_url)
            .send()
            .await
            .map_err(|e| format!("CISA KEV catalog lookup failed: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("CISA KEV catalog returned {}", response.status()));
        }
        let body = response
            .text()
            .await
            .map_err(|e| format!("CISA KEV catalog could not be read: {e}"))?;
        let set = crate::exploit::KevSet::parse(&body)
            .map_err(|e| format!("CISA KEV catalog could not be parsed: {e}"))?;
        // Only a catalog that parsed is worth keeping.
        self.store_kev(&body);
        Ok(set)
    }

    /// EPSS score and percentile for one CVE. `Ok(None)` means FIRST answered
    /// and has no score for it; `Err` means the lookup itself failed.
    async fn epss_for(&self, id: &str) -> Result<Option<EpssScore>, String> {
        let response = self
            .http
            .get(&self.epss_url)
            .query(&[("cve", id)])
            .send()
            .await
            .map_err(|e| format!("EPSS lookup failed: {e}"))?;
        if !response.status().is_success() {
            return Err(format!("EPSS returned {}", response.status()));
        }
        let text = response
            .text()
            .await
            .map_err(|e| format!("EPSS response could not be read: {e}"))?;
        let scores = crate::exploit::parse_epss(&text)
            .map_err(|e| format!("EPSS response could not be parsed: {e}"))?;
        Ok(scores.get(id).copied())
    }

    /// The KEV and EPSS signals for one CVE, written onto `item`.
    ///
    /// Both are best-effort: a failure leaves `item` at its defaults rather
    /// than failing the lookup, and comes back as one line per source that
    /// could not be checked. Without that line an absent signal is
    /// indistinguishable from "checked and absent".
    async fn exploitation_signals(&self, id: &str, item: &mut CveItem) -> Vec<String> {
        let mut warnings = Vec::new();
        match self.kev_set().await {
            Ok(kev) => {
                let (known_exploited, ransomware) = kev.signal(id);
                item.known_exploited = known_exploited;
                item.ransomware = ransomware;
            }
            Err(reason) => {
                tracing::warn!(cve = %id, %reason, "KEV signal unavailable for CVE detail");
                warnings.push(format!(
                    "Known-exploited (KEV) signal unavailable: {reason}"
                ));
            }
        }
        match self.epss_for(id).await {
            Ok(Some(score)) => {
                item.epss = Some(score.probability);
                item.epss_percentile = score.percentile;
            }
            Ok(None) => {}
            Err(reason) => {
                tracing::warn!(cve = %id, %reason, "EPSS signal unavailable for CVE detail");
                warnings.push(format!("EPSS signal unavailable: {reason}"));
            }
        }
        warnings
    }

    /// Enforce NVD rate limits: 5 req / 30s without a key, 50 with one.
    async fn throttle(&self, authenticated: bool) {
        let limit = if authenticated { 50 } else { 5 };
        loop {
            let wait = admit(&mut self.window.lock().unwrap(), limit, Instant::now());
            let Some(wait) = wait else {
                break;
            };
            // The lock is released while waiting, and the admission then runs
            // again from the top: other callers take quota in the meantime.
            tokio::time::sleep(wait).await;
        }
    }

    pub(crate) async fn nvd_get(
        &self,
        params: &[(&str, String)],
        api_key: Option<&str>,
    ) -> Result<Value, String> {
        let mut cache_key_parts: Vec<String> =
            params.iter().map(|(k, v)| format!("{k}={v}")).collect();
        cache_key_parts.sort();
        let cache_key = format!("{}?{}", self.nvd_base, cache_key_parts.join("&"));
        if let Some((ts, cached)) = self.nvd_raw_cache.lock().unwrap().get(&cache_key) {
            if ts.elapsed() < CACHE_TTL {
                return Ok(cached.clone());
            }
        }

        let api_key = api_key.map(str::trim).filter(|key| !key.is_empty());
        let mut url = reqwest::Url::parse(&self.nvd_base).map_err(|e| e.to_string())?;
        {
            let mut q = url.query_pairs_mut();
            for (k, v) in params {
                q.append_pair(k, v);
            }
        }

        const MAX_ATTEMPTS: usize = 3;
        let mut last_err = String::new();
        for attempt in 0..MAX_ATTEMPTS {
            self.throttle(api_key.is_some()).await;
            let mut req = self.http.get(url.clone());
            if let Some(key) = api_key {
                req = req.header("apiKey", key);
            }
            let resp = match req.send().await {
                Ok(r) => r,
                Err(e) => {
                    last_err = format!("NVD request failed: {e}");
                    if attempt + 1 < MAX_ATTEMPTS {
                        tokio::time::sleep(Duration::from_millis(400 * (attempt as u64 + 1))).await;
                        continue;
                    }
                    return Err(last_err);
                }
            };
            let status = resp.status();
            if status.is_success() {
                let parsed: Value = resp
                    .json()
                    .await
                    .map_err(|e| format!("NVD response parse failed: {e}"))?;
                // Only cache structurally valid NVD 2.0 envelopes so a
                // misconfigured proxy or truncated page is never memoized.
                if parsed.get("totalResults").and_then(Value::as_u64).is_some()
                    && parsed
                        .get("vulnerabilities")
                        .and_then(Value::as_array)
                        .is_some()
                {
                    let mut cache = self.nvd_raw_cache.lock().unwrap();
                    if cache.len() >= 512 {
                        cache.clear();
                    }
                    cache.insert(cache_key, (Instant::now(), parsed.clone()));
                }
                return Ok(parsed);
            }
            let retryable = matches!(status.as_u16(), 429 | 502 | 503 | 504);
            let retry_after = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u64>().ok())
                .map(|secs| Duration::from_secs(secs.min(5)));
            let body = resp.text().await.unwrap_or_default();
            last_err = format!(
                "NVD returned {status}: {}",
                body.chars().take(300).collect::<String>()
            );
            if retryable && attempt + 1 < MAX_ATTEMPTS {
                let backoff = retry_after
                    .unwrap_or_else(|| Duration::from_millis(500 * (attempt as u64 + 1)));
                tokio::time::sleep(backoff).await;
                continue;
            }
            return Err(last_err);
        }
        Err(last_err)
    }

    fn cache_get(&self, key: &str) -> Option<CveSearchResult> {
        let cache = self.cache.lock().unwrap();
        if let Some((ts, res)) = cache.get(key) {
            if ts.elapsed() < CACHE_TTL {
                return Some(res.clone());
            }
        }
        None
    }

    fn cache_put(&self, key: &str, res: CveSearchResult) {
        let mut cache = self.cache.lock().unwrap();
        if cache.len() > 200 {
            cache.clear();
        }
        cache.insert(key.to_string(), (Instant::now(), res));
    }
}

/// Admit one NVD request against a window, or say how long to wait.
///
/// The rollover, the quota check and the increment are one step, so
/// concurrent callers cannot each observe spare quota and together exceed the
/// limit: the first `limit` callers in a window are admitted and counted,
/// and every later one waits without consuming quota.
fn admit(window: &mut (Instant, usize), limit: usize, now: Instant) -> Option<Duration> {
    let (start, count) = *window;
    let elapsed = now.saturating_duration_since(start);
    if elapsed >= NVD_WINDOW {
        *window = (now, 1);
        None
    } else if count < limit {
        window.1 += 1;
        None
    } else {
        Some(NVD_WINDOW - elapsed)
    }
}

/// Free-text CVE search via NVD keywordSearch.
pub async fn search_cves(
    state: &CveState,
    api_key: Option<&str>,
    query: &str,
    start_index: usize,
    per_page: usize,
    recent_days: Option<u64>,
) -> Result<CveSearchResult, String> {
    // Validated before anything is looked up or cached: the count arrives
    // over IPC as a u64, and this is the path every transport shares.
    let modified_window = recent_days.map(recent_window).transpose()?;
    let per_page = per_page.clamp(1, 100);
    let cache_key = format!("s:{query}:{start_index}:{per_page}:{recent_days:?}");
    if let Some(hit) = state.cache_get(&cache_key) {
        return Ok(hit);
    }

    let mut params: Vec<(&str, String)> = vec![
        ("resultsPerPage", per_page.to_string()),
        ("startIndex", start_index.to_string()),
    ];
    let q = query.trim();
    if !q.is_empty() {
        params.push(("keywordSearch", q.to_string()));
    }
    if let Some((since, until)) = modified_window {
        params.push(("lastModStartDate", nvd_timestamp(since)));
        params.push(("lastModEndDate", nvd_timestamp(until)));
    }

    let json = state.nvd_get(&params, api_key).await?;
    let (total, entries) = nvd_page(&json)?;
    let items = parse_cve_items(entries);

    let result = CveSearchResult {
        total: total as usize,
        items,
    };
    state.cache_put(&cache_key, result.clone());
    Ok(result)
}

/// The `lastModStartDate`–`lastModEndDate` pair covering the last `days`.
///
/// NVD refuses a window wider than [`MAX_RECENT_DAYS`], and the count arrives
/// over IPC as a `u64`: cast unchecked, a huge value wraps into a negative
/// duration or overflows inside chrono. Out-of-range values are rejected here,
/// on the path every transport shares.
fn recent_window(
    days: u64,
) -> Result<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>), String> {
    if days > MAX_RECENT_DAYS {
        return Err(format!(
            "recent_days must be at most {MAX_RECENT_DAYS}: NVD limits a \
             last-modified window to {MAX_RECENT_DAYS} days"
        ));
    }
    let until = chrono::Utc::now();
    let since = i64::try_from(days)
        .ok()
        .and_then(chrono::Duration::try_days)
        .and_then(|days| until.checked_sub_signed(days))
        .ok_or_else(|| {
            format!("recent_days of {days} reaches before the earliest date NVD can search")
        })?;
    Ok((since, until))
}

/// An instant in the form NVD's date parameters take, to the millisecond.
fn nvd_timestamp(at: chrono::DateTime<chrono::Utc>) -> String {
    at.format("%Y-%m-%dT%H:%M:%S%.3f").to_string() + "Z"
}

/// Fetch full detail for a CVE id: NVD record + OSV enrichment.
pub async fn cve_detail(
    state: &CveState,
    api_key: Option<&str>,
    id: &str,
) -> Result<CveDetail, String> {
    let id = id.trim().to_ascii_uppercase();
    if !id.starts_with("CVE-") {
        return Err("id must look like CVE-YYYY-XXXX".into());
    }
    let json = state.nvd_get(&[("cveId", id.clone())], api_key).await?;
    let (_, entries) = nvd_page(&json)?;
    let mut item = parse_cve_items(entries)
        .into_iter()
        .find(|i| i.id == id)
        .ok_or_else(|| format!("CVE {id} not found in NVD"))?;
    let enrichment_warnings = state.exploitation_signals(&id, &mut item).await;

    let osv = state.osv.get_vuln(&id).await.unwrap_or(None);

    Ok(CveDetail {
        item,
        raw: json,
        osv,
        enrichment_warnings,
    })
}

/// Search OSV for all known vulnerabilities of a package (research mode).
pub async fn osv_package_vulns(
    state: &CveState,
    ecosystem: &str,
    name: &str,
) -> Result<Vec<Value>, String> {
    state.osv.search_package(ecosystem, name).await
}

/// Validate NVD's page envelope and return its entries.
///
/// A body missing either field is not an empty page. Treated as one it would
/// be cached as "nothing matched" for fifteen minutes, though NVD never
/// answered the question.
fn nvd_page(json: &Value) -> Result<(u64, &[Value]), String> {
    let total = json
        .get("totalResults")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            "NVD response is missing a non-negative integer `totalResults`".to_string()
        })?;
    let entries = json
        .get("vulnerabilities")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| "NVD response is missing a `vulnerabilities` array".to_string())?;
    Ok((total, entries))
}

/// Read the CVE records out of a validated page's `vulnerabilities` array
/// (see [`nvd_page`]). An entry without a `cve.id` is skipped rather than
/// failing the whole page.
fn parse_cve_items(vulnerabilities: &[Value]) -> Vec<CveItem> {
    let mut items = Vec::new();
    for entry in vulnerabilities {
        let Some(cve) = entry.get("cve") else {
            continue;
        };
        let id = cve
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            continue;
        }

        let description = cve
            .get("descriptions")
            .and_then(|d| d.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find(|d| d.get("lang").and_then(|l| l.as_str()) == Some("en"))
                    .or_else(|| arr.first())
            })
            .and_then(|d| d.get("value").and_then(|v| v.as_str()))
            .unwrap_or("")
            .to_string();

        let (severity, cvss_score) = extract_nvd_severity(cve);

        let published = cve
            .get("published")
            .and_then(|v| v.as_str())
            .map(String::from);
        let modified = cve
            .get("lastModified")
            .and_then(|v| v.as_str())
            .map(String::from);

        // affected products from configurations[].nodes[].cpeMatch[].criteria
        let mut products: Vec<String> = Vec::new();
        if let Some(configs) = cve.get("configurations").and_then(|c| c.as_array()) {
            for config in configs {
                if let Some(nodes) = config.get("nodes").and_then(|n| n.as_array()) {
                    for node in nodes {
                        if let Some(matches) = node.get("cpeMatch").and_then(|m| m.as_array()) {
                            for m in matches {
                                // A match marked not vulnerable names a platform
                                // the flawed product runs on, which does not have
                                // the flaw; an unmarked one is no claim either
                                // way. Only an explicit `true` is "affected".
                                if m.get("vulnerable").and_then(Value::as_bool) != Some(true) {
                                    continue;
                                }
                                let Some(criteria) = m.get("criteria").and_then(|c| c.as_str())
                                else {
                                    continue;
                                };
                                if let Some(p) = cpe_product(criteria) {
                                    if !products.contains(&p) {
                                        products.push(p);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if products.len() > 20 {
            products.truncate(20);
            products.push("…".into());
        }

        let references = cve
            .get("references")
            .and_then(|r| r.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|r| r.get("url").and_then(|u| u.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let cwes = cve
            .get("weaknesses")
            .and_then(|w| w.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|w| {
                        w.get("description")
                            .and_then(|d| d.as_array())
                            .and_then(|d| {
                                d.iter()
                                    .find(|x| x.get("lang").and_then(|l| l.as_str()) == Some("en"))
                            })
                    })
                    .filter_map(|d| d.get("value").and_then(|v| v.as_str()).map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        items.push(CveItem {
            id,
            severity,
            cvss_score,
            description,
            published,
            modified,
            affected_products: products,
            references,
            cwes,
            epss: None,
            epss_percentile: None,
            known_exploited: false,
            ransomware: false,
        });
    }
    items
}

/// Severity and base score from an NVD 2.0 `metrics` object.
///
/// CVSS v3.1 is preferred, then v3.0, then v4.0, then v2. Within one version
/// NVD lists several scorers — its own assessment (`"type": "Primary"`) and
/// CNA scores (`"Secondary"`), often with the CNA first — so the Primary
/// metric wins and a Secondary one is used only when no Primary exists.
fn extract_nvd_severity(cve: &Value) -> (Option<String>, Option<f32>) {
    let Some(metrics) = cve.get("metrics").and_then(|m| m.as_object()) else {
        return (None, None);
    };
    for key in [
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV40",
        "cvssMetricV2",
    ] {
        let Some(entries) = metrics.get(key).and_then(|m| m.as_array()) else {
            continue;
        };
        let scored = |entry: &&Value| {
            entry
                .get("cvssData")
                .and_then(|d| d.get("baseScore"))
                .and_then(|s| s.as_f64())
                .is_some()
        };
        let chosen = entries
            .iter()
            .filter(scored)
            .find(|entry| entry.get("type").and_then(|t| t.as_str()) == Some("Primary"))
            .or_else(|| entries.iter().find(scored));
        let Some(entry) = chosen else {
            continue;
        };
        let data = &entry["cvssData"];
        let score = data["baseScore"].as_f64().unwrap_or_default() as f32;
        // v3/v4 carry baseSeverity in cvssData; NVD 2.0 puts v2's on the metric.
        let severity = data
            .get("baseSeverity")
            .or_else(|| entry.get("baseSeverity"))
            .and_then(|s| s.as_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| score_to_severity(score));
        return (Some(severity), Some(score));
    }
    (None, None)
}

/// Extract "vendor:product" from a CPE 2.3 string.
fn cpe_product(criteria: &str) -> Option<String> {
    // cpe:2.3:part:vendor:product:version:...
    let parts: Vec<&str> = criteria.split(':').collect();
    if parts.len() < 5 || parts[0] != "cpe" {
        return None;
    }
    let vendor = parts[3];
    let product = parts[4];
    if product.is_empty() || product == "*" || product == "-" {
        return None;
    }
    if vendor.is_empty() || vendor == "*" || vendor == "-" {
        return Some(product.to_string());
    }
    Some(format!("{vendor}:{product}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn cpe_product_reads_vendor_and_product_fields() {
        assert_eq!(
            cpe_product("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*").as_deref(),
            Some("apache:log4j")
        );
        assert_eq!(
            cpe_product("cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*").as_deref(),
            Some("linux:linux_kernel")
        );
        // Wildcard vendor: the product alone.
        assert_eq!(
            cpe_product("cpe:2.3:a:*:openssl:*:*:*:*:*:*:*:*").as_deref(),
            Some("openssl")
        );
        assert_eq!(cpe_product("cpe:2.3:a:apache:*:*:*:*:*:*:*:*:*"), None);
        assert_eq!(cpe_product("cpe:2.3:a:apache"), None);
        assert_eq!(cpe_product(""), None);
    }

    fn metric(source: &str, kind: &str, score: f64, severity: &str) -> Value {
        json!({
            "source": source,
            "type": kind,
            "cvssData": {"version": "3.1", "baseScore": score, "baseSeverity": severity}
        })
    }

    #[test]
    fn nvd_severity_prefers_the_primary_metric_over_a_secondary_listed_first() {
        let cve = json!({"metrics": {"cvssMetricV31": [
            metric("cna@vendor.example", "Secondary", 5.3, "MEDIUM"),
            metric("nvd@nist.gov", "Primary", 9.8, "CRITICAL"),
        ]}});
        assert_eq!(
            extract_nvd_severity(&cve),
            (Some("critical".to_string()), Some(9.8))
        );
    }

    #[test]
    fn nvd_severity_falls_back_to_a_secondary_metric_and_older_versions() {
        let secondary_only = json!({"metrics": {"cvssMetricV31": [
            metric("cna@vendor.example", "Secondary", 7.5, "HIGH"),
        ]}});
        assert_eq!(
            extract_nvd_severity(&secondary_only),
            (Some("high".to_string()), Some(7.5))
        );
        // v3.1 outranks v2 even when v2 is Primary.
        let mixed = json!({"metrics": {
            "cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary",
                "cvssData": {"version": "2.0", "baseScore": 5.0}, "baseSeverity": "MEDIUM"}],
            "cvssMetricV31": [metric("cna@vendor.example", "Secondary", 8.1, "HIGH")],
        }});
        assert_eq!(
            extract_nvd_severity(&mixed),
            (Some("high".to_string()), Some(8.1))
        );
        // NVD 2.0 puts v2 baseSeverity on the metric, not inside cvssData.
        let v2_only = json!({"metrics": {"cvssMetricV2": [{"source": "nvd@nist.gov",
            "type": "Primary", "cvssData": {"version": "2.0", "baseScore": 4.3},
            "baseSeverity": "MEDIUM"}]}});
        assert_eq!(
            extract_nvd_severity(&v2_only),
            (Some("medium".to_string()), Some(4.3))
        );
        assert_eq!(extract_nvd_severity(&json!({"metrics": {}})), (None, None));
        assert_eq!(extract_nvd_severity(&json!({})), (None, None));
    }

    #[test]
    fn parse_cve_items_reads_an_nvd_2_0_page() {
        let page = json!({
            "resultsPerPage": 2,
            "totalResults": 2,
            "vulnerabilities": [
                {"cve": {
                    "id": "CVE-2021-44228",
                    "published": "2021-12-10T10:15:09.143",
                    "lastModified": "2024-07-24T17:08:24.167",
                    "descriptions": [
                        {"lang": "es", "value": "Apache Log4j2 ... (es)"},
                        {"lang": "en", "value": "Apache Log4j2 JNDI features ..."}
                    ],
                    "metrics": {"cvssMetricV31": [
                        metric("nvd@nist.gov", "Primary", 10.0, "CRITICAL")
                    ]},
                    "weaknesses": [
                        {"source": "nvd@nist.gov", "type": "Primary",
                         "description": [{"lang": "en", "value": "CWE-917"}]},
                        {"source": "security@apache.org", "type": "Secondary",
                         "description": [{"lang": "en", "value": "CWE-502"}]}
                    ],
                    "configurations": [{"nodes": [{"operator": "OR", "negate": false, "cpeMatch": [
                        {"vulnerable": true, "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*"},
                        {"vulnerable": true, "criteria": "cpe:2.3:a:apache:log4j:2.0:beta9:*:*:*:*:*:*"},
                        {"vulnerable": true, "criteria": "cpe:2.3:o:debian:debian_linux:10.0:*:*:*:*:*:*:*"}
                    ]}]}],
                    "references": [
                        {"url": "https://logging.apache.org/log4j/2.x/security.html", "source": "security@apache.org"}
                    ]
                }},
                {"cve": {"id": "", "descriptions": []}},
                {"notACve": {}},
                {"cve": {"id": "CVE-2026-0001", "descriptions": [{"lang": "fr", "value": "seulement"}]}}
            ]
        });
        let (_, entries) = nvd_page(&page).expect("a well-formed page");
        let items = parse_cve_items(entries);
        assert_eq!(items.len(), 2, "entries without an id are skipped");
        let log4shell = &items[0];
        assert_eq!(log4shell.id, "CVE-2021-44228");
        assert_eq!(log4shell.description, "Apache Log4j2 JNDI features ...");
        assert_eq!(log4shell.severity.as_deref(), Some("critical"));
        assert_eq!(log4shell.cvss_score, Some(10.0));
        assert_eq!(
            log4shell.published.as_deref(),
            Some("2021-12-10T10:15:09.143")
        );
        assert_eq!(
            log4shell.modified.as_deref(),
            Some("2024-07-24T17:08:24.167")
        );
        assert_eq!(
            log4shell.affected_products,
            vec![
                "apache:log4j".to_string(),
                "debian:debian_linux".to_string()
            ]
        );
        assert_eq!(log4shell.cwes, vec!["CWE-917", "CWE-502"]);
        assert_eq!(
            log4shell.references,
            vec!["https://logging.apache.org/log4j/2.x/security.html"]
        );
        assert!(!log4shell.known_exploited);
        assert_eq!(log4shell.epss, None);
        // No English description: the first one stands in.
        assert_eq!(items[1].description, "seulement");
        assert_eq!(items[1].severity, None);
    }

    #[test]
    fn parse_cve_items_bounds_affected_products() {
        let matches: Vec<Value> = (0..30)
            .map(|i| json!({"vulnerable": true, "criteria": format!("cpe:2.3:a:vendor:product{i}:*:*:*:*:*:*:*:*")}))
            .collect();
        let page = json!({"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2026-0002",
            "configurations": [{"nodes": [{"cpeMatch": matches}]}]}}]});
        let items = parse_cve_items(nvd_page(&page).expect("a well-formed page").1);
        assert_eq!(items[0].affected_products.len(), 21);
        assert_eq!(items[0].affected_products[0], "vendor:product0");
        assert_eq!(items[0].affected_products[20], "…");
    }

    #[test]
    fn affected_products_list_only_the_matches_marked_vulnerable() {
        // NVD lists the platform a flawed product runs on as a match marked
        // not vulnerable. That platform does not have the flaw, and an
        // unmarked match is no claim either way.
        let page = json!({"totalResults": 1, "vulnerabilities": [{"cve": {"id": "CVE-2026-0003",
        "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": true, "criteria": "cpe:2.3:a:vendor:flawed:*:*:*:*:*:*:*:*"},
            {"vulnerable": false, "criteria": "cpe:2.3:o:debian:debian_linux:11.0:*:*:*:*:*:*:*"},
            {"criteria": "cpe:2.3:a:vendor:unmarked:*:*:*:*:*:*:*:*"}
        ]}]}]}}]});
        let items = parse_cve_items(nvd_page(&page).expect("a well-formed page").1);
        assert_eq!(items[0].affected_products, vec!["vendor:flawed"]);
    }

    fn offline_http() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap()
    }

    /// Serve each body once, in order, with the given status.
    async fn serve(
        responses: Vec<(&'static str, &'static str)>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).await.unwrap();
                    request.push(byte[0]);
                }
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(response.as_bytes()).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        });
        (format!("http://{address}/kev"), server)
    }

    const KEV_BODY: &str = r#"{"vulnerabilities":[{"cveID":"CVE-2021-44228","knownRansomwareCampaignUse":"Known","cwes":["CWE-917"]}]}"#;

    const NVD_PAGE: &str = r#"{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2021-44228","descriptions":[{"lang":"en","value":"Log4Shell"}]}}]}"#;
    const EPSS_BODY: &str =
        r#"{"data":[{"cve":"CVE-2021-44228","epss":"0.5","percentile":"0.9"}]}"#;

    /// A state whose NVD, KEV and EPSS requests all go to one local server,
    /// which answers them in that order.
    fn local_state(url: &str, http: reqwest::Client) -> CveState {
        CveState {
            kev_url: url.to_string(),
            nvd_base: url.to_string(),
            epss_url: url.to_string(),
            ..CveState::new(http)
        }
    }

    /// `cve_detail` against a local server answering NVD, KEV, then EPSS with
    /// `responses`. The OSV lookup is not under test: its host is pointed at a
    /// port just released, so the lookup fails at once instead of leaving the
    /// machine.
    async fn detail_with(responses: Vec<(&'static str, &'static str)>) -> CveDetail {
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let http = reqwest::Client::builder()
            .no_proxy()
            .resolve("api.osv.dev", closed)
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let (url, server) = serve(responses).await;
        let detail = cve_detail(&local_state(&url, http), None, "CVE-2021-44228").await;
        server.await.unwrap();
        detail.expect("cve_detail")
    }

    #[tokio::test]
    async fn a_failed_kev_fetch_is_an_error_and_is_not_cached_as_an_empty_catalog() {
        let (url, server) = serve(vec![("503 Service Unavailable", "down")]).await;
        let state = CveState {
            kev_url: url,
            ..CveState::new(offline_http())
        };
        let error = state
            .kev_set()
            .await
            .expect_err("a 503 is not an empty catalog");
        server.await.unwrap();
        assert!(error.contains("503"), "{error}");
        assert!(
            state.kev.lock().unwrap().is_none(),
            "a failure must not be cached as the catalog"
        );
        // Within the short retry window the failure is reported again, not
        // turned into an empty set.
        assert!(state.kev_set().await.is_err());
    }

    #[tokio::test]
    async fn an_unparseable_kev_body_is_an_error() {
        let (url, server) = serve(vec![("200 OK", "<html>maintenance</html>")]).await;
        let state = CveState {
            kev_url: url,
            ..CveState::new(offline_http())
        };
        assert!(state.kev_set().await.is_err());
        server.await.unwrap();
        assert!(state.kev.lock().unwrap().is_none());
    }

    #[tokio::test]
    async fn kev_recovers_after_the_failure_window_and_caches_success() {
        let (url, server) = serve(vec![
            ("500 Internal Server Error", ""),
            ("200 OK", KEV_BODY),
        ])
        .await;
        let state = CveState {
            kev_url: url,
            ..CveState::new(offline_http())
        };
        assert!(state.kev_set().await.is_err());
        // Age the failure past its retry window.
        if let Some((at, _)) = state.kev_failure.lock().unwrap().as_mut() {
            *at -= KEV_FAILURE_RETRY + Duration::from_secs(1);
        }
        let kev = state.kev_set().await.expect("second fetch succeeds");
        server.await.unwrap();
        assert_eq!(kev.signal("CVE-2021-44228"), (true, true));
        assert!(state.kev_failure.lock().unwrap().is_none());
        // Served from the cache now; the server has no more responses.
        let cached = state.kev_set().await.expect("cached");
        assert_eq!(cached.signal("CVE-2021-44228"), (true, true));
    }
    #[tokio::test]
    async fn a_disk_cache_spares_the_next_process_the_download_until_it_ages_out() {
        let directory = tempfile::tempdir().unwrap();
        let (url, server) = serve(vec![("200 OK", KEV_BODY), ("200 OK", KEV_BODY)]).await;
        let state = |url: &str| {
            CveState {
                kev_url: url.to_string(),
                ..CveState::new(offline_http())
            }
            .with_kev_cache(directory.path())
        };
        let first = state(&url).kev_set().await.expect("fetched");
        assert!(first.cwe_exploited_count("CWE-917") > 0);
        let cache = directory.path().join(KEV_CACHE_FILE);
        assert_eq!(std::fs::read_to_string(&cache).unwrap(), KEV_BODY);

        // Replaced through a scratch file in the same directory, which is gone
        // once the catalog is in place.
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);

        // A new process reads the file; an unreachable URL proves no request.
        let offline = state("http://127.0.0.1:1/kev");
        let cached = offline.kev_set().await.expect("served from disk");
        assert!(cached.cwe_exploited_count("CWE-917") > 0);

        // A corrupt cache is a miss, not an empty catalog.
        std::fs::write(&cache, "<html>").unwrap();
        assert!(state("http://127.0.0.1:1/kev").kev_set().await.is_err());

        // An aged cache is refreshed from the network and rewritten.
        std::fs::write(&cache, KEV_BODY).unwrap();
        let old = std::time::SystemTime::now() - KEV_TTL - Duration::from_secs(60);
        std::fs::File::options()
            .write(true)
            .open(&cache)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert!(state("http://127.0.0.1:1/kev").kev_set().await.is_err());
        state(&url).kev_set().await.expect("refetched");
        server.await.unwrap();
        assert!(std::fs::metadata(&cache).unwrap().modified().unwrap() > old);
    }

    #[tokio::test]
    async fn without_a_cache_directory_nothing_is_written() {
        let (url, server) = serve(vec![("200 OK", KEV_BODY)]).await;
        let state = CveState {
            kev_url: url,
            ..CveState::new(offline_http())
        };
        state.kev_set().await.expect("fetched");
        server.await.unwrap();
        assert!(state.kev_cache.is_none());
    }

    #[test]
    fn a_page_without_its_envelope_fields_is_not_an_empty_page() {
        for (body, missing) in [
            (json!({}), "totalResults"),
            (json!({"vulnerabilities": []}), "totalResults"),
            (
                json!({"totalResults": -1, "vulnerabilities": []}),
                "totalResults",
            ),
            (
                json!({"totalResults": 1.5, "vulnerabilities": []}),
                "totalResults",
            ),
            (
                json!({"totalResults": "1", "vulnerabilities": []}),
                "totalResults",
            ),
            (json!({"totalResults": 0}), "vulnerabilities"),
            (
                json!({"totalResults": 0, "vulnerabilities": {}}),
                "vulnerabilities",
            ),
        ] {
            let error = nvd_page(&body).expect_err("a body missing a field is not a page");
            assert!(error.contains(missing), "{body}: {error}");
        }
        let empty = json!({"totalResults": 0, "vulnerabilities": []});
        assert_eq!(nvd_page(&empty), Ok((0, &[] as &[Value])));
    }

    #[tokio::test]
    async fn a_wrong_shaped_nvd_page_is_an_error_and_is_not_cached() {
        let (url, server) = serve(vec![("200 OK", "{}"), ("200 OK", NVD_PAGE)]).await;
        let state = local_state(&url, offline_http());
        let error = search_cves(&state, None, "log4j", 0, 10, None)
            .await
            .expect_err("a body without the page fields is not an empty page");
        assert!(error.contains("totalResults"), "{error}");

        // The same search reaches the server again: had the error been cached
        // as an empty result, this would have returned without a request.
        let result = search_cves(&state, None, "log4j", 0, 10, None)
            .await
            .expect("the second attempt is answered");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("both requests arrived")
            .unwrap();
        assert_eq!(result.total, 1);
        assert_eq!(result.items[0].id, "CVE-2021-44228");

        // A page that answered is what belongs in the cache.
        let cached = search_cves(&state, None, "log4j", 0, 10, None)
            .await
            .expect("served from the cache; the server is gone");
        assert_eq!(cached.items[0].id, "CVE-2021-44228");
    }

    #[test]
    fn a_recent_window_is_bounded_by_what_nvd_accepts() {
        for days in [0, MAX_RECENT_DAYS] {
            let (since, until) = recent_window(days).expect("inside the limit");
            assert_eq!((until - since).num_days().unsigned_abs(), days);
        }
        // The count arrives over IPC as a u64. Past the limit it is an error
        // naming the limit, not a wrapped or overflowing date.
        for days in [MAX_RECENT_DAYS + 1, i64::MAX as u64, u64::MAX] {
            let error = recent_window(days).expect_err("past the limit");
            assert!(error.contains("120"), "{error}");
        }
    }

    #[tokio::test]
    async fn an_out_of_range_recent_days_is_rejected_before_any_request() {
        let state = local_state("http://127.0.0.1:1/", offline_http());
        for days in [MAX_RECENT_DAYS + 1, i64::MAX as u64, u64::MAX] {
            let error = search_cves(&state, None, "log4j", 0, 10, Some(days))
                .await
                .expect_err("rejected");
            assert!(error.contains("120"), "{error}");
        }
        // Nothing reached NVD, so the rate limit counted no request.
        assert_eq!(state.window.lock().unwrap().1, 0);
    }

    #[test]
    fn throttle_admits_the_limit_per_window_and_refills_after_rollover() {
        let start = Instant::now();
        let mut window = (start, 0);
        // A fresh window admits `limit` callers at once.
        for _ in 0..5 {
            assert_eq!(admit(&mut window, 5, start), None);
        }
        // The sixth is told to wait out the window, and does not count against it.
        assert_eq!(
            admit(&mut window, 5, start + Duration::from_secs(10)),
            Some(Duration::from_secs(20))
        );
        assert_eq!(window, (start, 5));
        // One tick before the boundary the window is still full; at the
        // boundary it rolls over and the waiting caller is admitted.
        assert_eq!(
            admit(
                &mut window,
                5,
                start + NVD_WINDOW - Duration::from_millis(1)
            ),
            Some(Duration::from_millis(1))
        );
        assert_eq!(admit(&mut window, 5, start + NVD_WINDOW), None);
        assert_eq!(window, (start + NVD_WINDOW, 1));
    }

    #[test]
    fn throttle_never_exceeds_the_limit_however_callers_arrive() {
        // Two callers every millisecond for a minute, across two windows.
        let start = Instant::now();
        let mut window = (start, 0);
        let mut current_start = start;
        let mut admitted_in_window = 0;
        for millisecond in 0..61_000u64 {
            let now = start + Duration::from_millis(millisecond);
            for _ in 0..2 {
                let admitted = admit(&mut window, 5, now).is_none();
                if window.0 != current_start {
                    assert_eq!(
                        admitted_in_window, 5,
                        "the closed window filled to the limit"
                    );
                    current_start = window.0;
                    admitted_in_window = 0;
                }
                assert!(
                    !admitted || admitted_in_window < 5,
                    "the limit was exceeded at {} ms",
                    millisecond
                );
                admitted_in_window += usize::from(admitted);
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_callers_cannot_exceed_the_limit_by_racing_the_check() {
        let state = std::sync::Arc::new(CveState::new(offline_http()));
        let (admitted, mut arrivals) = tokio::sync::mpsc::channel::<()>(12);
        let mut callers = tokio::task::JoinSet::new();
        for _ in 0..12 {
            let state = state.clone();
            let admitted = admitted.clone();
            callers.spawn(async move {
                state.throttle(false).await;
                let _ = admitted.try_send(());
            });
        }
        drop(admitted);
        for _ in 0..5 {
            tokio::time::timeout(Duration::from_secs(5), arrivals.recv())
                .await
                .expect("the first five callers are admitted at once")
                .expect("a caller reported");
        }
        // The other seven have to wait for the window to roll over. Reading
        // the count and incrementing it in separate steps let them all through.
        assert!(
            tokio::time::timeout(Duration::from_millis(300), arrivals.recv())
                .await
                .is_err()
        );
        assert_eq!(state.window.lock().unwrap().1, 5);
        callers.abort_all();
    }

    #[tokio::test]
    async fn a_schema_less_kev_body_is_an_error_and_is_not_written_to_the_disk_cache() {
        let directory = tempfile::tempdir().unwrap();
        let (url, server) = serve(vec![("200 OK", "{}")]).await;
        let state = local_state(&url, offline_http()).with_kev_cache(directory.path());
        let error = state.kev_set().await.expect_err("{} is not a catalog");
        server.await.unwrap();
        assert!(error.contains("vulnerabilities"), "{error}");
        assert!(state.kev.lock().unwrap().is_none());
        assert!(!directory.path().join(KEV_CACHE_FILE).exists());
    }

    #[tokio::test]
    async fn cve_detail_reports_each_signal_source_that_could_not_be_checked() {
        let detail = detail_with(vec![
            ("200 OK", NVD_PAGE),
            ("503 Service Unavailable", "down"),
            ("500 Internal Server Error", ""),
        ])
        .await;
        // The flags stay at "not present"; the warnings are what separates
        // "not evaluated" from "checked and absent".
        assert!(!detail.item.known_exploited);
        assert!(!detail.item.ransomware);
        assert_eq!(detail.item.epss, None);
        assert_eq!(
            detail.enrichment_warnings,
            vec![
                "Known-exploited (KEV) signal unavailable: CISA KEV catalog returned 503 Service Unavailable".to_string(),
                "EPSS signal unavailable: EPSS returned 500 Internal Server Error".to_string(),
            ]
        );
        assert!(
            detail.osv.is_none(),
            "the OSV lookup must fail closed here; if its host moved, repin it"
        );
    }

    #[tokio::test]
    async fn cve_detail_reports_nothing_when_every_signal_source_answered() {
        let detail = detail_with(vec![
            ("200 OK", NVD_PAGE),
            ("200 OK", KEV_BODY),
            ("200 OK", EPSS_BODY),
        ])
        .await;
        assert!(detail.enrichment_warnings.is_empty());
        assert!(detail.item.known_exploited);
        assert!(detail.item.ransomware);
        assert_eq!(detail.item.epss, Some(0.5));
        assert_eq!(detail.item.epss_percentile, Some(0.9));
        assert_eq!(
            detail.raw["totalResults"], 1,
            "the unmodified NVD response is kept"
        );
    }

    #[tokio::test]
    async fn a_schema_less_epss_body_is_a_warning_not_an_absent_score() {
        let detail = detail_with(vec![
            ("200 OK", NVD_PAGE),
            ("200 OK", KEV_BODY),
            ("200 OK", "{}"),
        ])
        .await;
        assert!(
            detail.item.known_exploited,
            "a source that answered is not dragged down by one that did not"
        );
        assert_eq!(detail.item.epss, None);
        assert_eq!(
            detail.enrichment_warnings.len(),
            1,
            "{:?}",
            detail.enrichment_warnings
        );
        assert!(
            detail.enrichment_warnings[0].starts_with("EPSS signal unavailable:"),
            "{:?}",
            detail.enrichment_warnings
        );
    }

    #[test]
    fn cve_detail_always_carries_its_enrichment_warnings() {
        // The dossier reads the list unconditionally: a field that vanished
        // when empty would read as "not sent", and crash, rather than "checked".
        let page: Value = serde_json::from_str(NVD_PAGE).unwrap();
        let detail = CveDetail {
            item: parse_cve_items(nvd_page(&page).unwrap().1).remove(0),
            raw: Value::Null,
            osv: None,
            enrichment_warnings: Vec::new(),
        };
        let wire = serde_json::to_value(detail).unwrap();
        assert_eq!(wire["enrichmentWarnings"], json!([]));
    }
}
