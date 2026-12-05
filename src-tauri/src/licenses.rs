//! License enrichment from package registries.
//!
//! npm lockfiles carry the resolved license beside every entry, so npm needs
//! no network. Other ecosystems' registries publish it per package: PyPI's
//! JSON API, crates.io's version API (which rejects default user agents —
//! the shared client's identifying one passes), RubyGems' version API,
//! Packagist's p2 index, and the Maven POM itself on Central. This module
//! fetches those — bounded, online-only, best-effort — and fills
//! `Dependency.license` so SBOMs carry licenses wherever they can be read
//! without guessing.
//!
//! Every lookup is scoped to the pinned version: a license read for one
//! version is never applied to another, and a version the registry does not
//! answer for stays unknown.
//!
//! Stated limits: Go's module proxy publishes no license metadata and NuGet's
//! needs the registration blob (several requests), so both stay unknown
//! rather than approximated.

use crate::models::Dependency;
use futures::StreamExt;
use std::collections::HashMap;

/// One registry lookup per distinct package, capped so a monorepo scan
/// cannot turn into a thousand requests.
pub const MAX_LICENSE_LOOKUPS: usize = 500;
/// Ceiling on one registry response. A body past it is refused whole: a
/// license read from a truncated document would be a guess.
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const CONCURRENCY: usize = 8;
const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

const PYPI_BASE: &str = "https://pypi.org";
const CRATES_BASE: &str = "https://crates.io";
const RUBYGEMS_BASE: &str = "https://rubygems.org";
const PACKAGIST_BASE: &str = "https://repo.packagist.org";
const MAVEN_BASE: &str = "https://repo1.maven.org/maven2";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct LicenseFetchSummary {
    pub filled: usize,
    pub already_known: usize,
    pub skipped_no_source: usize,
    pub failed: usize,
    pub notes: Vec<String>,
}

/// RFC 3986 unreserved characters stay readable; everything else encodes.
const UNRESERVED: percent_encoding::AsciiSet = percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

fn registry_url(ecosystem: &str, name: &str, version: &str, base: &str) -> Option<String> {
    let encoded =
        |value: &str| percent_encoding::utf8_percent_encode(value, &UNRESERVED).to_string();
    match ecosystem {
        "PyPI" => Some(format!(
            "{base}/pypi/{}/{encoded_version}/json",
            encoded(name),
            encoded_version = encoded(version)
        )),
        "crates.io" => Some(format!(
            "{base}/api/v1/crates/{}/{encoded_version}",
            encoded(name),
            encoded_version = encoded(version)
        )),
        "RubyGems" => Some(format!(
            "{base}/api/v2/rubygems/{name}/versions/{version}.json",
            name = encoded(name),
            version = encoded(version)
        )),
        "Packagist" => Some(format!("{base}/p2/{}.json", encoded(name))),
        // group:artifact — the group's dots become path separators; the
        // segments themselves are registry-safe identifiers.
        "Maven" => {
            let (group, artifact) = name.split_once(':')?;
            let group_path = group.split('.').map(encoded).collect::<Vec<_>>().join("/");
            Some(format!(
                "{base}/{group_path}/{artifact}/{encoded_version}/{artifact}-{encoded_version}.pom",
                artifact = encoded(artifact),
                encoded_version = encoded(version),
            ))
        }
        _ => None,
    }
}

fn parse_license(ecosystem: &str, name: &str, body: &[u8], wanted_version: &str) -> Option<String> {
    let license = match ecosystem {
        "PyPI" => {
            let value: serde_json::Value = serde_json::from_slice(body).ok()?;
            let declared = value
                .pointer("/info/license")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|license| !license.is_empty());
            declared.map(String::from).or_else(|| {
                // The classifier carries the license when the field is
                // empty: "License :: OSI Approved :: MIT License".
                value
                    .pointer("/info/classifiers")
                    .and_then(serde_json::Value::as_array)?
                    .iter()
                    .filter_map(serde_json::Value::as_str)
                    .find(|classifier| classifier.starts_with("License ::"))
                    .and_then(|classifier| classifier.rsplit(":: ").next())
                    .map(str::to_string)
            })?
        }
        "crates.io" => {
            let value: serde_json::Value = serde_json::from_slice(body).ok()?;
            non_empty(
                value
                    .pointer("/version/license")
                    .and_then(serde_json::Value::as_str),
            )?
        }
        "RubyGems" => {
            let value: serde_json::Value = serde_json::from_slice(body).ok()?;
            // The registry states `licenses` as an array; the singular
            // `license` string it replaced is still read. Null and empty
            // lists stay unknown.
            match value.get("licenses") {
                Some(serde_json::Value::Array(licenses)) => join_licenses(licenses)?,
                _ => non_empty(value.get("license").and_then(serde_json::Value::as_str))?,
            }
        }
        "Packagist" => {
            let value: serde_json::Value = serde_json::from_slice(body).ok()?;
            // The p2 file keys its package by its lower-cased name.
            let entries = value
                .get("packages")?
                .as_object()?
                .iter()
                .find(|(package, _)| package.eq_ignore_ascii_case(name))?
                .1
                .as_array()?;
            let version = wanted_version.trim();
            let entry = expand_minified(entries)?.into_iter().find(|entry| {
                entry
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .map(str::trim)
                    == Some(version)
            })?;
            match entry.get("license")? {
                serde_json::Value::Array(licenses) => join_licenses(licenses),
                serde_json::Value::String(text) => non_empty(Some(text)),
                _ => None,
            }?
        }
        // The POM's first declared license name.
        "Maven" => parse_pom_license(body)?,
        _ => return None,
    };
    Some(license)
}

fn parse_pom_license(pom: &[u8]) -> Option<String> {
    use quick_xml::events::Event;
    let text = std::str::from_utf8(pom).ok()?;
    let mut reader = quick_xml::Reader::from_str(text);
    let mut depth_path: Vec<String> = Vec::new();
    let mut pending_name = false;
    let mut license_name: Option<String> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(tag)) => {
                let name = tag.name().as_ref().to_string();
                pending_name =
                    name == "name" && depth_path.last().map(String::as_str) == Some("license");
                depth_path.push(name);
            }
            Ok(Event::Text(value)) if pending_name => {
                let value = value
                    .xml_content(quick_xml::XmlVersion::Implicit1_0)
                    .trim()
                    .to_string();
                if !value.is_empty() && license_name.is_none() {
                    license_name = Some(value);
                }
                pending_name = false;
            }
            Ok(Event::End(_)) => {
                depth_path.pop();
                pending_name = false;
            }
            Ok(Event::Eof) => break,
            Ok(_) => {
                pending_name = false;
            }
            Err(_) => return None,
        }
    }
    license_name
}

/// A declared license, trimmed, unless it is empty: a registry's empty
/// string states nothing.
fn non_empty(license: Option<&str>) -> Option<String> {
    license
        .map(str::trim)
        .filter(|license| !license.is_empty())
        .map(String::from)
}

/// Several declared licenses as one SPDX expression: a registry listing
/// alternatives is written the way SPDX writes a choice between them.
fn join_licenses(licenses: &[serde_json::Value]) -> Option<String> {
    let parts: Vec<&str> = licenses
        .iter()
        .filter_map(serde_json::Value::as_str)
        .map(str::trim)
        .filter(|license| !license.is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join(" OR "))
}

/// Expand Composer 2's minified `p2` entries back into full records. Each
/// entry after the first lists only the fields that changed from the one
/// before it, and names the fields it dropped in `__unset`; read raw, a
/// version that kept its predecessor's license looks like it declares none.
fn expand_minified(
    entries: &[serde_json::Value],
) -> Option<Vec<serde_json::Map<String, serde_json::Value>>> {
    let mut expanded: Vec<serde_json::Map<String, serde_json::Value>> =
        Vec::with_capacity(entries.len());
    for entry in entries {
        let entry = entry.as_object()?;
        let mut fields = expanded.last().cloned().unwrap_or_default();
        if let Some(dropped) = entry.get("__unset").and_then(serde_json::Value::as_array) {
            for field in dropped.iter().filter_map(serde_json::Value::as_str) {
                fields.remove(field);
            }
        }
        for (field, value) in entry {
            if field != "__unset" {
                fields.insert(field.clone(), value.clone());
            }
        }
        expanded.push(fields);
    }
    Some(expanded)
}

/// Fill `Dependency.license` for every dependency that lacks one and whose
/// ecosystem has a measured registry source. Online-only; callers state that.
pub async fn fetch_missing(deps: &mut [Dependency], http: &reqwest::Client) -> LicenseFetchSummary {
    fetch_with_base_overrides(deps, http, &HashMap::new()).await
}

/// The same fetch with per-ecosystem base-URL overrides; production passes
/// an empty map, tests point ecosystems at a local server.
pub async fn fetch_with_base_overrides(
    deps: &mut [Dependency],
    http: &reqwest::Client,
    overrides: &HashMap<String, String>,
) -> LicenseFetchSummary {
    let mut summary = LicenseFetchSummary::default();

    // One lookup per distinct (ecosystem, name, version): registries state a
    // license per version, and repeated occurrences of one version cost one
    // request.
    let mut wanted: Vec<(String, String, String)> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for dependency in deps.iter() {
        if dependency.license.is_some() {
            summary.already_known += 1;
        } else if !crate::deps::osv::is_queryable_dependency(dependency)
            || registry_url(
                &dependency.ecosystem,
                &dependency.name,
                &dependency.version,
                "",
            )
            .is_none()
        {
            summary.skipped_no_source += 1;
        } else if seen.insert((
            dependency.ecosystem.clone(),
            dependency.name.clone(),
            dependency.version.clone(),
        )) {
            wanted.push((
                dependency.ecosystem.clone(),
                dependency.name.clone(),
                dependency.version.clone(),
            ));
        }
    }
    if wanted.len() > MAX_LICENSE_LOOKUPS {
        summary.notes.push(format!(
            "license lookup is bounded at {MAX_LICENSE_LOOKUPS} versions; {} requested, the rest stay unknown",
            wanted.len()
        ));
        wanted.truncate(MAX_LICENSE_LOOKUPS);
    }
    if wanted.is_empty() {
        return summary;
    }

    // Bounded width; each result is applied to every occurrence of the same
    // version that still lacks a license.
    let mut results: HashMap<(String, String, String), Option<String>> = HashMap::new();
    let mut stream = futures::stream::iter(wanted.into_iter().map(|(ecosystem, name, version)| {
        let base = overrides
            .get(&ecosystem)
            .cloned()
            .unwrap_or_else(|| default_base(&ecosystem).to_string());
        let url = registry_url(&ecosystem, &name, &version, &base)
            .expect("filtered to ecosystems with a source");
        async move {
            let outcome = async {
                let response = http
                    .get(&url)
                    .timeout(REQUEST_TIMEOUT)
                    .send()
                    .await
                    .map_err(|error| error.to_string())?;
                if !response.status().is_success() {
                    return Err(format!("registry answered {}", response.status()));
                }
                // Streamed and capped: a registry answering with more
                // than any license document needs is refused whole.
                let mut body = Vec::new();
                let mut stream = response;
                while let Some(chunk) = stream.chunk().await.map_err(|error| error.to_string())? {
                    if body.len() + chunk.len() > MAX_BODY_BYTES {
                        return Err(format!("registry body exceeds {MAX_BODY_BYTES} bytes"));
                    }
                    body.extend_from_slice(&chunk);
                }
                Ok(parse_license(&ecosystem, &name, &body, &version))
            }
            .await;
            ((ecosystem, name, version), outcome)
        }
    }))
    .buffer_unordered(CONCURRENCY);
    while let Some((key, outcome)) = stream.next().await {
        match outcome {
            Ok(license) => {
                results.insert(key, license);
            }
            Err(error) => {
                summary.failed += 1;
                if summary.notes.len() < 5 {
                    summary
                        .notes
                        .push(format!("license lookup failed: {error}"));
                }
            }
        }
    }

    for dependency in deps.iter_mut() {
        if dependency.license.is_some() {
            continue;
        }
        let key = (
            dependency.ecosystem.clone(),
            dependency.name.clone(),
            dependency.version.clone(),
        );
        if let Some(Some(license)) = results.get(&key) {
            dependency.license = Some(license.clone());
            summary.filled += 1;
        }
    }
    summary
}

fn default_base(ecosystem: &str) -> &'static str {
    match ecosystem {
        "PyPI" => PYPI_BASE,
        "crates.io" => CRATES_BASE,
        "RubyGems" => RUBYGEMS_BASE,
        "Packagist" => PACKAGIST_BASE,
        "Maven" => MAVEN_BASE,
        _ => "",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    fn dependency(ecosystem: &str, name: &str, version: &str) -> Dependency {
        Dependency {
            occurrence: Default::default(),
            ecosystem: ecosystem.into(),
            name: name.into(),
            version: version.into(),
            lockfile: "fixture".into(),
            license: None,
        }
    }

    /// Serve HTTP on `listener` until the process ends, recording every
    /// request path and answering each with what `reply` returns for it.
    fn serve(
        listener: std::net::TcpListener,
        reply: impl Fn(&str) -> (&'static str, Vec<u8>) + Send + 'static,
    ) -> Arc<Mutex<Vec<String>>> {
        use std::io::{Read as _, Write as _};
        let requested = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requested);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => {
                            request.extend_from_slice(&byte);
                            if request.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&request);
                let path = head
                    .lines()
                    .next()
                    .unwrap_or_default()
                    .split(' ')
                    .nth(1)
                    .unwrap_or("")
                    .to_string();
                seen.lock().unwrap().push(path.clone());
                let (status, payload) = reply(&path);
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&payload);
                let _ = stream.flush();
            }
        });
        requested
    }

    fn local_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap()
    }

    #[test]
    fn pypi_licenses_prefer_the_declared_field_over_classifiers() {
        let body = br#"{"info":{"license":"Apache 2.0","classifiers":["License :: OSI Approved :: Apache Software License"]}}"#;
        assert_eq!(
            parse_license("PyPI", "django", body, "").as_deref(),
            Some("Apache 2.0")
        );
        let body =
            br#"{"info":{"license":"","classifiers":["License :: OSI Approved :: MIT License"]}}"#;
        assert_eq!(
            parse_license("PyPI", "django", body, "").as_deref(),
            Some("MIT License")
        );
        assert_eq!(parse_license("PyPI", "django", br#"{"info":{}}"#, ""), None);
    }

    #[test]
    fn crates_io_reads_the_license_of_the_requested_version() {
        assert_eq!(
            parse_license(
                "crates.io",
                "serde",
                br#"{"version":{"license":"MIT OR Apache-2.0"}}"#,
                "1.0.200"
            )
            .as_deref(),
            Some("MIT OR Apache-2.0")
        );
        assert_eq!(
            parse_license(
                "crates.io",
                "serde",
                br#"{"version":{"license":""}}"#,
                "1.0.200"
            ),
            None
        );
    }

    #[test]
    fn rubygems_reads_the_licenses_array() {
        // The registry's shape: `licenses`, an array, and null for versions
        // published before licenses were recorded. A singular `license`
        // string is all the older API stated.
        assert_eq!(
            parse_license(
                "RubyGems",
                "rake",
                br#"{"number":"13.0.6","licenses":["MIT"]}"#,
                "13.0.6"
            )
            .as_deref(),
            Some("MIT")
        );
        assert_eq!(
            parse_license(
                "RubyGems",
                "rack",
                br#"{"number":"3.0.0","licenses":["MIT","Apache-2.0"]}"#,
                "3.0.0"
            )
            .as_deref(),
            Some("MIT OR Apache-2.0")
        );
        assert_eq!(
            parse_license(
                "RubyGems",
                "coulda",
                br#"{"number":"0.7.1","licenses":null}"#,
                "0.7.1"
            ),
            None
        );
        assert_eq!(
            parse_license(
                "RubyGems",
                "coulda",
                br#"{"number":"0.7.1","licenses":[]}"#,
                "0.7.1"
            ),
            None
        );
        assert_eq!(
            parse_license("RubyGems", "rake", br#"{"license":"MIT"}"#, "13.0.6").as_deref(),
            Some("MIT")
        );
    }

    #[test]
    fn packagist_licenses_come_from_the_expanded_entry_of_the_pinned_version() {
        // Composer 2 minifies p2 files: each entry lists only what changed
        // from the one above it, and names the fields it dropped in
        // `__unset`. Read raw, the 3.11.0 entry looks like it has no license.
        let body = br#"{"packages":{"monolog/monolog":[
            {"name":"monolog/monolog","version":"3.12.1","license":["MIT"]},
            {"version":"3.11.0"},
            {"version":"3.10.0","license":["proprietary"]},
            {"version":"3.9.0","__unset":["license"]}
        ]},"minified":"composer/2.0"}"#;
        assert_eq!(
            parse_license("Packagist", "monolog/monolog", body, "3.12.1").as_deref(),
            Some("MIT")
        );
        assert_eq!(
            parse_license("Packagist", "monolog/monolog", body, "3.11.0").as_deref(),
            Some("MIT")
        );
        assert_eq!(
            parse_license("Packagist", "monolog/monolog", body, "3.10.0").as_deref(),
            Some("proprietary")
        );
        // A version that dropped its license declares none, and a version
        // the file does not list never borrows the newest entry's.
        assert_eq!(
            parse_license("Packagist", "monolog/monolog", body, "3.9.0"),
            None
        );
        assert_eq!(
            parse_license("Packagist", "monolog/monolog", body, "2.9.3"),
            None
        );
        // Composer lower-cases package names in its metadata.
        assert_eq!(
            parse_license("Packagist", "Monolog/Monolog", body, "3.11.0").as_deref(),
            Some("MIT")
        );
    }

    #[test]
    fn maven_pom_licenses_take_the_first_declared_name() {
        let pom = br#"<project><licenses>
            <license><name>Apache License, Version 2.0</name><url>https://www.apache.org/licenses/LICENSE-2.0</url></license>
            </licenses><name>a different name element</name></project>"#;
        assert_eq!(
            parse_license("Maven", "org:a", pom, "1.0").as_deref(),
            Some("Apache License, Version 2.0")
        );
        assert_eq!(
            parse_license("Maven", "org:a", br#"<project/>"#, "1.0"),
            None
        );
    }

    #[test]
    fn urls_are_built_only_for_measured_ecosystems() {
        assert!(registry_url("PyPI", "django", "5.0", PYPI_BASE).is_some());
        assert_eq!(
            registry_url("RubyGems", "rake", "13.0.6", RUBYGEMS_BASE).as_deref(),
            Some("https://rubygems.org/api/v2/rubygems/rake/versions/13.0.6.json")
        );
        assert!(registry_url(
            "Maven",
            "org.apache.commons:commons-lang3",
            "3.14.0",
            MAVEN_BASE
        )
        .is_some());
        // Go and NuGet have no single-request source; npm comes from lockfiles.
        assert!(registry_url("Go", "github.com/x/y", "v1.0.0", "").is_none());
        assert!(registry_url("NuGet", "Newtonsoft.Json", "13.0.3", "").is_none());
        assert!(registry_url("npm", "left-pad", "1.3.0", "").is_none());
        // A Maven name without group:artifact cannot address a POM.
        assert!(registry_url("Maven", "commons-lang3", "3.14.0", MAVEN_BASE).is_none());
        assert_eq!(
            registry_url("Maven", "org.apache.commons:commons-lang3", "3.14.0", MAVEN_BASE).as_deref(),
            Some("https://repo1.maven.org/maven2/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.pom")
        );
    }

    #[tokio::test]
    async fn non_registry_sources_neither_query_nor_inherit_registry_licenses() {
        let mut git = dependency("RubyGems", "example", "1.0.0");
        git.occurrence.source = Some("git".into());
        let mut local = git.clone();
        local.occurrence.source = Some("local".into());
        let mut deps = vec![git, local];
        let summary = fetch_with_base_overrides(
            &mut deps,
            &local_client(),
            &HashMap::from([("RubyGems".to_string(), "http://127.0.0.1:9".to_string())]),
        )
        .await;
        assert_eq!(
            summary.failed, 0,
            "non-registry sources must never contact a registry"
        );
        assert_eq!(summary.skipped_no_source, 2);
        assert!(deps.iter().all(|dep| dep.license.is_none()));
    }

    #[tokio::test]
    async fn licenses_fill_over_the_wire_per_version_and_failures_stay_notes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let overrides = HashMap::from([(
            "crates.io".to_string(),
            format!("http://{}", listener.local_addr().unwrap()),
        )]);
        let requested = serve(listener, |path| match path {
            "/api/v1/crates/serde/1.0.200" => (
                "200 OK",
                br#"{"version":{"license":"MIT OR Apache-2.0"}}"#.to_vec(),
            ),
            "/api/v1/crates/serde/1.0.201" => {
                ("200 OK", br#"{"version":{"license":"MIT"}}"#.to_vec())
            }
            _ => ("404 Not Found", Vec::new()),
        });

        let mut deps = vec![
            dependency("crates.io", "serde", "1.0.200"),
            dependency("crates.io", "serde", "1.0.201"),
            dependency("crates.io", "serde", "1.0.200"),
            dependency("crates.io", "missing", "0.1.0"),
            dependency("Go", "github.com/x/y", "v1.0.0"),
            Dependency {
                license: Some("MIT".into()),
                ..dependency("npm", "left-pad", "1.3.0")
            },
        ];
        let summary = fetch_with_base_overrides(&mut deps, &local_client(), &overrides).await;

        // Each version reads its own license; two occurrences of one version
        // share a single request.
        assert_eq!(deps[0].license.as_deref(), Some("MIT OR Apache-2.0"));
        assert_eq!(deps[1].license.as_deref(), Some("MIT"));
        assert_eq!(deps[2].license.as_deref(), Some("MIT OR Apache-2.0"));
        assert_eq!(deps[3].license, None, "a failed lookup stays unknown");
        assert_eq!(deps[4].license, None, "no source, no guess");
        assert_eq!(deps[5].license.as_deref(), Some("MIT"));
        assert_eq!(summary.filled, 3);
        assert_eq!(summary.already_known, 1);
        assert_eq!(summary.skipped_no_source, 1);
        assert_eq!(summary.failed, 1);
        assert!(
            summary.notes.iter().any(|note| note.contains("404")),
            "{:?}",
            summary.notes
        );
        let requested = requested.lock().unwrap().clone();
        assert_eq!(
            requested
                .iter()
                .filter(|path| path.ends_with("/serde/1.0.200"))
                .count(),
            1,
            "{requested:?}"
        );
        assert_eq!(requested.len(), 3, "{requested:?}");
    }

    #[tokio::test]
    async fn an_oversized_registry_body_is_refused_whole() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let overrides = HashMap::from([(
            "crates.io".to_string(),
            format!("http://{}", listener.local_addr().unwrap()),
        )]);
        // One byte past the cap, so no single check short of reading to the
        // end tells the good bodies from this one.
        serve(listener, |_| ("200 OK", vec![b' '; MAX_BODY_BYTES + 1]));
        let mut deps = vec![dependency("crates.io", "serde", "1.0.200")];
        let summary = fetch_with_base_overrides(&mut deps, &local_client(), &overrides).await;
        assert_eq!(deps[0].license, None);
        assert_eq!(summary.failed, 1);
        assert!(
            summary.notes.iter().any(|note| note.contains("exceeds")),
            "{:?}",
            summary.notes
        );
    }
}
