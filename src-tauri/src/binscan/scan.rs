//! Orchestrating a binary scan across the available scanners.
//!
//! Decides which scanners run and in which runtime, executes them, and merges
//! the results. A failure in one scanner does not fail the scan: the two see
//! genuinely different things, so half an answer is worth far more than none.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use super::detect;
use super::grype;
use super::report::{merge_results, BinaryScanResult};
use super::run::{
    execute, explain_failure, report_path, resolve_target, BinaryScanRequest, ScratchReport,
    MAX_EXTERNAL_OUTPUT_BYTES,
};
use super::runtime::{prepare_docker, prepare_native, to_host_path, Runtime, DEFAULT_IMAGE};

/// Everything the orchestrator needs that lives in application state.
pub struct ScanContext {
    pub runtime: Runtime,
    /// Explicit cve-bin-tool path, if the user pinned one.
    pub cve_bin_tool_path: Option<String>,
    /// Explicit grype path, if the user pinned one.
    pub grype_path: Option<String>,
    pub nvd_api_key: Option<zeroize::Zeroizing<String>>,
    pub scratch_dir: PathBuf,
    /// Where slow-refresh advisory caches (e.g. the Exploit-DB index) live.
    pub cache_dir: PathBuf,
    pub use_cve_bin_tool: bool,
    pub use_grype: bool,
    /// oxAudit's own scanner. Unlike the other two it needs nothing installed,
    /// so it is the one that always has an answer.
    pub use_native: bool,
}

/// Which scanner produced an error, so the UI can say so precisely.
#[derive(Debug, Clone)]
pub struct ScannerFailure {
    pub scanner: String,
    pub message: String,
}

#[derive(Debug)]
pub struct ScanOutcome {
    pub result: BinaryScanResult,
    /// Scanners that failed. Empty on a fully successful scan.
    pub failures: Vec<ScannerFailure>,
    /// Things the user should know that are not failures — a rate-limit
    /// warning, a capped lookup, a source that did not answer. Kept distinct
    /// from failures so neither gets lost in the other.
    pub notes: Vec<String>,
}

/// Run the selected scanners and merge whatever they produced.
pub async fn run_scan(
    context: &ScanContext,
    request: &BinaryScanRequest,
    cancel: Arc<AtomicBool>,
    timeout: Duration,
    on_progress: Arc<dyn Fn(String) + Send + Sync>,
    cve: Option<&crate::cve::CveState>,
) -> Result<ScanOutcome, String> {
    let target = resolve_target(&request.path)?;

    let mut results: Vec<BinaryScanResult> = Vec::new();
    let mut failures: Vec<ScannerFailure> = Vec::new();
    let mut notes: Vec<String> = Vec::new();

    // Native first. It takes under a second and needs nothing installed, so
    // the user has an answer on screen before either subprocess has started.
    if context.use_native {
        on_progress("starting oxAudit native scanner".into());
        match run_native(
            &target,
            request.offline,
            &context.cache_dir,
            context.nvd_api_key.as_ref().map(|key| key.as_str()),
            cancel.clone(),
            on_progress.clone(),
            cve,
        )
        .await
        {
            Ok((result, mut native_notes)) => {
                notes.append(&mut native_notes);
                results.push(result);
            }
            Err(message) => {
                if message.contains("cancelled") {
                    return Err(message);
                }
                failures.push(ScannerFailure {
                    scanner: super::native::scan::NATIVE.to_string(),
                    message,
                });
            }
        }
    }

    if context.use_cve_bin_tool {
        on_progress("starting cve-bin-tool".into());
        match run_cve_bin_tool(
            context,
            request,
            &target,
            cancel.clone(),
            timeout,
            on_progress.clone(),
        )
        .await
        {
            Ok((result, mut scanner_notes)) => {
                notes.append(&mut scanner_notes);
                results.push(result);
            }
            Err(message) => {
                // A cancellation is the user's decision, not a scanner fault;
                // it stops everything rather than being collected.
                if message.contains("cancelled") {
                    return Err(message);
                }
                failures.push(ScannerFailure {
                    scanner: super::report::CVE_BIN_TOOL.to_string(),
                    message,
                });
            }
        }
    }

    if context.use_grype {
        on_progress("starting grype".into());
        if request.offline {
            notes.push("Offline grype scan uses its cached advisory database without network updates or age validation; advisory coverage may be incomplete or stale.".into());
        }
        match run_grype(
            context,
            request,
            &target,
            cancel.clone(),
            timeout,
            on_progress.clone(),
        )
        .await
        {
            Ok(result) => results.push(result),
            Err(message) => {
                if message.contains("cancelled") {
                    return Err(message);
                }
                failures.push(ScannerFailure {
                    scanner: super::report::GRYPE.to_string(),
                    message,
                });
            }
        }
    }

    if results.is_empty() {
        let detail = failures
            .iter()
            .map(|f| format!("{}: {}", f.scanner, f.message))
            .collect::<Vec<_>>()
            .join("\n\n");
        return Err(if detail.is_empty() {
            "no binary scanner is enabled".to_string()
        } else {
            detail
        });
    }

    Ok(ScanOutcome {
        result: merge_results(results),
        failures,
        notes,
    })
}

/// Detect components natively, then ask NVD and OSV about them.
///
/// Enrichment failing is a note rather than an error: the component inventory
/// is useful on its own, and losing it because an advisory feed was
/// unreachable would be the wrong trade.
async fn run_native(
    target: &Path,
    offline: bool,
    cache_dir: &Path,
    nvd_api_key: Option<&str>,
    cancel: Arc<AtomicBool>,
    on_progress: Arc<dyn Fn(String) + Send + Sync>,
    cve: Option<&crate::cve::CveState>,
) -> Result<(BinaryScanResult, Vec<String>), String> {
    use super::native::{enrich, scan as native};

    let scanned = native::scan(target, cancel.clone(), on_progress.clone())?;
    let mut result = scanned.result;
    let mut notes = scanned.notes;

    // What was not examined, and what no advisory source can be asked about,
    // come first and in every mode: an inventory that could not be evaluated
    // must never read as an inventory without vulnerabilities.
    if !scanned.coverage.is_complete() {
        notes.extend(scanned.coverage.reasons());
    }
    notes.extend(native::advisory_coverage_notes(&scanned.advisory));
    let has_components = !result.components.is_empty();

    if offline {
        if has_components {
            notes.push("Offline native binary scan skips online advisory and exploitation lookups; no local advisory database is configured, so components are inventory evidence and absence of vulnerabilities does not establish a clean result.".into());
        }
        return Ok((result, notes));
    }

    let Some(cve) = cve else {
        if has_components {
            notes.push(
                "CVE lookup was skipped because no CVE client is available; components are \
listed without vulnerabilities."
                    .to_string(),
            );
        }
        return Ok((result, notes));
    };

    if !scanned.queries.is_empty() {
        let enriched = enrich::enrich(
            cve,
            cache_dir,
            nvd_api_key,
            &scanned.queries,
            cancel.clone(),
            on_progress.clone(),
        )
        .await;
        // apply() re-tallies the summary, so a de-duplicated CVE is never
        // counted twice and the headline can never drift from the list.
        enrich::apply(&mut result, enriched.found);
        notes.extend(enriched.notes);
        if enriched.incomplete {
            notes.push(
                "Advisory lookups were incomplete: at least one component was not fully \
evaluated, so the absence of a vulnerability for it is not a clean result."
                    .to_string(),
            );
        }
    }

    Ok((result, notes))
}

async fn run_cve_bin_tool(
    context: &ScanContext,
    request: &BinaryScanRequest,
    target: &Path,
    cancel: Arc<AtomicBool>,
    timeout: Duration,
    on_progress: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<(BinaryScanResult, Vec<String>), String> {
    let host_report = report_path(&context.scratch_dir)?;
    let _scratch = ScratchReport(host_report.clone());

    let prepared = match context.runtime {
        Runtime::Docker => prepare_docker(
            "docker",
            DEFAULT_IMAGE,
            target,
            &host_report,
            request,
            context.nvd_api_key.as_ref().map(|key| key.as_str()),
        )?,
        Runtime::Native => {
            let invocation = detect::resolve(context.cve_bin_tool_path.as_deref())?;
            prepare_native(
                &invocation,
                target,
                &host_report,
                request,
                context.nvd_api_key.as_ref().map(|key| key.as_str()),
            )
        }
        Runtime::Auto => match detect::resolve(context.cve_bin_tool_path.as_deref()) {
            Ok(invocation) => prepare_native(
                &invocation,
                target,
                &host_report,
                request,
                context.nvd_api_key.as_ref().map(|key| key.as_str()),
            ),
            // No native install: fall back to the container, which is also the
            // runtime carrying the upstream NVD bootstrap fix.
            Err(_) => prepare_docker(
                "docker",
                DEFAULT_IMAGE,
                target,
                &host_report,
                request,
                context.nvd_api_key.as_ref().map(|key| key.as_str()),
            )?,
        },
    };

    let outcome = execute(&prepared, cancel, timeout, on_progress).await?;
    let mut notes = Vec::new();

    // The exit code carries a finding count, so only the report decides.
    let raw = match read_report_limited(&host_report, MAX_EXTERNAL_OUTPUT_BYTES)? {
        Some(raw) => {
            if let Some(cut_off) = outcome.cut_off.describe(super::report::CVE_BIN_TOOL) {
                notes.push(format!(
                    "{cut_off}; the report file itself was read in full"
                ));
            }
            raw
        }
        None => {
            let mut failure = explain_failure(&outcome.stderr_tail, &outcome.status);
            if let Some(cut_off) = outcome.cut_off.describe(super::report::CVE_BIN_TOOL) {
                failure.push('\n');
                failure.push_str(&cut_off);
            }
            return Err(failure);
        }
    };

    let mut result =
        super::report::parse_json2(&raw, &target.to_string_lossy(), outcome.duration_ms)?;

    // Paths a container reported name locations inside the mount, which the
    // user cannot open; map them back to the host.
    if prepared.path_rewrite.is_some() {
        for component in &mut result.components {
            for path in &mut component.paths {
                *path = to_host_path(&prepared.path_rewrite, path);
            }
        }
    }

    Ok((result, notes))
}

fn read_report_limited(path: &Path, max_bytes: usize) -> Result<Option<String>, String> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot inspect scanner report: {error}")),
    };
    if metadata.len() > max_bytes as u64 {
        return Err(format!(
            "scanner report exceeds the safety limit of {max_bytes} bytes"
        ));
    }
    let file = std::fs::File::open(path)
        .map_err(|error| format!("cannot open scanner report: {error}"))?;
    let mut raw = String::new();
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_string(&mut raw)
        .map_err(|error| format!("cannot read scanner report: {error}"))?;
    if raw.len() > max_bytes {
        return Err(format!(
            "scanner report exceeds the safety limit of {max_bytes} bytes"
        ));
    }
    Ok((!raw.trim().is_empty()).then_some(raw))
}

async fn run_grype(
    context: &ScanContext,
    request: &BinaryScanRequest,
    target: &Path,
    cancel: Arc<AtomicBool>,
    timeout: Duration,
    on_progress: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<BinaryScanResult, String> {
    let program = context
        .grype_path
        .as_deref()
        .map(str::trim)
        .filter(|path| !path.is_empty())
        .unwrap_or("grype")
        .to_string();

    let prepared = super::runtime::PreparedCommand {
        program,
        args: grype::build_args(target),
        environment: if request.offline {
            // Grype's documented configuration overrides also take precedence
            // over a user's configured refresh and Maven network lookup policy.
            [
                "GRYPE_DB_AUTO_UPDATE",
                "GRYPE_CHECK_FOR_APP_UPDATE",
                "GRYPE_DB_REQUIRE_UPDATE_CHECK",
                "GRYPE_DB_VALIDATE_AGE",
                "GRYPE_EXTERNAL_SOURCES_ENABLE",
            ]
            .into_iter()
            .map(|name| (name.to_string(), zeroize::Zeroizing::new("false".into())))
            .collect()
        } else {
            Vec::new()
        },
        path_rewrite: None,
    };

    let outcome = execute(&prepared, cancel, timeout, on_progress).await?;
    // grype's exit status means what it says, unlike cve-bin-tool's (a finding
    // count), and a report whose pipe never closed was not read to the end.
    // Either way the scan is incomplete, which is never an empty success.
    if !outcome.success {
        return Err(outcome.failure("grype failed"));
    }
    if outcome.cut_off.stdout {
        return Err(format!(
            "grype's report is incomplete: {}",
            outcome.cut_off.describe("grype").unwrap_or_default()
        ));
    }
    if outcome.stdout.trim().is_empty() {
        return Err(outcome.failure("grype produced no report"));
    }

    grype::parse_report(
        &outcome.stdout,
        &target.to_string_lossy(),
        outcome.duration_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    fn native_context(directory: &Path) -> ScanContext {
        ScanContext {
            runtime: Runtime::Native,
            cve_bin_tool_path: None,
            grype_path: None,
            nvd_api_key: None,
            scratch_dir: directory.join("scratch"),
            cache_dir: directory.join("cache"),
            use_cve_bin_tool: false,
            use_grype: false,
            use_native: true,
        }
    }

    #[tokio::test]
    async fn offline_native_orchestration_retains_inventory_without_contacting_available_clients() {
        use std::io::Write;
        use tokio::io::AsyncWriteExt;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let mut jar =
            zip::ZipWriter::new(std::fs::File::create(target.join("library.jar")).unwrap());
        jar.start_file(
            "META-INF/maven/org.example/library/pom.properties",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        jar.write_all(b"groupId=org.example\nartifactId=library\nversion=1.2.3\n")
            .unwrap();
        jar.finish().unwrap();
        let mut binary = vec![0_u8; 64];
        binary.extend_from_slice(b"libcurl/8.7.1\0");
        std::fs::write(target.join("libcurl.so"), binary).unwrap();

        // Trap this client's attempted HTTPS connections locally. No process
        // environment changes or real advisory service requests are involved.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let network_calls = Arc::new(AtomicUsize::new(0));
        let calls = network_calls.clone();
        let trap = tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                calls.fetch_add(1, Ordering::SeqCst);
                let _ = socket.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            }
        });
        let http = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://{address}")).unwrap())
            .timeout(Duration::from_secs(1))
            .build()
            .unwrap();
        let cve = crate::cve::CveState::new(http);
        let context = native_context(directory.path());
        let progress = Arc::new(Mutex::new(Vec::<String>::new()));
        let captured = progress.clone();
        let on_progress: Arc<dyn Fn(String) + Send + Sync> =
            Arc::new(move |line| captured.lock().unwrap().push(line));
        let mut request = BinaryScanRequest {
            path: target.to_string_lossy().into_owned(),
            offline: true,
            ..Default::default()
        };
        let outcome = run_scan(
            &context,
            &request,
            Arc::new(AtomicBool::new(false)),
            Duration::from_secs(5),
            on_progress.clone(),
            Some(&cve),
        )
        .await
        .unwrap();
        assert_eq!(outcome.result.summary.components, 2);
        assert!(outcome
            .result
            .components
            .iter()
            .any(|component| component.product == "org.example:library"
                && component.version == "1.2.3"));
        assert!(outcome
            .result
            .components
            .iter()
            .any(|component| component.product == "libcurl" && component.version == "8.7.1"));
        assert_eq!(
            network_calls.load(Ordering::SeqCst),
            0,
            "offline must not reach OSV, NVD, or exploitation feeds"
        );
        assert!(!progress
            .lock()
            .unwrap()
            .iter()
            .any(|line| line.starts_with("OSV ") || line.starts_with("NVD ")));
        assert!(outcome.notes.iter().any(|note| note.contains("Offline")
            && note.contains("advisory")
            && note.contains("clean")));

        // Prove the trap and fixture exercise enrichment when online.
        request.offline = false;
        let online = run_scan(
            &context,
            &request,
            Arc::new(AtomicBool::new(false)),
            Duration::from_secs(5),
            on_progress,
            Some(&cve),
        )
        .await
        .unwrap();
        assert_eq!(online.result.summary.components, 2);
        assert!(network_calls.load(Ordering::SeqCst) >= 2);
        let lines = progress.lock().unwrap();
        assert!(lines.iter().any(|line| line.starts_with("OSV ")));
        assert!(lines.iter().any(|line| line.starts_with("NVD ")));
        trap.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn offline_grype_orchestration_disables_refresh_and_retains_cached_advisories() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let target = directory.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let scanner = directory.path().join("grype-fixture");
        std::fs::write(&scanner, r#"#!/bin/sh
for value in "$GRYPE_DB_AUTO_UPDATE" "$GRYPE_CHECK_FOR_APP_UPDATE" "$GRYPE_DB_REQUIRE_UPDATE_CHECK" "$GRYPE_DB_VALIDATE_AGE" "$GRYPE_EXTERNAL_SOURCES_ENABLE"; do
  if [ "$value" != false ]; then echo 'offline network/age policy missing' >&2; exit 1; fi
done
printf '%s\n' '{"matches":[{"vulnerability":{"id":"CVE-2099-0001","severity":"High"},"artifact":{"name":"cached-library","version":"1.0","locations":[{"path":"/library"}]}}],"descriptor":{"db":{"built":"2026-01-01T00:00:00Z"}}}'
"#).unwrap();
        std::fs::set_permissions(&scanner, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut context = native_context(directory.path());
        context.use_native = false;
        context.use_grype = true;
        context.grype_path = Some(scanner.to_string_lossy().into_owned());
        let request = BinaryScanRequest {
            path: target.to_string_lossy().into_owned(),
            offline: true,
            update: Some("now".into()),
            ..Default::default()
        };
        let outcome = run_scan(
            &context,
            &request,
            Arc::new(AtomicBool::new(false)),
            Duration::from_secs(5),
            Arc::new(|_| {}),
            None,
        )
        .await
        .unwrap();
        assert!(outcome.failures.is_empty());
        assert_eq!(outcome.result.summary.components, 1);
        assert_eq!(outcome.result.summary.high, 1);
        assert_eq!(
            outcome.result.components[0].vulnerabilities[0].cve_id,
            "CVE-2099-0001"
        );
        assert_eq!(
            outcome.result.database_last_updated.as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert!(outcome
            .notes
            .iter()
            .any(|note| note.contains("grype") && note.contains("cached") && note.contains("age")));
    }

    /// A scan whose only external scanner is `script`, standing in for the
    /// tool named in `tool`.
    #[cfg(unix)]
    fn scripted_tool(
        directory: &Path,
        tool: &str,
        script: &str,
    ) -> (ScanContext, BinaryScanRequest) {
        use std::os::unix::fs::PermissionsExt;

        let target = directory.join("target");
        std::fs::create_dir(&target).unwrap();
        let program = directory.join("tool-fixture");
        std::fs::write(&program, script).unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut context = native_context(directory);
        context.use_native = false;
        match tool {
            "grype" => {
                context.use_grype = true;
                context.grype_path = Some(program.to_string_lossy().into_owned());
            }
            "cve-bin-tool" => {
                context.use_cve_bin_tool = true;
                context.cve_bin_tool_path = Some(program.to_string_lossy().into_owned());
            }
            other => panic!("no fixture for {other}"),
        }
        let request = BinaryScanRequest {
            path: target.to_string_lossy().into_owned(),
            ..Default::default()
        };
        (context, request)
    }

    /// Runs a scripted scan to completion, however long a broken drain takes.
    #[cfg(unix)]
    async fn run_scripted_tool(
        context: &ScanContext,
        request: &BinaryScanRequest,
    ) -> Result<ScanOutcome, String> {
        tokio::time::timeout(
            Duration::from_secs(30),
            run_scan(
                context,
                request,
                Arc::new(AtomicBool::new(false)),
                Duration::from_secs(20),
                Arc::new(|_| {}),
                None,
            ),
        )
        .await
        .expect("the scan must end without waiting for a process the scanner left behind")
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_grype_that_fails_after_printing_a_report_is_a_failure_not_a_clean_scan() {
        let directory = tempfile::tempdir().unwrap();
        let (context, request) = scripted_tool(
            directory.path(),
            "grype",
            "#!/bin/sh\nprintf '%s\\n' '{\"matches\":[],\"descriptor\":{\"db\":{\"built\":\"2026-01-01T00:00:00Z\"}}}'\necho 'err: vulnerability database is corrupt' >&2\nexit 1\n",
        );

        let error = run_scripted_tool(&context, &request)
            .await
            .expect_err("a failed grype run must not be reported as a scan with nothing to find");

        assert!(error.contains("grype"), "{error}");
        assert!(error.contains("exit status: 1"), "{error}");
        assert!(error.contains("database is corrupt"), "{error}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_grype_report_cut_off_by_an_inherited_pipe_is_a_failure_not_a_clean_scan() {
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("grandchild.pid");
        let (context, request) = scripted_tool(
            directory.path(),
            "grype",
            &format!(
                "#!/bin/sh\nsleep 60 &\necho $! > \"{}\"\nprintf '%s\\n' '{{\"matches\":[],\"descriptor\":{{\"db\":{{\"built\":\"2026-01-01T00:00:00Z\"}}}}}}}}'\n",
                pid_file.display()
            ),
        );

        let error = run_scripted_tool(&context, &request)
            .await
            .expect_err("a report whose pipe never closed was not read to the end");
        if let Ok(pid) = std::fs::read_to_string(&pid_file) {
            let _ = std::process::Command::new("kill").arg(pid.trim()).status();
        }

        assert!(error.contains("grype's report is incomplete"), "{error}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_cve_bin_tool_run_that_leaves_its_pipes_open_is_scanned_and_says_so() {
        // The report is a file here, so it is complete however the pipes end;
        // the cut-off is a note, not a failure.
        let directory = tempfile::tempdir().unwrap();
        let pid_file = directory.path().join("grandchild.pid");
        let (context, request) = scripted_tool(
            directory.path(),
            "cve-bin-tool",
            &format!(
                "#!/bin/sh\nif [ \"$1\" = --version ]; then echo 3.4; exit 0; fi\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = --output-file ]; then shift; printf '%s' '{{\"metadata\":{{}},\"database_info\":{{\"last_updated\":\"2026-08-19 22:14:03\"}},\"vulnerabilities\":{{\"summary\":{{}},\"report\":[]}}}}' > \"$1\"; fi\n  shift\ndone\nsleep 60 &\necho $! > \"{}\"\nexit 0\n",
                pid_file.display()
            ),
        );

        let outcome = run_scripted_tool(&context, &request).await.unwrap();
        if let Ok(pid) = std::fs::read_to_string(&pid_file) {
            let _ = std::process::Command::new("kill").arg(pid.trim()).status();
        }

        assert!(outcome.failures.is_empty(), "{:?}", outcome.failures);
        assert_eq!(
            outcome.result.database_last_updated.as_deref(),
            Some("2026-08-19 22:14:03")
        );
        assert!(
            outcome
                .notes
                .iter()
                .any(|note| note.contains("cve-bin-tool")
                    && note.contains("incomplete")
                    && note.contains("read in full")),
            "{:?}",
            outcome.notes
        );
    }

    #[test]
    fn oversized_on_disk_reports_are_rejected_before_parsing() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("report.json");
        std::fs::write(&path, "123456789").expect("fixture");

        let error = read_report_limited(&path, 8).expect_err("oversized report");

        assert!(error.contains("8 bytes"), "{error}");
    }
}
