//! Running cve-bin-tool as a child process.
//!
//! Two properties matter more than anything else here:
//!
//! * **No shell, ever.** Arguments are passed to the program directly. The
//!   target is canonicalized to an absolute path first, which also removes any
//!   chance of a filename like `-rf` being read as a flag.
//! * **A non-zero exit is not a failure.** cve-bin-tool uses its exit code to
//!   report how many files had CVEs, so success is decided by whether it wrote
//!   a report we can parse — not by the status code.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::process::Command;

use super::runtime::PreparedCommand;

/// Severity floor accepted by `--severity`.
const SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];
/// Refresh policies accepted by `--update`.
const UPDATE_POLICIES: [&str; 4] = ["now", "daily", "never", "latest"];
pub const MAX_EXTERNAL_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

async fn collect_stdout_limited<R>(mut reader: R, max_bytes: usize) -> Result<String, String>
where
    R: AsyncRead + Unpin,
{
    let mut collected = Vec::with_capacity(max_bytes.min(64 * 1024));
    let mut buffer = [0_u8; 8192];
    let mut overflow = false;
    loop {
        let read = reader
            .read(&mut buffer)
            .await
            .map_err(|error| format!("cannot read scanner stdout: {error}"))?;
        if read == 0 {
            break;
        }
        let remaining = max_bytes.saturating_sub(collected.len());
        collected.extend_from_slice(&buffer[..read.min(remaining)]);
        overflow |= read > remaining;
    }
    if overflow {
        return Err(format!(
            "scanner stdout exceeds the safety limit of {max_bytes} bytes"
        ));
    }
    Ok(String::from_utf8_lossy(&collected).into_owned())
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase")]
pub struct BinaryScanRequest {
    pub path: String,
    /// Minimum severity to report; `None` means cve-bin-tool's own default.
    #[serde(default)]
    pub severity: Option<String>,
    /// Use only the local CVE database, making no network calls.
    #[serde(default)]
    pub offline: bool,
    /// How aggressively to refresh the CVE database.
    #[serde(default)]
    pub update: Option<String>,
    /// Optional bounded object-symbol and relocation call analysis.
    #[serde(default)]
    pub deep_analysis: bool,
}

/// Build the argument list.
///
/// Kept separate from spawning so the exact command line is testable: this is
/// the one place where a caller-supplied value becomes part of an invocation.
pub fn build_args(target: &Path, output_file: &Path, request: &BinaryScanRequest) -> Vec<String> {
    let mut args: Vec<String> = vec![
        target.to_string_lossy().into_owned(),
        "--format".into(),
        "json2".into(),
        "--output-file".into(),
        output_file.to_string_lossy().into_owned(),
    ];

    // Anything not on the known lists is dropped rather than forwarded: these
    // reach a subprocess, so an unrecognized value is a bug or an attack, never
    // something to pass along hopefully.
    if let Some(severity) = request
        .severity
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .filter(|value| SEVERITIES.contains(&value.as_str()))
    {
        args.push("--severity".into());
        args.push(severity);
    }

    if request.offline {
        args.push("--offline".into());
    } else if let Some(update) = request
        .update
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .filter(|value| UPDATE_POLICIES.contains(&value.as_str()))
    {
        args.push("--update".into());
        args.push(update);
    }

    args
}

/// Why a run produced no report, phrased so the user can act on it.
///
/// These are not hypothetical. A partially-failed first bootstrap leaves a
/// ~1 GB cache that cve-bin-tool's `daily` policy then treats as fresh, so
/// every later run fails instantly with "No data in CVE Database" and never
/// self-heals. Without naming that case the app looks broken with no way out.
pub fn explain_failure(stderr_tail: &str, exit_status: &str) -> String {
    let haystack = stderr_tail.to_ascii_lowercase();

    if haystack.contains("cvedatamissing") || haystack.contains("no data in cve database") {
        return "cve-bin-tool's local CVE database is empty. A previous download was interrupted, and its default daily refresh now considers the stale cache current, so it will not retry on its own. Use \"Refresh CVE database\" to force a full update."
            .to_string();
    }

    if haystack.contains("no such file or directory: 'gsutil'")
        || haystack.contains("filenotfounderror") && haystack.contains("gsutil")
    {
        return "cve-bin-tool needs `gsutil` to download its CVE database mirror, and it is not installed. Install it into the same environment (`pip install gsutil`), or point Settings at an installation that has it."
            .to_string();
    }

    if haystack.contains("modulenotfounderror") || haystack.contains("importerror") {
        return format!(
            "cve-bin-tool is missing a Python dependency. Reinstall it, or point Settings \
at a complete installation.\n{stderr_tail}"
        );
    }

    if stderr_tail.trim().is_empty() {
        format!("cve-bin-tool wrote no report (exit {exit_status})")
    } else {
        format!("cve-bin-tool wrote no report (exit {exit_status}):\n{stderr_tail}")
    }
}

/// Resolve the scan target to an existing absolute path.
pub fn resolve_target(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("choose a file or folder to scan".into());
    }
    let path = Path::new(trimmed);
    if !path.exists() {
        return Err(format!("path does not exist: {trimmed}"));
    }
    std::fs::canonicalize(path).map_err(|e| format!("cannot resolve {trimmed}: {e}"))
}

/// Output streams still open after the scanner itself was gone.
///
/// A scanner's pipes close only once every process holding them has exited,
/// and a helper it spawned inherits both. A stream cut off here is
/// incomplete: what was read was not everything that was written.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CutOff {
    pub stdout: bool,
    pub stderr: bool,
}

impl CutOff {
    /// The sentence a caller shows the user; `None` when nothing was cut off.
    pub fn describe(&self, program: &str) -> Option<String> {
        let streams = match (self.stdout, self.stderr) {
            (false, false) => return None,
            (true, false) => "stdout was",
            (false, true) => "stderr was",
            (true, true) => "stdout and stderr were",
        };
        Some(format!(
            "{program} exited, but its {streams} still open {} seconds later — a process it started is holding the pipe — so that output is incomplete",
            DRAIN_TIMEOUT.as_secs()
        ))
    }
}

/// Outcome of one scanner process.
#[derive(Debug)]
pub struct CommandOutcome {
    /// Whether the scanner exited successfully. Meaningful for grype, whose
    /// exit status reports failure; cve-bin-tool's is a finding count.
    pub success: bool,
    pub status: String,
    /// Last stderr lines, the only explanation when no report is produced.
    pub stderr_tail: String,
    /// Captured stdout, for scanners that report there rather than to a file.
    /// Empty when `cut_off.stdout` is set: an incomplete stream is not a
    /// report.
    pub stdout: String,
    pub duration_ms: u64,
    pub cut_off: CutOff,
}

impl CommandOutcome {
    /// `what`, with the exit status and the scanner's last words.
    pub fn failure(&self, what: &str) -> String {
        if self.stderr_tail.trim().is_empty() {
            format!("{what} ({})", self.status)
        } else {
            format!("{what} ({}):\n{}", self.status, self.stderr_tail)
        }
    }
}

/// How long the pipe readers get to reach end-of-file once the scanner can no
/// longer write to them.
///
/// They normally finish at once. A helper the scanner spawned inherits the
/// pipes, though, and one that outlives it would otherwise hold the scan open
/// for as long as it runs.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Resolves once the scan is cancelled.
async fn cancelled(cancel: &AtomicBool) {
    while !cancel.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// What became of a pipe reader once the scanner was gone.
enum Drained<T> {
    /// It reached end-of-file.
    Complete(T),
    /// The deadline passed with the pipe still open.
    CutOff,
}

/// Waits for a reader to finish — for no longer than `deadline`, and only
/// while the scan is still wanted — and never leaves it running: one that is
/// given up on is aborted. A stream cut off like this is incomplete, so its
/// partial contents are not returned.
async fn drain<T>(
    reader: &mut Option<tokio::task::JoinHandle<T>>,
    stream: &str,
    deadline: tokio::time::Instant,
    cancel: &AtomicBool,
    unpiped: T,
) -> Result<Drained<T>, String> {
    enum Stopped {
        Cancelled,
        Expired,
    }

    // Both pipes are always captured; the option only exists for `take`.
    let Some(task) = reader.as_mut() else {
        return Ok(Drained::Complete(unpiped));
    };
    let joined: Result<Result<T, tokio::task::JoinError>, Stopped> = tokio::select! {
        biased;
        _ = cancelled(cancel) => Err(Stopped::Cancelled),
        joined = tokio::time::timeout_at(deadline, &mut *task) => match joined {
            Ok(joined) => Ok(joined),
            Err(_) => Err(Stopped::Expired),
        },
    };
    if joined.is_err() {
        task.abort();
        let _ = (&mut *task).await;
    }
    *reader = None;
    match joined {
        Ok(joined) => joined
            .map(Drained::Complete)
            .map_err(|error| format!("scanner {stream} reader failed: {error}")),
        Err(Stopped::Cancelled) => Err("scan cancelled".into()),
        Err(Stopped::Expired) => Ok(Drained::CutOff),
    }
}

/// Stops a reader at once, on a path that has no further use for its output.
fn abandon<T>(reader: &mut Option<tokio::task::JoinHandle<T>>) {
    if let Some(task) = reader {
        task.abort();
    }
    *reader = None;
}

/// Drains both readers under the bound, keeping whatever is already in the
/// pipes: for a path that has already decided to fail.
async fn settle(
    stderr_task: &mut Option<tokio::task::JoinHandle<()>>,
    stdout_task: &mut Option<tokio::task::JoinHandle<Result<String, String>>>,
    cancel: &AtomicBool,
) {
    let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
    let _ = tokio::join!(
        drain(stderr_task, "stderr", deadline, cancel, ()),
        drain(stdout_task, "stdout", deadline, cancel, Ok(String::new()))
    );
}

/// Spawn a prepared scanner command and wait for it, streaming its stderr.
///
/// `on_progress` receives the tool's own output as it runs. On a first
/// cve-bin-tool run that is the only sign of life while the CVE database
/// downloads, which takes hours without an NVD API key.
pub async fn execute(
    prepared: &PreparedCommand,
    cancel: Arc<AtomicBool>,
    timeout: Duration,
    on_progress: Arc<dyn Fn(String) + Send + Sync>,
) -> Result<CommandOutcome, String> {
    let started = Instant::now();

    let mut command = Command::new(&prepared.program);
    command
        .args(&prepared.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (name, value) in &prepared.environment {
        command.env(name, value.as_str());
    }
    let mut child = command
        .spawn()
        .map_err(|e| format!("could not start {}: {e}", prepared.program))?;

    let tail = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let mut stderr_task = if let Some(stderr) = child.stderr.take() {
        let tail = tail.clone();
        let on_progress = on_progress.clone();
        Some(tokio::spawn(async move {
            let mut lines = BufReader::new(stderr).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let trimmed = line.trim().to_string();
                if trimmed.is_empty() {
                    continue;
                }
                {
                    let mut tail = tail.lock().unwrap();
                    tail.push(trimmed.clone());
                    if tail.len() > 40 {
                        tail.remove(0);
                    }
                }
                on_progress(trimmed);
            }
        }))
    } else {
        None
    };

    // grype writes its report to stdout, so it must be drained too — a full
    // pipe would otherwise block the child forever.
    let mut stdout_task = child
        .stdout
        .take()
        .map(|stdout| tokio::spawn(collect_stdout_limited(stdout, MAX_EXTERNAL_OUTPUT_BYTES)));

    let status = loop {
        if cancel.load(Ordering::Relaxed) {
            let _ = child.kill().await;
            // Nothing further is done with the output, and a pipe a grandchild
            // inherited would never close: the readers are stopped, not joined.
            abandon(&mut stderr_task);
            abandon(&mut stdout_task);
            return Err("scan cancelled".into());
        }
        if started.elapsed() > timeout {
            let _ = child.kill().await;
            // Keep what is already in the pipes for the message, under the
            // same bound as after a normal exit.
            settle(&mut stderr_task, &mut stdout_task, &cancel).await;
            let stderr_tail = tail.lock().unwrap().join("\n");
            let message = format!(
                "{} did not finish within {} seconds",
                prepared.program,
                timeout.as_secs()
            );
            return Err(if stderr_tail.trim().is_empty() {
                message
            } else {
                format!("{message}:\n{stderr_tail}")
            });
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => tokio::time::sleep(Duration::from_millis(200)).await,
            Err(e) => {
                let _ = child.kill().await;
                settle(&mut stderr_task, &mut stdout_task, &cancel).await;
                return Err(format!("{} could not be monitored: {e}", prepared.program));
            }
        }
    };

    // The scanner has exited, but its pipes are open for as long as any
    // process holds them, and a helper it spawned may outlive it indefinitely.
    // So the readers are joined under a bound, and a stream given up on is
    // reported as the incomplete output it is.
    let deadline = tokio::time::Instant::now() + DRAIN_TIMEOUT;
    let (stderr, stdout) = tokio::join!(
        drain(&mut stderr_task, "stderr", deadline, &cancel, ()),
        drain(
            &mut stdout_task,
            "stdout",
            deadline,
            &cancel,
            Ok(String::new())
        )
    );
    let (stderr, stdout) = stderr.and_then(|stderr| stdout.map(|stdout| (stderr, stdout)))?;
    let cut_off = CutOff {
        stderr: matches!(stderr, Drained::CutOff),
        stdout: matches!(stdout, Drained::CutOff),
    };
    // Stderr is diagnostics and is kept as far as it went. A report cut off
    // mid-stream is not a report.
    let stderr_tail = tail.lock().unwrap().join("\n");
    let stdout = match stdout {
        Drained::Complete(stdout) => stdout?,
        Drained::CutOff => String::new(),
    };

    Ok(CommandOutcome {
        success: status.success(),
        status: status.to_string(),
        stderr_tail,
        stdout,
        duration_ms: started.elapsed().as_millis() as u64,
        cut_off,
    })
}

/// Removes the report file when the scan leaves scope, on every path.
pub struct ScratchReport(pub PathBuf);

impl Drop for ScratchReport {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Allocate a report path inside `scratch_dir`.
pub fn report_path(scratch_dir: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(scratch_dir)
        .map_err(|e| format!("cannot prepare a scratch directory: {e}"))?;
    Ok(scratch_dir.join(format!("cve-bin-tool-{}.json", uuid::Uuid::new_v4())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &str) -> BinaryScanRequest {
        BinaryScanRequest {
            path: path.into(),
            ..Default::default()
        }
    }

    #[test]
    fn the_base_invocation_asks_for_a_json2_report_at_our_chosen_path() {
        let args = build_args(
            Path::new("/fw/image.bin"),
            Path::new("/tmp/out.json"),
            &request("/fw/image.bin"),
        );
        assert_eq!(
            args,
            vec![
                "/fw/image.bin",
                "--format",
                "json2",
                "--output-file",
                "/tmp/out.json"
            ]
        );
    }

    #[test]
    fn an_unrecognized_severity_is_dropped_rather_than_forwarded() {
        // These values become subprocess arguments; anything off the known list
        // is a bug or an attack, so it is never passed along.
        let mut req = request("/fw");
        req.severity = Some("; rm -rf /".into());
        let args = build_args(Path::new("/fw"), Path::new("/tmp/o.json"), &req);
        assert!(!args.iter().any(|a| a.contains("rm -rf")));
        assert!(!args.iter().any(|a| a == "--severity"));

        req.severity = Some("HIGH".into());
        let args = build_args(Path::new("/fw"), Path::new("/tmp/o.json"), &req);
        assert!(args.windows(2).any(|w| w == ["--severity", "high"]));
    }

    #[test]
    fn an_unrecognized_update_policy_is_dropped() {
        let mut req = request("/fw");
        req.update = Some("--nvd-api-key=leak".into());
        let args = build_args(Path::new("/fw"), Path::new("/tmp/o.json"), &req);
        assert!(!args.iter().any(|a| a == "--update"));
        assert!(!args.iter().any(|a| a.contains("leak")));
    }

    #[test]
    fn an_offline_scan_neither_updates_nor_carries_the_api_key() {
        // Offline makes no requests, so sending the key would only widen its
        // exposure for nothing.
        let mut req = request("/fw");
        req.offline = true;
        req.update = Some("now".into());
        let args = build_args(Path::new("/fw"), Path::new("/tmp/o.json"), &req);

        assert!(args.iter().any(|a| a == "--offline"));
        assert!(!args.iter().any(|a| a == "--update"));
        assert!(
            !args.iter().any(|a| a.contains("secret-key")),
            "the NVD key must not reach an offline invocation"
        );
    }

    #[test]
    fn a_missing_or_empty_target_is_refused_before_anything_is_spawned() {
        assert!(resolve_target("").unwrap_err().contains("choose a file"));
        assert!(resolve_target("   ").unwrap_err().contains("choose a file"));
        assert!(resolve_target("/definitely/not/here")
            .unwrap_err()
            .contains("does not exist"));
    }

    #[test]
    fn the_target_is_canonicalized_so_it_can_never_look_like_a_flag() {
        let dir = std::env::temp_dir();
        let resolved = resolve_target(dir.to_str().unwrap()).unwrap();
        assert!(resolved.is_absolute());
        assert!(!resolved.to_string_lossy().starts_with('-'));
    }

    #[test]
    fn a_relative_target_becomes_absolute_in_the_argument_list() {
        let resolved = resolve_target(".").unwrap();
        let args = build_args(&resolved, Path::new("/tmp/o.json"), &request("."));
        assert!(Path::new(&args[0]).is_absolute());
    }

    #[test]
    fn an_empty_database_names_the_trap_rather_than_dumping_a_traceback() {
        // Hit three times while integrating: a half-finished bootstrap leaves a
        // cache the daily policy calls fresh, so the tool never retries.
        let tail = "ERROR cve_bin_tool - CVEDataMissing: No data in CVE Database\n                    CVEDataMissing: No data in CVE Database";
        let message = explain_failure(tail, "exit status: 1");

        assert!(message.contains("Refresh CVE database"), "got: {message}");
        assert!(!message.contains("Traceback"));
    }

    #[test]
    fn a_missing_gsutil_is_named_with_the_fix() {
        let tail = "FileNotFoundError: [Errno 2] No such file or directory: 'gsutil'";
        let message = explain_failure(tail, "exit status: 21");

        assert!(message.contains("gsutil"), "got: {message}");
        assert!(message.contains("pip install gsutil"), "got: {message}");
    }

    #[test]
    fn an_unrecognized_failure_still_surfaces_the_tool_output() {
        let message = explain_failure("segmentation fault in checker", "exit status: 139");
        assert!(message.contains("segmentation fault in checker"));
        assert!(message.contains("139"));
    }

    #[test]
    fn a_silent_failure_at_least_reports_the_exit_status() {
        let message = explain_failure("   ", "exit status: 2");
        assert!(message.contains("exit status: 2"));
    }

    #[tokio::test]
    async fn stdout_collection_drains_but_rejects_output_over_its_budget() {
        use tokio::io::AsyncWriteExt;

        let (mut writer, reader) = tokio::io::duplex(64);
        let write = tokio::spawn(async move {
            writer.write_all(b"123456789").await.expect("write");
        });

        let error = collect_stdout_limited(reader, 8)
            .await
            .expect_err("stdout overflow");

        assert!(error.contains("8 bytes"), "{error}");
        write.await.expect("writer task");
    }

    /// A scanner that writes `report` to stdout, exits successfully, and
    /// leaves behind a grandchild that holds both pipes for a minute.
    #[cfg(unix)]
    fn leaky_scanner(report: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        let program = directory.path().join("scanner");
        let pid_file = directory.path().join("grandchild.pid");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nsleep 60 &\necho $! > \"{}\"\nprintf '%s\\n' '{}'\n",
                pid_file.display(),
                report
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
        (directory, program, pid_file)
    }

    /// Ends the grandchild a leaky scanner left behind.
    #[cfg(unix)]
    fn stop_grandchild(pid_file: &Path) {
        if let Ok(pid) = std::fs::read_to_string(pid_file) {
            let _ = std::process::Command::new("kill").arg(pid.trim()).status();
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_grandchild_holding_the_pipes_cannot_keep_a_finished_scan_open() {
        let (_directory, program, pid_file) = leaky_scanner(r#"{"matches":[]}"#);
        let prepared = PreparedCommand {
            program: program.to_string_lossy().into_owned(),
            args: Vec::new(),
            environment: Vec::new(),
            path_rewrite: None,
        };

        let outcome = tokio::time::timeout(
            DRAIN_TIMEOUT + Duration::from_secs(15),
            execute(
                &prepared,
                Arc::new(AtomicBool::new(false)),
                Duration::from_secs(120),
                Arc::new(|_| {}),
            ),
        )
        .await
        .expect("the scan must end once the drain bound passes, not when the grandchild does")
        .expect("the scanner itself exited cleanly");
        stop_grandchild(&pid_file);

        assert!(outcome.success);
        assert_eq!(
            outcome.cut_off,
            CutOff {
                stdout: true,
                stderr: true
            }
        );
        assert_eq!(
            outcome.stdout, "",
            "a report cut off mid-stream is not returned as one"
        );
        let described = outcome.cut_off.describe("scanner").unwrap();
        assert!(
            described.contains("incomplete") && described.contains("stdout and stderr"),
            "{described}"
        );
        assert_eq!(CutOff::default().describe("scanner"), None);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cancelling_while_the_output_is_still_draining_ends_the_scan_at_once() {
        let (_directory, program, pid_file) = leaky_scanner(r#"{"matches":[]}"#);
        let cancel = Arc::new(AtomicBool::new(false));
        let prepared = PreparedCommand {
            program: program.to_string_lossy().into_owned(),
            args: Vec::new(),
            environment: Vec::new(),
            path_rewrite: None,
        };
        let running = tokio::spawn({
            let cancel = cancel.clone();
            let prepared = prepared.clone();
            async move {
                execute(
                    &prepared,
                    cancel,
                    Duration::from_secs(120),
                    Arc::new(|_| {}),
                )
                .await
            }
        });
        // Long enough for the scanner to exit and leave the drain waiting.
        tokio::time::sleep(Duration::from_secs(1)).await;
        cancel.store(true, Ordering::Relaxed);

        let error = tokio::time::timeout(Duration::from_secs(2), running)
            .await
            .expect("cancellation must end the drain without waiting out its bound")
            .unwrap()
            .expect_err("a cancelled scan is an error");
        assert!(error.contains("cancelled"), "{error}");
        stop_grandchild(&pid_file);
    }
}
