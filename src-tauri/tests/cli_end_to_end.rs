//! End-to-end tests for the shipped `oxaudit-cli` binary.
//!
//! Everything else in the suite tests functions. This drives the artifact a
//! user actually downloads: it builds a project on disk, runs the real
//! executable against it, and checks what came out of stdout and what the
//! process exited with.
//!
//! That distinction matters for a CI-facing tool. The exit code *is* the
//! product — a pipeline gate that reports the wrong one either fails builds
//! that should pass or, far worse, passes builds that should fail. No unit
//! test covers process exit, argument parsing, or the stdout/stderr split, and
//! all three are load-bearing.
//!
//! GUI end-to-end coverage needs `tauri-driver`, which supports Linux and
//! Windows only. These run everywhere the CLI does.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The binary under test, as cargo built it for this run.
///
/// `CARGO_BIN_EXE_<name>` is set by cargo for integration tests, so this is the
/// freshly built binary rather than whatever happens to be on PATH.
fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_oxaudit-cli"))
}

/// A throwaway project with one planted finding of each kind.
fn project() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("temporary project");
    let root = directory.path();
    std::fs::create_dir_all(root.join("src")).expect("src");

    std::fs::write(
        root.join("src/render.js"),
        "export function render(userInput) {\n  return eval(userInput);\n}\n",
    )
    .expect("js fixture");

    std::fs::write(
        root.join("src/run.py"),
        "import subprocess\n\ndef run(cmd):\n    subprocess.run(cmd, shell=True)\n",
    )
    .expect("py fixture");

    // A file whose only mention of a sink is in a comment. If this produces a
    // finding, syntax suppression is not reaching the shipped binary.
    std::fs::write(
        root.join("src/safe.js"),
        "// Never call eval(userInput) here; it was removed in #412.\nexport const SAFE = true;\n",
    )
    .expect("comment fixture");

    directory
}

/// Run the CLI the way a user terminal sees it.
///
/// GitHub sets `GITHUB_ACTIONS` on its own runners, and inside that
/// environment the CLI legitimately emits `::error` workflow annotations on
/// stderr — a feature, not progress chatter. These tests measure the
/// terminal contract (report on stdout, progress on stderr, `-q` silencing
/// it), so the runner's variables are scrubbed to keep every assertion
/// deterministic on a laptop and inside GitHub CI alike.
fn run(arguments: &[&str]) -> Output {
    cli()
        .args(arguments)
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITHUB_WORKSPACE")
        .output()
        .expect("cli runs")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("process exited normally")
}

// ------------------------------------------------------------------ basics

#[test]
fn reports_its_version() {
    let output = run(&["--version"]);
    assert_eq!(code(&output), 0);
    assert!(
        stdout(&output).contains(env!("CARGO_PKG_VERSION")),
        "version output was {:?}",
        stdout(&output)
    );
}

#[test]
fn help_names_every_subcommand() {
    let output = run(&["--help"]);
    assert_eq!(code(&output), 0);
    let help = stdout(&output);
    for subcommand in ["scan", "deps", "export", "runs", "benchmark", "compliance"] {
        assert!(help.contains(subcommand), "help omits {subcommand}");
    }
}

// -------------------------------------------------------------- exit codes

#[test]
fn a_clean_scan_exits_zero() {
    let directory = tempfile::tempdir().expect("empty project");
    std::fs::write(directory.path().join("main.js"), "export const x = 1;\n").expect("write");

    let output = run(&["scan", &directory.path().to_string_lossy(), "-q"]);
    assert_eq!(code(&output), 0);
}

#[test]
fn findings_alone_do_not_fail_the_build() {
    // Adding oxAudit to a pipeline must not break it on day one. Gating is
    // opt-in, so a scan that finds things still exits 0 without --fail-on.
    let project = project();
    let output = run(&["scan", &project.path().to_string_lossy(), "-q"]);
    assert_eq!(
        code(&output),
        0,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn fail_on_gates_at_the_requested_severity() {
    let project = project();
    let path = project.path().to_string_lossy().into_owned();

    // The planted findings are `high`; nothing is critical.
    let critical = run(&["scan", &path, "--fail-on", "critical", "-q"]);
    assert_eq!(code(&critical), 0, "no critical findings, so no failure");

    let high = run(&["scan", &path, "--fail-on", "high", "-q"]);
    assert_eq!(
        high.status.code(),
        Some(1),
        "high findings must fail the gate"
    );
}

#[test]
fn a_missing_directory_is_a_usage_error_not_a_crash() {
    let output = run(&["scan", "/definitely/not/here", "-q"]);
    // 2 is "you gave me something I cannot use", distinct from 3 "the scan
    // broke" and from 1 "findings". A pipeline distinguishes them.
    assert_eq!(code(&output), 2);
    assert!(String::from_utf8_lossy(&output.stderr).contains("not a directory"));
}

#[test]
fn an_unknown_format_is_refused_before_any_work_happens() {
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "not-a-format",
        "-q",
    ]);
    assert_eq!(code(&output), 2);
}

// ------------------------------------------------------------------ output

#[test]
fn the_report_goes_to_stdout_and_progress_to_stderr() {
    // This is what lets `oxaudit-cli scan . --format sarif > out.sarif` work
    // without the caller having to silence anything.
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(code(&output), 0);

    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("stdout is the report, and nothing else");
    assert!(report.get("findings").is_some());

    // Progress went somewhere; it just did not go into the report.
    assert!(!output.stderr.is_empty(), "progress should reach stderr");
}

#[test]
fn quiet_silences_progress_without_touching_the_report() {
    let project = project();
    // A catalog on disk, so an unreachable CISA site cannot add a notice.
    let cache = tempfile::tempdir().unwrap();
    std::fs::write(
        cache.path().join("kev-catalog.json"),
        r#"{"vulnerabilities":[{"cveID":"CVE-2021-44228","cwes":["CWE-917"]}]}"#,
    )
    .unwrap();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--cache-dir",
        &cache.path().to_string_lossy(),
        "--format",
        "json",
        "-q",
    ]);
    assert_eq!(code(&output), 0);
    assert!(
        output.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(serde_json::from_slice::<serde_json::Value>(&output.stdout).is_ok());
}

#[test]
fn sarif_carries_the_rule_metadata_a_consumer_reads() {
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "sarif",
        "-q",
    ]);
    assert_eq!(code(&output), 0);

    let sarif: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("valid SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");

    let run_node = &sarif["runs"][0];
    let results = run_node["results"].as_array().expect("results array");
    assert!(!results.is_empty(), "planted findings should be reported");

    // Without `level`, every finding arrives in GitHub code scanning as an
    // undifferentiated warning.
    assert!(
        results.iter().all(|result| result.get("level").is_some()),
        "every result needs a level"
    );

    // Without descriptors, an alert is a bare identifier with no explanation.
    let rules = run_node["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    assert!(
        !rules.is_empty(),
        "SARIF must describe the rules that fired"
    );
    assert!(
        rules.iter().all(|rule| rule["help"]["text"]
            .as_str()
            .is_some_and(|text| !text.is_empty())),
        "every rule needs remediation text"
    );
}

#[test]
fn a_finding_in_a_comment_does_not_reach_the_report() {
    // The shipped binary must apply syntax suppression, not just the library.
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "json",
        "-q",
    ]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    let findings = report["findings"].as_array().expect("findings");

    assert!(
        findings
            .iter()
            .any(|finding| finding["filePath"].as_str() == Some("src/render.js")),
        "the real eval() should be reported"
    );
    assert!(
        !findings
            .iter()
            .any(|finding| finding["filePath"].as_str() == Some("src/safe.js")),
        "an eval() named only in a comment must not be reported"
    );
}

#[test]
fn findings_record_how_they_were_qualified() {
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "json",
        "-q",
    ]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    for finding in report["findings"].as_array().expect("findings") {
        let tier = finding["analysis"].as_str().expect("analysis tier");
        assert!(
            tier == "syntax" || tier == "text",
            "unexpected tier {tier:?}"
        );
    }
}

#[test]
fn output_writes_a_file_rather_than_stdout() {
    let project = project();
    let destination = project.path().join("report.sarif");
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "sarif",
        "-q",
        "-o",
        &destination.to_string_lossy(),
    ]);
    assert_eq!(code(&output), 0);
    assert!(output.stdout.is_empty(), "the report went to the file");

    let written = std::fs::read(&destination).expect("report file");
    assert!(serde_json::from_slice::<serde_json::Value>(&written).is_ok());
}

// ------------------------------------------------------------ scan options

#[test]
fn scanning_with_every_detector_disabled_is_refused() {
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--no-secrets",
        "--no-patterns",
        "-q",
    ]);
    // Silently reporting a clean scan would be the most dangerous possible
    // wrong answer for this tool.
    assert_eq!(code(&output), 2);
}

#[test]
fn an_ignored_directory_is_not_scanned() {
    let project = project();
    let path = project.path().to_string_lossy().into_owned();
    // A second source directory, so ignoring one still leaves work to do.
    std::fs::create_dir_all(project.path().join("vendor")).expect("vendor");
    std::fs::write(
        project.path().join("vendor/legacy.js"),
        "export function legacy(input) {\n  return eval(input);\n}\n",
    )
    .expect("vendor fixture");

    let count = |output: &Output| -> usize {
        serde_json::from_slice::<serde_json::Value>(&output.stdout).expect("json")["findings"]
            .as_array()
            .expect("findings")
            .len()
    };

    let all = run(&["scan", &path, "--format", "json", "-q"]);
    let ignored = run(&[
        "scan",
        &path,
        "--ignore-dir",
        "vendor",
        "--format",
        "json",
        "-q",
    ]);

    assert!(
        count(&all) > count(&ignored),
        "ignoring vendor should hide its findings"
    );
    assert!(
        count(&ignored) > 0,
        "the rest of the project is still scanned"
    );
}

#[test]
fn a_target_with_nothing_eligible_says_so_instead_of_reporting_clean() {
    // The dangerous outcome for a security tool is exiting 0 having examined
    // nothing: "no files were scanned" and "no problems were found" are very
    // different statements. This must not be mistakable for a clean run.
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--ignore-dir",
        "src",
        "-q",
    ]);

    assert_ne!(code(&output), 0, "an empty scan must not look clean");
    // 2, not 3: nothing broke, the filters just selected nothing.
    assert_eq!(code(&output), 2);

    let stderr = String::from_utf8_lossy(&output.stderr);
    // The message has to name what to change, or it is not actionable.
    assert!(
        stderr.contains("No files were eligible"),
        "stderr: {stderr}"
    );
    assert!(stderr.contains("ignored"), "stderr: {stderr}");
}

// --------------------------------------------------------------- benchmark

#[test]
fn the_benchmark_runs_the_committed_corpus() {
    let corpus = corpus_root();
    let output = run(&[
        "benchmark",
        "--corpus",
        &corpus.to_string_lossy(),
        "--json",
        "-q",
    ]);
    assert_eq!(
        code(&output),
        0,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json report");
    assert!(report["fixtures"].as_u64().expect("fixtures") > 0);
    // The figure the README publishes has to be reproducible from the binary.
    assert!(report.get("precision").is_some());
    assert!(report.get("recall").is_some());
}

#[test]
fn the_benchmark_gate_fails_below_the_requested_floor() {
    // The committed corpus now scores a perfect 100%: the gate needs an
    // imperfection to trip, so build a one-fixture corpus whose expected
    // secret is not present. Nothing fires, precision is undefined, and a
    // perfect floor must refuse the run.
    let corpus = tempfile::tempdir().unwrap();
    std::fs::write(
        corpus.path().join("probe.txt"),
        "no secrets here, just prose\n",
    )
    .unwrap();
    let suite = serde_json::json!({
        "id": "oxaudit.gate-probe",
        "version": "1.0.0",
        "targets": [{
            "id": "probe",
            "inputPath": "probe.txt",
            "inputSha256": "9beea5c567039cdaf99f2ed1b6b5d252c84fe22e37c8ea284a088bdb2a4d8288",
            "language": null,
            "scannerFamilies": ["secret"],
            "ruleId": "generic-api-key",
            "expected": [{"ruleId": "generic-api-key", "minimum": 1}],
            "expectedAbsent": []
        }]
    });
    std::fs::write(
        corpus.path().join("suite.json"),
        serde_json::to_string_pretty(&suite).unwrap(),
    )
    .unwrap();

    let output = run(&[
        "benchmark",
        "--corpus",
        &corpus.path().to_string_lossy(),
        "--min-precision",
        "100",
        "-q",
    ]);
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
}

#[test]
fn a_missing_corpus_is_a_usage_error() {
    let output = run(&["benchmark", "--corpus", "/definitely/not/here", "-q"]);
    assert_eq!(code(&output), 2);
}

fn corpus_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .join("benchmarks/corpus")
}

// --------------------------------------------------------- committed policy

/// Write a `.oxaudit/policy.json` dismissing everything the fixture plants.
///
/// Both rules are listed because a suppression is per rule: leaving one out
/// would leave the build gating for a reason unrelated to what is under test.
fn write_suppression(root: &Path, expires_at: &str) {
    std::fs::create_dir_all(root.join(".oxaudit")).expect(".oxaudit");
    let entry = |rule: &str| {
        format!(
            r#"{{
      "kind": "suppression",
      "ruleId": "{rule}",
      "pathPattern": "src/**",
      "state": "suppressed",
      "reason": "Sandboxed evaluation of static templates; tracked in SEC-441.",
      "expiresAt": "{expires_at}"
    }}"#
        )
    };
    std::fs::write(
        root.join(".oxaudit/policy.json"),
        format!(
            "{{\n  \"version\": 1,\n  \"entries\": [\n    {},\n    {}\n  ]\n}}",
            entry("js-eval"),
            entry("py-subprocess-shell"),
        ),
    )
    .expect("policy file");
}

#[test]
fn a_suppression_applies_only_to_the_rule_it_names() {
    // A policy entry is a decision about one rule, not a blanket exemption for
    // the path it mentions.
    let project = project();
    std::fs::create_dir_all(project.path().join(".oxaudit")).expect(".oxaudit");
    std::fs::write(
        project.path().join(".oxaudit/policy.json"),
        r#"{
  "version": 1,
  "entries": [
    {
      "kind": "suppression",
      "ruleId": "js-eval",
      "pathPattern": "src/**",
      "state": "suppressed",
      "reason": "Sandboxed evaluation of static templates.",
      "expiresAt": "2099-01-01T00:00:00Z"
    }
  ]
}"#,
    )
    .expect("policy file");

    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--fail-on",
        "high",
        "-q",
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "the unsuppressed python finding must still gate"
    );
}

#[test]
fn a_committed_suppression_stops_a_finding_gating_the_build() {
    // The point of a policy file is to say "we reviewed this" once, in a pull
    // request, and not be asked again on every push. A dismissal that still
    // failed the pipeline would make the mechanism pointless.
    let project = project();
    let path = project.path().to_string_lossy().into_owned();

    let before = run(&["scan", &path, "--fail-on", "high", "-q"]);
    assert_eq!(before.status.code(), Some(1), "unreviewed findings gate");

    write_suppression(project.path(), "2099-01-01T00:00:00Z");
    let after = run(&["scan", &path, "--fail-on", "high", "-q"]);
    assert_eq!(
        after.status.code(),
        Some(0),
        "a suppressed finding does not gate"
    );
}

#[test]
fn a_suppressed_finding_is_still_reported() {
    // Suppression changes whether a finding gates, not whether it exists.
    // Dropping it from the report would hide a decision someone has to be able
    // to audit later.
    let project = project();
    write_suppression(project.path(), "2099-01-01T00:00:00Z");

    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "json",
        "-q",
    ]);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    let suppressed = report["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["ruleId"] == "js-eval")
        .expect("the suppressed finding is still listed");

    assert_eq!(suppressed["review"]["state"], "suppressed");
    // The decision is attributed to the committed file, not to this machine.
    assert_eq!(suppressed["review"]["origin"], "projectPolicy");
}

#[test]
fn sarif_preserves_committed_suppressions_for_code_scanning() {
    let project = project();
    write_suppression(project.path(), "2099-01-01T00:00:00Z");

    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "sarif",
        "-q",
    ]);
    assert_eq!(code(&output), 0);
    let sarif: serde_json::Value = serde_json::from_slice(&output.stdout).expect("valid SARIF");
    let results = sarif["runs"][0]["results"]
        .as_array()
        .expect("results array");
    assert!(!results.is_empty(), "suppressed findings remain auditable");
    for result in results {
        let suppression = &result["suppressions"][0];
        assert_eq!(suppression["kind"], "external");
        assert_eq!(suppression["status"], "accepted");
        assert!(suppression["justification"]
            .as_str()
            .is_some_and(|reason| reason.contains("SEC-441")));
    }
}

#[test]
fn an_expired_suppression_gates_again() {
    // An expiry that did not expire is a permanent exception with extra steps.
    let project = project();
    write_suppression(project.path(), "2020-01-01T00:00:00Z");

    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--fail-on",
        "high",
        "-q",
    ]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "an expired decision returns the finding to the queue"
    );
}

#[test]
fn a_malformed_policy_stops_the_scan_rather_than_being_ignored() {
    // Silently ignoring an unparseable policy would silently un-suppress
    // everything the team had agreed to, or silently suppress nothing they
    // meant to. Either way the run would not mean what it appears to mean.
    let project = project();
    std::fs::create_dir_all(project.path().join(".oxaudit")).expect(".oxaudit");
    std::fs::write(project.path().join(".oxaudit/policy.json"), "{ not json").expect("policy file");

    let output = run(&["scan", &project.path().to_string_lossy(), "-q"]);
    assert_ne!(code(&output), 0, "an invalid policy must not pass silently");
}

// ------------------------------------------------------------- baseline diff

#[test]
fn gating_on_new_findings_ignores_a_pre_existing_backlog() {
    // Adopting a scanner on an existing codebase means meeting a backlog. A
    // team that cannot merge until the backlog is clear turns the scanner off,
    // so the gate has to distinguish "this codebase has problems" from "this
    // change made it worse".
    let project = project();
    let path = project.path().to_string_lossy().into_owned();
    let baseline = project.path().join("baseline.json");

    let captured = run(&[
        "scan",
        &path,
        "--format",
        "json",
        "-q",
        "-o",
        &baseline.to_string_lossy(),
    ]);
    assert_eq!(code(&captured), 0);

    let unchanged = run(&[
        "scan",
        &path,
        "--baseline",
        &baseline.to_string_lossy(),
        "--fail-on-new",
        "high",
        "-q",
    ]);
    assert_eq!(
        code(&unchanged),
        0,
        "an untouched backlog must not fail the build"
    );
}

#[test]
fn a_newly_introduced_finding_fails_the_new_gate() {
    let project = project();
    let path = project.path().to_string_lossy().into_owned();
    let baseline = project.path().join("baseline.json");
    run(&[
        "scan",
        &path,
        "--format",
        "json",
        "-q",
        "-o",
        &baseline.to_string_lossy(),
    ]);

    std::fs::write(
        project.path().join("src/added.js"),
        "export function added(input) {\n  return eval(input);\n}\n",
    )
    .expect("new fixture");

    let output = run(&[
        "scan",
        &path,
        "--baseline",
        &baseline.to_string_lossy(),
        "--fail-on-new",
        "high",
        "-q",
    ]);
    assert_eq!(output.status.code(), Some(1));
}

#[test]
fn the_comparison_is_reported_even_when_nothing_gates() {
    let project = project();
    let path = project.path().to_string_lossy().into_owned();
    let baseline = project.path().join("baseline.json");
    run(&[
        "scan",
        &path,
        "--format",
        "json",
        "-q",
        "-o",
        &baseline.to_string_lossy(),
    ]);

    let output = run(&["scan", &path, "--baseline", &baseline.to_string_lossy()]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("pre-existing"), "stderr: {stderr}");
}

#[test]
fn gating_on_new_findings_without_a_baseline_is_refused() {
    // Silently passing would be the dangerous reading of "compare against
    // nothing".
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--fail-on-new",
        "high",
        "-q",
    ]);
    assert_eq!(code(&output), 2);
    assert!(String::from_utf8_lossy(&output.stderr).contains("--baseline"));
}

#[test]
fn a_baseline_that_is_not_an_oxaudit_report_names_the_command_that_makes_one() {
    let project = project();
    let wrong = project.path().join("report.sarif");
    run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "sarif",
        "-q",
        "-o",
        &wrong.to_string_lossy(),
    ]);

    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--baseline",
        &wrong.to_string_lossy(),
        "-q",
    ]);
    assert_eq!(code(&output), 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--format json"), "stderr: {stderr}");
}

#[test]
fn a_missing_baseline_file_is_refused_rather_than_treated_as_empty() {
    // Treating it as empty would make every finding new and fail the build for
    // a typo in a path.
    let project = project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--baseline",
        "/definitely/not/here.json",
        "-q",
    ]);
    assert_eq!(code(&output), 2);
}

#[test]
fn baseline_output_alias_preserves_new_findings_gate() {
    let project = project();
    let reports = tempfile::tempdir().unwrap();
    let baseline = reports.path().join("baseline.json");
    std::fs::write(&baseline, r#"{"findings":[]}"#).unwrap();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--baseline",
        &baseline.to_string_lossy(),
        "--output",
        &baseline.to_string_lossy(),
        "--format",
        "json",
        "--fail-on-new",
        "high",
        "-q",
    ]);
    assert_eq!(
        code(&output),
        1,
        "baseline must be read before output overwrites it"
    );
}

#[test]
fn invalid_baseline_gate_cannot_write_output() {
    let project = project();
    let reports = tempfile::tempdir().unwrap();
    let output_path = reports.path().join("output.json");
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--output",
        &output_path.to_string_lossy(),
        "--fail-on-new",
        "high",
        "-q",
    ]);
    assert_eq!(code(&output), 2);
    assert!(
        !output_path.exists(),
        "invalid gate must fail before scanning or writing"
    );
}

#[test]
fn skipped_or_deleted_baseline_file_is_not_claimed_resolved() {
    let project = project();
    let reports = tempfile::tempdir().unwrap();
    let baseline = reports.path().join("baseline.json");
    assert_eq!(
        code(&run(&[
            "scan",
            &project.path().to_string_lossy(),
            "--format",
            "json",
            "--output",
            &baseline.to_string_lossy(),
            "-q"
        ])),
        0
    );
    std::fs::remove_file(project.path().join("src/render.js")).unwrap();
    // Previously observed Python findings become skipped because of size.
    std::fs::write(project.path().join("src/run.py"), "# padding\n".repeat(300)).unwrap();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--baseline",
        &baseline.to_string_lossy(),
        "--max-file-size",
        "1",
    ]);
    // The oversized file was not evaluated, so the run is incomplete: exit 3
    // outranks the clean exit, and nothing unobserved is called resolved.
    assert_eq!(code(&output), 3);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("no longer observed (coverage unverified)"),
        "{stderr}"
    );
    assert!(!stderr.contains("resolved"), "{stderr}");
}

// Dependency fixtures use complete local receipts only; no test calls public providers.
fn empty_dependency_project() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        r#"{"packages":{}}"#,
    )
    .unwrap();
    directory
}

#[test]
fn dependency_runs_are_durable_discoverable_and_exportable() {
    let project = empty_dependency_project();
    let storage = tempfile::tempdir().unwrap();
    let db = storage.path().join("private/runs.sqlite");
    let output = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--db",
        &db.to_string_lossy(),
        "--format",
        "json",
        "--quiet",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["schemaVersion"], 1);
    assert_eq!(report["kind"], "dependencies");
    assert_eq!(report["summary"]["advisoryCoverage"], "complete");
    let id = report["summary"]["runId"].as_str().unwrap();
    let listed = run(&[
        "runs",
        "--db",
        &db.to_string_lossy(),
        "--kind",
        "dependencies",
        "--json",
    ]);
    assert_eq!(code(&listed), 0);
    let runs: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(runs[0]["id"], id);
    assert_eq!(runs[0]["kind"], "dependencies");
    assert_eq!(runs[0]["state"], "completed");
    let legacy = run(&["runs", "--db", &db.to_string_lossy(), "--json"]);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&legacy.stdout).unwrap(),
        serde_json::json!([])
    );
    for format in [
        "sarif",
        "oxaudit-json",
        "cyclonedx",
        "spdx",
        "openvex",
        "cyclonedx-vex",
    ] {
        // This fixture has no advisories. OpenVEX requires a nonempty set of
        // statements; refuse that format rather than emitting an invalid file.
        let expected_code = if format == "openvex" { 3 } else { 0 };
        let exported = run(&[
            "export",
            "--db",
            &db.to_string_lossy(),
            "--run",
            id,
            "--format",
            format,
        ]);
        assert_eq!(
            code(&exported),
            expected_code,
            "{format}: {}",
            String::from_utf8_lossy(&exported.stderr)
        );
        if format == "openvex" {
            assert!(String::from_utf8_lossy(&exported.stderr)
                .contains("at least one advisory statement"));
            assert!(exported.stdout.is_empty());
        } else {
            let _: serde_json::Value = serde_json::from_slice(&exported.stdout).unwrap();
        }
        let direct = run(&[
            "deps",
            &project.path().to_string_lossy(),
            "--offline",
            "--format",
            format,
        ]);
        assert_eq!(
            code(&direct),
            expected_code,
            "{format}: {}",
            String::from_utf8_lossy(&direct.stderr)
        );
        if format == "openvex" {
            assert!(
                String::from_utf8_lossy(&direct.stderr).contains("at least one advisory statement")
            );
            assert!(direct.stdout.is_empty());
        } else {
            let _: serde_json::Value = serde_json::from_slice(&direct.stdout).unwrap();
        }
    }
}

#[test]
fn dependency_default_is_ephemeral_and_offline_cache_is_required_for_packages() {
    let project = empty_dependency_project();
    let output = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--format",
        "json",
    ]);
    assert_eq!(code(&output), 0);
    assert_eq!(std::fs::read_dir(project.path()).unwrap().count(), 1);
    std::fs::write(project.path().join("requirements.txt"), "example==1.0.0\n").unwrap();
    let output = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--format",
        "json",
    ]);
    assert_eq!(code(&output), 3);
    assert!(String::from_utf8_lossy(&output.stderr).contains("no cached OSV"));
    assert!(output.stdout.is_empty());
}

#[test]
fn dependency_invalid_baseline_and_missing_gate_never_write_output_or_database() {
    let project = empty_dependency_project();
    let storage = tempfile::tempdir().unwrap();
    let db = storage.path().join("private/runs.sqlite");
    let output_path = storage.path().join("report.json");
    for invalid in [
        r#"{"kind":"source"}"#,
        "not json",
        r#"{"schemaVersion":1,"kind":"dependencies","summary":{"advisoryCoverage":"unknown"},"dependencies":[],"vulnerabilities":[]}"#,
    ] {
        std::fs::write(&output_path, invalid).unwrap();
        let output = run(&[
            "deps",
            &project.path().to_string_lossy(),
            "--offline",
            "--db",
            &db.to_string_lossy(),
            "--baseline",
            &output_path.to_string_lossy(),
            "--output",
            &output_path.to_string_lossy(),
            "--fail-on-new",
            "high",
        ]);
        assert_eq!(code(&output), 2);
        assert_eq!(std::fs::read_to_string(&output_path).unwrap(), invalid);
        assert!(!db.exists());
    }
    let output = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--output",
        &output_path.to_string_lossy(),
        "--fail-on-new",
        "high",
    ]);
    assert_eq!(code(&output), 2);
    let output = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--baseline",
        &storage.path().join("missing.json").to_string_lossy(),
    ]);
    assert_eq!(code(&output), 2);
}

fn seed_dependency_receipt(database: &Path) {
    use sha2::{Digest, Sha256};
    let _repository =
        oxaudit_lib::findings::repository::FindingsRepository::open(database).unwrap();
    let mut results = serde_json::Map::new();
    let mut keys = Vec::new();
    for (name, version) in [
        ("example", "1.0.0"),
        ("example", "2.0.0"),
        ("another", "1.0.0"),
    ] {
        let key = format!("PyPI\0{name}\0{version}");
        keys.push(key.clone());
        results.insert(key, serde_json::json!([{
            "id":"GHSA-shared", "aliases":["CVE-2026-0001"], "summary":"fixture advisory", "details":"complete local OSV details", "severity":"high", "cvssScore":8.1,
            "ecosystem":"PyPI", "packageName":name, "installedVersion":version, "fixedVersions":["3.0.0"], "affectedRange":"< 3.0.0", "references":[], "published":null,"modified":null,"lockfile":"original/location"
        }]));
    }
    let payload = serde_json::json!({"schemaVersion":2,"advisoryCoverage":"complete","queryKeys":keys,"results":results,"recordCount":3});
    // Receipts are hashed and stored over key-sorted bytes in every build.
    let bytes = oxaudit_parsers::canonical_json::canonical_bytes(&payload).unwrap();
    rusqlite::Connection::open(database)
        .unwrap()
        .execute(
            "INSERT INTO provider_snapshots VALUES (?1,?2,?3,?4,?5)",
            rusqlite::params![
                "provider_fixture",
                "osv-query",
                1000,
                hex::encode(Sha256::digest(&bytes)),
                String::from_utf8(bytes).unwrap()
            ],
        )
        .unwrap();
}

#[test]
fn dependency_new_only_gate_tracks_advisory_package_version_and_ignores_lockfile_moves() {
    let project = empty_dependency_project();
    let storage = tempfile::tempdir().unwrap();
    let db = storage.path().join("private/runs.sqlite");
    seed_dependency_receipt(&db);
    let baseline = storage.path().join("baseline.json");
    std::fs::write(project.path().join("requirements.txt"), "example==1.0.0\n").unwrap();
    let source_secret = "ghp_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    std::fs::write(
        project.path().join("secrets.js"),
        format!("const token = '{source_secret}';"),
    )
    .unwrap();
    let first = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--db",
        &db.to_string_lossy(),
        "--format",
        "json",
        "--output",
        &baseline.to_string_lossy(),
    ]);
    assert_eq!(
        code(&first),
        0,
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let initial = std::fs::read(&baseline).unwrap();
    assert!(!String::from_utf8_lossy(&initial).contains(source_secret));
    let report: serde_json::Value = serde_json::from_slice(&initial).unwrap();
    assert_eq!(
        report["vulnerabilities"].as_array().unwrap().len(),
        1,
        "receipt must be filtered to inventory"
    );
    assert_eq!(
        report["vulnerabilities"][0]["details"],
        "complete local OSV details"
    );
    // The same advisory in a second lockfile is existing, while both occurrences survive.
    std::fs::create_dir(project.path().join("workspace")).unwrap();
    std::fs::write(
        project.path().join("workspace/requirements.txt"),
        "example==1.0.0\n",
    )
    .unwrap();
    let repeated = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--db",
        &db.to_string_lossy(),
        "--baseline",
        &baseline.to_string_lossy(),
        "--fail-on-new",
        "high",
        "--format",
        "json",
    ]);
    assert_eq!(code(&repeated), 0);
    let repeated_report: serde_json::Value = serde_json::from_slice(&repeated.stdout).unwrap();
    assert_eq!(
        repeated_report["vulnerabilities"].as_array().unwrap().len(),
        2
    );
    assert_eq!(repeated_report["summary"]["packagesQueried"], 1);
    // A known advisory on a newly introduced package or version is a new identity.
    for changed in ["another==1.0.0\n", "example==2.0.0\n"] {
        std::fs::write(project.path().join("requirements.txt"), changed).unwrap();
        std::fs::write(&baseline, &initial).unwrap();
        let output = run(&[
            "deps",
            &project.path().to_string_lossy(),
            "--offline",
            "--db",
            &db.to_string_lossy(),
            "--baseline",
            &baseline.to_string_lossy(),
            "--fail-on-new",
            "high",
            "--format",
            "json",
            "--output",
            &baseline.to_string_lossy(),
        ]);
        assert_eq!(
            code(&output),
            1,
            "{changed}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_ne!(
            std::fs::read(&baseline).unwrap(),
            initial,
            "baseline read precedes aliased report output"
        );
    }
    for format in [
        "sarif",
        "oxaudit-json",
        "cyclonedx",
        "spdx",
        "openvex",
        "cyclonedx-vex",
    ] {
        let output = run(&[
            "deps",
            &project.path().to_string_lossy(),
            "--offline",
            "--db",
            &db.to_string_lossy(),
            "--format",
            format,
        ]);
        assert_eq!(
            code(&output),
            0,
            "{format}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let _: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(
            stdout(&output).contains("example"),
            "{format} should retain package evidence"
        );
    }
}

// ----------------------------------------------------------------- history

/// A throwaway git repository whose history contains a leaked AWS key in a
/// file that was deleted before the tip, plus a clean file at the tip.
fn history_project() -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("temporary repository");
    let root = directory.path();

    fn git(root: &Path, arguments: &[&str]) {
        let output = Command::new("git")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .args([
                "-c",
                "commit.gpgSign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .current_dir(root)
            .args(arguments)
            .output()
            .expect("git runs");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    git(root, &["init", "-b", "main"]);
    git(root, &["config", "user.email", "e2e@example.invalid"]);
    git(root, &["config", "user.name", "E2E"]);
    std::fs::create_dir(root.join("src")).expect("src");
    // Not a placeholder: a synthetic key the placeholder filter lets through.
    std::fs::write(
        root.join("src/deploy.sh"),
        "#!/bin/sh\nexport AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n",
    )
    .expect("leak fixture");
    std::fs::write(root.join("src/app.js"), "console.log('clean');\n").expect("clean fixture");
    git(root, &["add", "."]);
    git(root, &["commit", "-m", "leak"]);
    std::fs::remove_file(root.join("src/deploy.sh")).expect("remove leak");
    git(root, &["add", "-A"]);
    git(root, &["commit", "-m", "remove leak"]);
    directory
}

#[test]
fn history_reports_secrets_deleted_before_the_tip() {
    let repository = history_project();
    let output = run(&["history", &repository.path().to_string_lossy()]);
    assert_eq!(
        code(&output),
        0,
        "findings without --fail-on report without failing: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = stdout(&output);
    assert!(text.contains("src/deploy.sh"), "historical path reported");
    assert!(text.contains("aws-access-key-id"), "rule reported");
    // The finding exists only in history: the file is gone from the tip.
    assert!(!repository.path().join("src/deploy.sh").exists());
}

#[test]
fn history_gate_fails_only_when_asked() {
    let repository = history_project();
    let output = run(&[
        "history",
        &repository.path().to_string_lossy(),
        "--fail-on",
        "high",
    ]);
    assert_eq!(code(&output), 1);
    let output = run(&[
        "history",
        &repository.path().to_string_lossy(),
        "--fail-on",
        "critical",
    ]);
    assert_eq!(code(&output), 0, "a high finding is below the gate");
}

#[test]
fn history_json_is_a_valid_baseline_document() {
    let repository = history_project();
    let output = run(&[
        "history",
        &repository.path().to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(code(&output), 0);
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let findings = document["findings"].as_array().expect("findings array");
    assert_eq!(findings.len(), 1);
    let fingerprint = findings[0]["fingerprint"].as_str().unwrap();
    assert!(
        !fingerprint.trim().is_empty() && fingerprint.chars().all(|c| !c.is_whitespace()),
        "identity a --baseline round trip requires"
    );
    // And the round trip itself: the same history against its own baseline
    // introduces nothing.
    let baseline = repository.path().join("baseline.json");
    std::fs::write(&baseline, &output.stdout).unwrap();
    let report = repository.path().join("report.txt");
    let output = run(&[
        "history",
        &repository.path().to_string_lossy(),
        "--baseline",
        &baseline.to_string_lossy(),
        "--fail-on-new",
        "high",
        "--output",
        &report.to_string_lossy(),
    ]);
    assert_eq!(code(&output), 0);
    assert!(
        stdout(&output).is_empty(),
        "the report went to --output, not stdout"
    );
    assert!(report.exists());
}

#[test]
fn history_without_git_fails_rather_than_reporting_clean() {
    let directory = tempfile::tempdir().unwrap();
    let output = run(&["history", &directory.path().to_string_lossy()]);
    assert_eq!(code(&output), 3);
    assert!(
        stdout(&output).is_empty(),
        "a failed scan must not look like a clean report"
    );
}

#[test]
fn validation_is_opt_in_and_reports_unchecked_without_a_validator() {
    let repository = history_project();
    // The fixture's AWS key id has no secret access key near it to pair
    // with, so the full opt-in path runs without any credential leaving the
    // machine — and the unpaired key is reported as unpaired, not silently
    // folded into "no validator".
    let output = run(&[
        "history",
        &repository.path().to_string_lossy(),
        "--validate-secrets",
        "--format",
        "json",
    ]);
    assert_eq!(code(&output), 0);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("attempted 0 secret(s)"),
        "the summary line reports what validation did: {stderr}"
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let validation = &document["summary"]["validation"];
    assert_eq!(validation["enabled"], serde_json::json!(true));
    assert_eq!(validation["skippedUnpaired"], serde_json::json!(1));
    assert_eq!(validation["skippedNoValidator"], serde_json::json!(0));
    // Without the flag nothing about validation appears at all.
    let output = run(&[
        "history",
        &repository.path().to_string_lossy(),
        "--format",
        "json",
    ]);
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(document["summary"]["validation"].is_null());
}

// ------------------------------------------------------------------ rule packs

/// A real, valid pack on disk: two fixture files beside the TOML, hashes
/// matching, provenance complete — everything installation checks.
fn rule_pack_fixture(directory: &std::path::Path) -> std::path::PathBuf {
    use oxaudit_scanners::{
        CompiledRulePack, FixtureExpectation, RuleDefinition, RuleEngine, RulePack,
        RulePackMetadata, RuleScope,
    };
    let hash_of = |content: &str| {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(content.as_bytes()))
    };
    let provenance = |hash: &str| oxaudit_domain::Provenance {
        authors: vec!["e2e fixture".into()],
        source: "independent fixture".into(),
        license: "Apache-2.0".into(),
        creation_method: oxaudit_domain::CreationMethod::IndependentlyDerived,
        content_sha256: hash.into(),
    };
    let rules = vec![RuleDefinition {
        id: "source.e2e-marker".into(),
        version: "1".into(),
        title: "E2E marker rule".into(),
        description: "Matches the e2e marker call.".into(),
        recommendation: "Remove the marker call.".into(),
        engine: RuleEngine::SourceRegex,
        severity: oxaudit_domain::Severity::High,
        scope: RuleScope {
            languages: vec!["javascript".into()],
            platforms: Vec::new(),
            architectures: Vec::new(),
            file_extensions: Vec::new(),
        },
        pattern: r"e2eMarkerCall\(([^)]+)\)".into(),
        classifications: vec!["CWE-95".into()],
        provenance: provenance(&"b".repeat(64)),
        positive_fixtures: vec![FixtureExpectation {
            id: "positive".into(),
            path: "positive.txt".into(),
            sha256: hash_of("e2eMarkerCall(x)\n"),
            expected_values: Vec::new(),
        }],
        negative_fixtures: vec![FixtureExpectation {
            id: "negative".into(),
            path: "negative.txt".into(),
            sha256: hash_of("clean code\n"),
            expected_values: Vec::new(),
        }],
    }];
    let content_hash = RulePack::computed_content_sha256(&rules).unwrap();
    let pack = RulePack {
        pack: RulePackMetadata {
            schema_version: 1,
            id: oxaudit_domain::RulePackId::parse("rulepack.e2e").unwrap(),
            name: "E2E rules".into(),
            version: "1.0.0".into(),
            minimum_oxaudit_version: "0.1.0".into(),
            content_sha256: content_hash.clone(),
            provenance: provenance(&content_hash),
        },
        rules,
    };
    // Prove the pack is sound before writing it: an unsound fixture would
    // make these tests assert the wrong behavior.
    CompiledRulePack::compile(pack.clone()).expect("e2e pack compiles");
    std::fs::write(directory.join("positive.txt"), "e2eMarkerCall(x)\n").unwrap();
    std::fs::write(directory.join("negative.txt"), "clean code\n").unwrap();
    let path = directory.join("pack.toml");
    std::fs::write(&path, toml::to_string(&pack).unwrap()).unwrap();
    path
}

fn rule_pack_project() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(directory.path().join("src")).unwrap();
    std::fs::write(
        directory.path().join("src/marker.js"),
        "function go() { e2eMarkerCall(payload); }\n",
    )
    .unwrap();
    directory
}

#[test]
fn scan_applies_an_ephemeral_rule_pack_file_with_pack_qualified_ids() {
    let packs = tempfile::tempdir().unwrap();
    let pack_path = rule_pack_fixture(packs.path());
    let project = rule_pack_project();

    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--rule-pack-file",
        &pack_path.to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let rules: Vec<&str> = document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| finding["ruleId"].as_str())
        .collect();
    assert!(
        rules.contains(&"rulepack.e2e/source.e2e-marker"),
        "pack finding present with its pack-qualified id: {rules:?}"
    );
}

#[test]
fn persisted_one_off_scans_capture_absolute_pack_paths_for_rechecks() {
    let packs = tempfile::tempdir().unwrap();
    let pack_path = rule_pack_fixture(packs.path());
    let project = rule_pack_project();
    let db = packs.path().join("private/findings.sqlite3");
    let output = cli()
        .current_dir(packs.path())
        .args([
            "scan",
            &project.path().to_string_lossy(),
            "--rule-pack-file",
            "pack.toml",
            "--db",
            &db.to_string_lossy(),
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let repository = oxaudit_lib::findings::repository::FindingsRepository::open(&db).unwrap();
    let options = repository
        .run_options(
            document["findings"][0]["observationRunId"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert_eq!(
        options.extra_rule_pack_files,
        [pack_path
            .canonicalize()
            .unwrap()
            .to_string_lossy()
            .into_owned()]
    );
}

#[test]
fn an_invalid_rule_pack_file_is_a_usage_error_before_any_scanning() {
    let packs = tempfile::tempdir().unwrap();
    let bad = packs.path().join("bad.toml");
    std::fs::write(&bad, "[pack]\n").unwrap();
    let project = rule_pack_project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--rule-pack-file",
        &bad.to_string_lossy(),
    ]);
    assert_eq!(code(&output), 2, "caller-fixable, not a scan failure");
    assert!(
        stdout(&output).is_empty(),
        "no report from a run that never scanned"
    );
}

#[test]
fn rule_packs_round_trip_through_the_store_and_apply_by_selection() {
    let packs = tempfile::tempdir().unwrap();
    let pack_path = rule_pack_fixture(packs.path());
    let store = packs.path().join("store.sqlite3");

    let output = run(&[
        "rule-pack",
        "install",
        "--db",
        &store.to_string_lossy(),
        &pack_path.to_string_lossy(),
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout(&output).contains("rulepack.e2e"));

    let output = run(&[
        "rule-pack",
        "list",
        "--db",
        &store.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(code(&output), 0);
    let listed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(listed[0]["id"], "rulepack.e2e");
    assert_eq!(listed[0]["ruleCount"], 1);

    // Disable for default application, then select explicitly: explicit
    // selection applies the pack as stored, enabled or not.
    let output = run(&[
        "rule-pack",
        "disable",
        "--db",
        &store.to_string_lossy(),
        "rulepack.e2e",
    ]);
    assert_eq!(code(&output), 0);

    let project = rule_pack_project();
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--rule-pack",
        "rulepack.e2e",
        "--rule-pack-db",
        &store.to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["ruleId"] == "rulepack.e2e/source.e2e-marker"));

    // A selected id that is not installed fails loudly instead of scanning
    // without the rules the caller asked for.
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--rule-pack",
        "rulepack.absent",
        "--rule-pack-db",
        &store.to_string_lossy(),
    ]);
    assert_eq!(code(&output), 3);
    assert!(String::from_utf8_lossy(&output.stderr).contains("rulepack.absent"));
}

/// Serve OSV-shaped ecosystem dumps over a local HTTP server so the advisory
/// database build runs end to end without touching the network.
struct DumpServer {
    address: std::net::SocketAddr,
}

impl DumpServer {
    fn start(zip: Vec<u8>) -> Self {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut request = [0u8; 4096];
                let read = stream.read(&mut request).unwrap_or(0);
                let head = String::from_utf8_lossy(&request[..read]);
                // Only the request line matters; every ecosystem path serves
                // the same fixture archive.
                if !head.starts_with("GET ") {
                    continue;
                }
                let body = zip.clone();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&body);
            }
        });
        Self { address }
    }

    fn base(&self) -> String {
        format!("http://{}", self.address)
    }
}

fn fixture_dump_zip() -> Vec<u8> {
    let advisory = serde_json::json!({
        "id": "GHSA-e2e-fixture",
        "summary": "e2e fixture advisory",
        "aliases": ["CVE-2099-1234"],
        "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        "affected": [{
            "package": { "ecosystem": "npm", "name": "example" },
            "ranges": [{ "type": "SEMVER",
                "events": [{"introduced": "0"}, {"fixed": "2.0.0"}] }]
        }]
    })
    .to_string();
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer
        .start_file(
            "GHSA-e2e-fixture.json".to_string(),
            zip::write::SimpleFileOptions::default(),
        )
        .expect("zip member");
    std::io::Write::write_all(&mut writer, advisory.as_bytes()).expect("zip body");
    writer.finish().expect("zip").into_inner()
}

#[test]
fn advisory_database_supports_offline_dependency_matching() {
    let server = DumpServer::start(fixture_dump_zip());
    let workspace = tempfile::tempdir().expect("workspace");
    let db = workspace.path().join("advisories.sqlite3");

    let output = run(&[
        "advisory-db",
        "update",
        "--db",
        &db.to_string_lossy(),
        "--source",
        &server.base(),
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("npm:"), "{stderr}");

    // Status reports coverage over the built database.
    let output = run(&[
        "advisory-db",
        "status",
        "--db",
        &db.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(code(&output), 0);
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(status["ecosystems"].as_array().unwrap().len() >= 8);
    assert_eq!(status["advisories"], 1);

    // A lockfile project scans offline against the database: the fixture
    // advisory affects example@1.0.0.
    let project = tempfile::tempdir().expect("project");
    std::fs::create_dir_all(project.path()).expect("project dir");
    std::fs::write(
        project.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"}}}"#,
    )
    .expect("lockfile");
    let output = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--advisory-db",
        &db.to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["summary"]["advisorySource"], "local-db");
    let vulnerabilities = document["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 1);
    assert_eq!(vulnerabilities[0]["id"], "GHSA-e2e-fixture");
    assert_eq!(
        vulnerabilities[0]["fixedVersions"],
        serde_json::json!(["2.0.0"])
    );
    assert_eq!(vulnerabilities[0]["packageName"], "example");
}

fn debian_image_tar(dir: &std::path::Path) -> std::path::PathBuf {
    // A saved-image shape: os-release naming the distribution, plus its dpkg
    // database — the OS-package layer the native scanner now reads.
    let mut builder = tar::Builder::new(Vec::new());
    let mut add = |path: &str, body: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_cksum();
        builder
            .append_data(&mut header, path, body)
            .expect("image member");
    };
    add(
        "etc/os-release",
        b"ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
    );
    add(
        "var/lib/dpkg/status",
        b"Package: libc6\nSource: glibc\nVersion: 2.36-9+deb12u3\nStatus: install ok installed\n",
    );
    let path = dir.join("debian12.tar");
    std::fs::write(&path, builder.into_inner().expect("image tar")).expect("write image");
    path
}

fn debian_dump_zip() -> Vec<u8> {
    let advisory = serde_json::json!({
        "id": "CVE-2099-2222",
        "aliases": ["GHSA-image-fixture"],
        "summary": "image e2e fixture advisory",
        "severity": [{ "type": "CVSS_V3",
            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        "affected": [{
            // OSV files Debian advisories under the source package.
            "package": { "ecosystem": "Debian:12", "name": "glibc" },
            "ranges": [{ "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "2.40.0-1"}] }]
        }]
    })
    .to_string();
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer
        .start_file(
            "CVE-2099-2222.json".to_string(),
            zip::write::SimpleFileOptions::default(),
        )
        .expect("zip member");
    std::io::Write::write_all(&mut writer, advisory.as_bytes()).expect("zip body");
    writer.finish().expect("zip").into_inner()
}

#[test]
fn image_scans_answer_distro_packages_offline_from_the_advisory_database() {
    let server = DumpServer::start(debian_dump_zip());
    let workspace = tempfile::tempdir().expect("workspace");
    let db = workspace.path().join("advisories.sqlite3");
    let output = run(&[
        "advisory-db",
        "update",
        "--db",
        &db.to_string_lossy(),
        "--source",
        &server.base(),
        "--ecosystem",
        "Debian:12",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let image = debian_image_tar(workspace.path());
    let output = run(&[
        "image",
        &image.to_string_lossy(),
        "--advisory-db",
        &db.to_string_lossy(),
        "--offline",
        "--format",
        "json",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["kind"], "image");

    let libc6 = document["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["product"] == "libc6")
        .expect("libc6 component from the dpkg database");
    let vulnerabilities = libc6["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 1);
    assert_eq!(vulnerabilities[0]["cveId"], "CVE-2099-2222");
    assert_eq!(vulnerabilities[0]["severity"], "critical");
    assert_eq!(vulnerabilities[0]["fixedIn"], "2.40.0-1");
    // No CPE-keyed components exist here, and a database was supplied, so an
    // offline run has nothing to apologize for.
    assert!(
        !document["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().unwrap().contains("NVD")),
        "unexpected notes: {:?}",
        document["notes"]
    );

    // --fail-on critical gates on the database answer.
    let output = run(&[
        "image",
        &image.to_string_lossy(),
        "--advisory-db",
        &db.to_string_lossy(),
        "--offline",
        "--fail-on",
        "critical",
    ]);
    assert_eq!(code(&output), 1);
}

/// A minimal OCI/Docker v2 registry: bearer challenge, token endpoint,
/// manifest index → platform manifest, digest-verified blobs. Enough of the
/// protocol to exercise the real client end to end without the network.
struct FakeRegistry {
    address: std::net::SocketAddr,
}

impl FakeRegistry {
    fn start(index: Vec<u8>, manifest: Vec<u8>, layers: Vec<Vec<u8>>) -> Self {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let address = listener.local_addr().expect("address");
        let index_digest = sha256_hex(&index);
        let layer_digests: Vec<String> = layers.iter().map(|bytes| sha256_hex(bytes)).collect();
        let manifest_digest = sha256_hex(&manifest);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                // Read until the end of the request head.
                loop {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => {
                            head.extend_from_slice(&byte);
                            if head.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                let head = String::from_utf8_lossy(&head);
                let request_line = head.lines().next().unwrap_or_default().to_string();
                let path = request_line.split(' ').nth(1).unwrap_or("/").to_string();
                let has_bearer = head.to_ascii_lowercase().contains("authorization: bearer");

                let index = index.clone();
                let manifest = manifest.clone();
                let layers = layers.clone();
                let layer_digests = layer_digests.clone();
                let (status, headers, body): (u16, Vec<String>, Vec<u8>) = if path == "/v2/" {
                    (
                        401,
                        vec![
                            r#"Www-Authenticate: Bearer realm="http://TOKEN/token",service="local""#.replace("TOKEN", &format!("127.0.0.1:{}", address.port())),
                            "Content-Type: application/json".into(),
                        ],
                        br#"{"errors":[{"code":"UNAUTHORIZED"}]}"#.to_vec(),
                    )
                } else if path.starts_with("/token") {
                    (
                        200,
                        vec!["Content-Type: application/json".into()],
                        br#"{"token":"fake-token"}"#.to_vec(),
                    )
                } else if !has_bearer {
                    (
                        401,
                        vec!["Content-Type: application/json".into()],
                        br#"{"errors":[{"code":"UNAUTHORIZED"}]}"#.to_vec(),
                    )
                } else if path == "/v2/my/app/manifests/1.0" {
                    (
                        200,
                        vec![
                            "Content-Type: application/vnd.docker.distribution.manifest.list.v2+json".into(),
                            format!("Docker-Content-Digest: sha256:{index_digest}"),
                        ],
                        index,
                    )
                } else if path == format!("/v2/my/app/manifests/sha256:{manifest_digest}") {
                    (
                        200,
                        vec![
                            "Content-Type: application/vnd.docker.distribution.manifest.v2+json"
                                .into(),
                            format!("Docker-Content-Digest: sha256:{manifest_digest}"),
                        ],
                        manifest,
                    )
                } else if let Some(position) = layer_digests
                    .iter()
                    .position(|digest| path == format!("/v2/my/app/blobs/sha256:{digest}"))
                {
                    (
                        200,
                        vec!["Content-Type: application/octet-stream".into()],
                        layers[position].clone(),
                    )
                } else {
                    (
                        404,
                        vec!["Content-Type: application/json".into()],
                        br#"{"errors":[{"code":"MANIFEST_UNKNOWN"}]}"#.to_vec(),
                    )
                };
                let header_text = headers.join("\r\n");
                let response = format!(
                    "HTTP/1.1 {status} X\r\n{header_text}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });
        Self { address }
    }

    fn reference(&self) -> String {
        format!("127.0.0.1:{}/my/app:1.0", self.address.port())
    }
}

// The fake registry's serving loop re-binds the fixtures per connection;
// keeping clones alive for every branch requires them outside the closure.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(bytes))
}

fn gzip_layer(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (path, body) in members {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_cksum();
        builder
            .append_data(&mut header, path, *body)
            .expect("layer member");
    }
    let tar = builder.into_inner().expect("layer tar");
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    std::io::Write::write_all(&mut encoder, &tar).expect("gzip");
    encoder.finish().expect("gzip layer")
}

#[test]
fn registry_references_are_pulled_and_scanned_offline() {
    // Layer 1: the base — distribution identity and its dpkg database.
    let base = gzip_layer(&[
        (
            "etc/os-release",
            b"ID=debian\nVERSION_ID=\"12\"\nVERSION_CODENAME=bookworm\n",
        ),
        (
            "var/lib/dpkg/status",
            b"Package: libc6\nSource: glibc\nVersion: 2.36-9+deb12u3\nStatus: install ok installed\n",
        ),
    ]);
    // Layer 2: the app — a fat-JAR's library with embedded coordinates.
    let inner_jar = {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer
            .start_file(
                "META-INF/maven/org.example/library/pom.properties".to_string(),
                zip::write::SimpleFileOptions::default(),
            )
            .expect("jar member");
        std::io::Write::write_all(
            &mut writer,
            b"groupId=org.example\nartifactId=library\nversion=1.2.3\n",
        )
        .expect("properties");
        writer.finish().expect("jar").into_inner()
    };
    let app = gzip_layer(&[("app/lib/library.jar", &inner_jar)]);

    let host_arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let manifest = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
        "config": { "mediaType": "application/vnd.docker.container.image.v1+json",
                    "digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
                    "size": 2 },
        "layers": [
            { "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
              "digest": format!("sha256:{}", sha256_hex(&base)), "size": base.len() },
            { "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
              "digest": format!("sha256:{}", sha256_hex(&app)), "size": app.len() },
        ]
    })
    .to_string()
    .into_bytes();
    let index = serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
        "manifests": [{
            "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
            "digest": format!("sha256:{}", sha256_hex(&manifest)),
            "size": manifest.len(),
            "platform": { "os": "linux", "architecture": host_arch },
        }]
    })
    .to_string()
    .into_bytes();

    let registry = FakeRegistry::start(index, manifest, vec![base, app]);

    // The advisory database with a Debian:12 record for the base layer.
    let server = DumpServer::start(debian_dump_zip());
    let workspace = tempfile::tempdir().expect("workspace");
    let db = workspace.path().join("advisories.sqlite3");
    let output = run(&[
        "advisory-db",
        "update",
        "--db",
        &db.to_string_lossy(),
        "--source",
        &server.base(),
        "--ecosystem",
        "Debian:12",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = run(&[
        "image",
        &registry.reference(),
        "--advisory-db",
        &db.to_string_lossy(),
        "--offline",
        "--format",
        "json",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(document["kind"], "image");
    let components = document["components"].as_array().unwrap();

    let libc6 = components
        .iter()
        .find(|component| component["product"] == "libc6")
        .expect("dpkg package from the pulled base layer");
    let vulnerabilities = libc6["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 1);
    assert_eq!(vulnerabilities[0]["cveId"], "CVE-2099-2222");
    // Findings name the registry reference and the layer they came from.
    let path = libc6["paths"][0].as_str().unwrap();
    assert!(
        path.starts_with("127.0.0.1:")
            && path.contains("/my/app:1.0@")
            && path.contains("layer-0000.tar!/var/lib/dpkg/status"),
        "path {path:?}"
    );

    let library = components
        .iter()
        .find(|component| component["product"] == "org.example:library")
        .expect("maven coordinates from the app layer");
    assert_eq!(library["version"], "1.2.3");
}

#[test]
fn rule_packs_install_from_a_feed_and_apply_by_selection() {
    // Build the real fixture pack on disk, then serve it as a feed: an
    // index plus a digest-verified zip of pack.toml and its fixtures.
    let staging = tempfile::tempdir().expect("staging");
    rule_pack_fixture(staging.path());
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for name in ["pack.toml", "positive.txt", "negative.txt"] {
        writer
            .start_file(name.to_string(), zip::write::SimpleFileOptions::default())
            .expect("zip member");
        let bytes = std::fs::read(staging.path().join(name)).expect("fixture file");
        std::io::Write::write_all(&mut writer, &bytes).expect("zip body");
    }
    let pack_zip = writer.finish().expect("pack zip").into_inner();
    let pack_sha = {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(&pack_zip))
    };
    let index = serde_json::json!({
        "schemaVersion": 1,
        "packs": [{
            "id": "rulepack.e2e",
            "version": "1.0.0",
            "file": "rulepack.e2e-1.0.0.zip",
            "sha256": pack_sha,
        }]
    })
    .to_string();

    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                match stream.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => {
                        head.extend_from_slice(&byte);
                        if head.ends_with(b"\r\n\r\n") {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            let path = String::from_utf8_lossy(&head)
                .lines()
                .next()
                .unwrap_or_default()
                .split(' ')
                .nth(1)
                .unwrap_or("/")
                .to_string();
            let (content_type, body) = if path.ends_with(".zip") {
                ("application/zip", pack_zip.clone())
            } else {
                ("application/json", index.as_bytes().to_vec())
            };
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
            let _ = stream.write_all(&body);
            let _ = stream.flush();
        }
    });

    let workspace = tempfile::tempdir().expect("workspace");
    let store = workspace.path().join("packs.sqlite3");
    let feed = format!("http://127.0.0.1:{}/index.json", address.port());

    let output = run(&[
        "rule-pack",
        "update",
        "--db",
        &store.to_string_lossy(),
        "--feed",
        &feed,
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("rulepack.e2e installed from the feed"),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );

    // The fed pack behaves exactly like a hand-installed one.
    let output = run(&[
        "scan",
        &rule_pack_project().path().to_string_lossy(),
        "--rule-pack",
        "rulepack.e2e",
        "--rule-pack-db",
        &store.to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["ruleId"] == "rulepack.e2e/source.e2e-marker"));

    // A second update at the same version skips; an unknown --only id errors.
    let output = run(&[
        "rule-pack",
        "update",
        "--db",
        &store.to_string_lossy(),
        "--feed",
        &feed,
    ]);
    assert_eq!(code(&output), 0);
    assert!(String::from_utf8_lossy(&output.stdout).contains("skipped"));
    let output = run(&[
        "rule-pack",
        "update",
        "--db",
        &store.to_string_lossy(),
        "--feed",
        &feed,
        "--only",
        "rulepack.absent",
    ]);
    assert_eq!(code(&output), 3);
    assert!(String::from_utf8_lossy(&output.stderr).contains("rulepack.absent"));
}

#[test]
fn vex_claims_import_trust_and_suggest_from_the_command_line() {
    // A dependency run to map claims against: the npm/example fixture from
    // the local advisory-dump server.
    let server = DumpServer::start(fixture_dump_zip());
    let workspace = tempfile::tempdir().expect("workspace");
    let db = workspace.path().join("runs.sqlite3");
    let project = tempfile::tempdir().expect("project");
    std::fs::create_dir_all(project.path()).expect("project dir");
    std::fs::write(
        project.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"}}}"#,
    )
    .expect("lockfile");
    // Build the advisory database the dependency scan will answer from.
    let adv = workspace.path().join("advisories.sqlite3");
    let output = run(&[
        "advisory-db",
        "update",
        "--db",
        &adv.to_string_lossy(),
        "--source",
        &server.base(),
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--db",
        &db.to_string_lossy(),
        "--advisory-db",
        &adv.to_string_lossy(),
        "--offline",
        "--format",
        "json",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let scan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let run_id = scan["summary"]["runId"].as_str().unwrap().to_string();

    // Import an OpenVEX document marking the fixture advisory not affected
    // for exactly this package identity.
    let vex = serde_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.com/vex/e2e",
        "statements": [{
            "vulnerability": { "name": "CVE-2099-1234" },
            "products": [{ "@id": "pkg:npm/example@1.0.0" }],
            "status": "not_affected",
            "justification": "vulnerable_code_not_present"
        }]
    });
    let vex_path = workspace.path().join("doc.openvex.json");
    std::fs::write(&vex_path, serde_json::to_string(&vex).unwrap()).expect("write vex");

    let output = run(&[
        "import",
        "--db",
        &db.to_string_lossy(),
        &vex_path.to_string_lossy(),
        "--json",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let imported: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(imported["claims"], 1);
    let sha = imported["contentSha256"].as_str().unwrap().to_string();

    // Untrusted: the document is summarized, not consulted.
    let output = run(&[
        "vex",
        "suggest",
        "--db",
        &db.to_string_lossy(),
        "--run",
        &run_id,
    ]);
    assert_eq!(code(&output), 0);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("no suggestions"), "{text}");
    assert!(text.contains("untrusted document"), "{text}");

    // Trust it; the exact-identity claim becomes a suggestion.
    let output = run(&[
        "vex",
        "trust",
        "--db",
        &db.to_string_lossy(),
        "--sha",
        &sha,
        "--by",
        "henry",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = run(&[
        "vex",
        "suggest",
        "--db",
        &db.to_string_lossy(),
        "--run",
        &run_id,
    ]);
    assert_eq!(code(&output), 0);
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("GHSA-e2e-fixture"), "{text}");
    assert!(text.contains("example@1.0.0"), "{text}");
    assert!(text.contains("a suggestion, not a decision"), "{text}");
}

// -------------------------------------------------------------- compliance

const CLAIM_BOUNDARY: &str =
    "Evidence readiness only - not certification, legal advice, or a conformity determination.";

/// A project assessed against SOC 2 and the OWASP Top 10 using evidence the
/// CLI itself produced: a completed dependency run stored in `db`, plus the
/// two vendor documents SOC 2 CC9 looks for. CC9 is therefore fully
/// supported by run and file evidence, and the rest are honest gaps.
struct ComplianceFixture {
    project: tempfile::TempDir,
    _storage: tempfile::TempDir,
    db: PathBuf,
    run_id: String,
    soc2: serde_json::Value,
    owasp: serde_json::Value,
}

impl ComplianceFixture {
    fn db(&self) -> String {
        self.db.to_string_lossy().into_owned()
    }
}

fn assessed_project() -> ComplianceFixture {
    let project = empty_dependency_project();
    std::fs::create_dir_all(project.path().join("docs")).unwrap();
    std::fs::write(
        project.path().join("docs/vendor-risk-assessment.md"),
        "# Vendor risk assessment\n\nEvery new supplier is scored before a contract is signed.\n",
    )
    .unwrap();
    std::fs::write(
        project.path().join("docs/vendor-monitoring.md"),
        "# Vendor monitoring\n\nSuppliers are reviewed again each quarter by the security team.\n",
    )
    .unwrap();
    let storage = tempfile::tempdir().unwrap();
    let db = storage.path().join("private/findings.sqlite");
    let deps = run(&[
        "deps",
        &project.path().to_string_lossy(),
        "--offline",
        "--db",
        &db.to_string_lossy(),
        "--format",
        "json",
        "--quiet",
    ]);
    assert_eq!(code(&deps), 0, "{}", stderr(&deps));
    let deps: serde_json::Value = serde_json::from_slice(&deps.stdout).unwrap();
    let run_id = deps["summary"]["runId"].as_str().unwrap().to_owned();

    let assessed = run(&[
        "compliance",
        "assess",
        &project.path().to_string_lossy(),
        "--db",
        &db.to_string_lossy(),
        "--profile",
        "soc-2-tsc",
        "--profile",
        "owasp-top-10-2021",
        "--organization",
        "Example Corp",
        "--assessor",
        "Dana Reviewer",
        "--json",
    ]);
    assert_eq!(code(&assessed), 0, "{}", stderr(&assessed));
    let assessments: Vec<serde_json::Value> = serde_json::from_slice(&assessed.stdout).unwrap();
    assert_eq!(assessments.len(), 2, "one immutable assessment per profile");
    let [soc2, owasp] = <[serde_json::Value; 2]>::try_from(assessments).unwrap();
    assert_eq!(soc2["profileId"], "soc-2-tsc");
    assert_eq!(owasp["profileId"], "owasp-top-10-2021");
    ComplianceFixture {
        project,
        _storage: storage,
        db,
        run_id,
        soc2,
        owasp,
    }
}

fn control<'a>(assessment: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
    assessment["controls"]
        .as_array()
        .unwrap()
        .iter()
        .find(|control| control["controlId"] == id)
        .unwrap_or_else(|| panic!("control {id} missing"))
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[test]
fn compliance_profiles_list_every_framework_with_the_claim_boundary() {
    let text = run(&["compliance", "profiles"]);
    assert_eq!(code(&text), 0);
    let listing = stdout(&text);
    for id in [
        "soc-2-tsc",
        "owasp-top-10-2021",
        "gdpr",
        "iso-iec-27001-2022",
    ] {
        assert!(listing.contains(id), "profiles omit {id}: {listing}");
    }
    assert!(listing.contains("Evidence readiness, not certification."));

    let json = run(&["compliance", "profiles", "--json"]);
    assert_eq!(code(&json), 0);
    let profiles: Vec<serde_json::Value> = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(profiles.len(), 14);
    for profile in &profiles {
        assert!(!profile["controls"].as_array().unwrap().is_empty());
        assert!(
            profile["disclaimer"].as_str().unwrap().contains("not"),
            "{profile}"
        );
    }
}

#[test]
fn compliance_assessment_counts_stored_source_scans_as_evidence() {
    // Source runs are labelled with the project's display name, not its
    // path; the assessment must still recognise them as this project's.
    let project = tempfile::tempdir().unwrap();
    std::fs::write(project.path().join("app.py"), "print('hello')\n").unwrap();
    let storage = tempfile::tempdir().unwrap();
    let db = storage.path().join("private/findings.sqlite");
    let db = db.to_string_lossy();
    let scan = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--db",
        &db,
        "--quiet",
    ]);
    assert_eq!(code(&scan), 0, "{}", stderr(&scan));
    let listed = run(&[
        "runs", "--db", &db, "--kind", "source", "--limit", "1", "--json",
    ]);
    assert_eq!(code(&listed), 0, "{}", stderr(&listed));
    let runs: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    let source_run = runs[0]["id"]
        .as_str()
        .expect("stored source run")
        .to_owned();

    let assessed = run(&[
        "compliance",
        "assess",
        &project.path().to_string_lossy(),
        "--db",
        &db,
        "--profile",
        "owasp-top-10-2021",
        "--organization",
        "Example Corp",
        "--assessor",
        "Dana Reviewer",
        "--json",
    ]);
    assert_eq!(code(&assessed), 0, "{}", stderr(&assessed));
    let assessments: Vec<serde_json::Value> = serde_json::from_slice(&assessed.stdout).unwrap();
    let cites_source_run = assessments[0]["controls"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|control| control["evidence"].as_array().unwrap())
        .any(|item| item["kind"] == "run" && item["locator"] == source_run.as_str());
    assert!(
        cites_source_run,
        "the stored source scan must count as evidence: {}",
        assessments[0]
    );

    // A scan of another directory is not this project's evidence.
    let other = tempfile::tempdir().unwrap();
    let assessed_other = run(&[
        "compliance",
        "assess",
        &other.path().to_string_lossy(),
        "--db",
        &db,
        "--profile",
        "owasp-top-10-2021",
        "--organization",
        "Example Corp",
        "--assessor",
        "Dana Reviewer",
        "--json",
    ]);
    assert_eq!(code(&assessed_other), 0, "{}", stderr(&assessed_other));
    assert!(!String::from_utf8_lossy(&assessed_other.stdout).contains(&source_run));
}

/// The scan is not the evidence; what it found is. A dismissal in the project
/// policy is a recorded decision, so it reopens the control.
#[test]
fn compliance_controls_fail_on_open_findings_and_respect_the_project_policy() {
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("app.py"),
        "import os\nfrom flask import request\n\ndef run():\n    os.system('ping ' + request.args.get('host'))\n",
    )
    .unwrap();
    std::fs::create_dir_all(project.path().join("docs")).unwrap();
    std::fs::write(
        project.path().join("docs/input-validation.md"),
        "# Input validation\n\nAll request parameters are checked against an allowlist first.\n",
    )
    .unwrap();
    let storage = tempfile::tempdir().unwrap();
    let db = storage.path().join("private/findings.sqlite");
    let db = db.to_string_lossy().into_owned();
    let path = project.path().to_string_lossy().into_owned();
    let scan = || run(&["scan", &path, "--db", &db, "--quiet"]);
    let injection = || {
        let assessed = run(&[
            "compliance",
            "assess",
            &path,
            "--db",
            &db,
            "--profile",
            "owasp-top-10-2021",
            "--organization",
            "Example Corp",
            "--assessor",
            "Dana Reviewer",
            "--json",
        ]);
        assert_eq!(code(&assessed), 0, "{}", stderr(&assessed));
        let assessments: Vec<serde_json::Value> = serde_json::from_slice(&assessed.stdout).unwrap();
        control(&assessments[0], "owasp-a03").clone()
    };

    let before = scan();
    let text = stdout(&before);
    assert!(text.contains("finding(s):"), "{text}");
    let a03 = injection();
    assert_eq!(a03["automatedStatus"], "gap", "{a03}");
    assert_eq!(a03["evidence"][0]["kind"], "open finding");
    assert!(a03["evidence"][0]["locator"]
        .as_str()
        .unwrap()
        .contains("app.py:5"));

    let rules: Vec<serde_json::Value> = {
        let json = run(&["scan", &path, "--db", &db, "--quiet", "--format", "json"]);
        let json: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| finding["ruleId"].clone())
            .collect()
    };
    let entries: Vec<_> = rules
        .iter()
        .map(|rule| {
            serde_json::json!({
                "kind": "suppression", "ruleId": rule, "pathPattern": "app.py",
                "state": "suppressed", "reason": "Internal diagnostics page"
            })
        })
        .collect();
    std::fs::create_dir_all(project.path().join(".oxaudit")).unwrap();
    std::fs::write(
        project.path().join(".oxaudit/policy.json"),
        serde_json::json!({ "version": 1, "entries": entries }).to_string(),
    )
    .unwrap();

    let after = stdout(&scan());
    assert!(after.starts_with("No open findings in"), "{after}");
    assert!(after.contains("dismissed by review or project policy (not gating)"));
    assert!(!after.contains("finding(s):"), "{after}");
    assert!(!after.contains("app.py"), "{after}");
    let listed = stdout(&run(&[
        "scan",
        &path,
        "--db",
        &db,
        "--quiet",
        "--show-dismissed",
    ]));
    assert!(
        listed.contains("dismissed (suppressed): Internal diagnostics page"),
        "{listed}"
    );
    let a03 = injection();
    assert_eq!(a03["automatedStatus"], "supported", "{a03}");
    assert!(a03["rationale"]
        .as_str()
        .unwrap()
        .contains("dismissed by a recorded decision"));
}

#[test]
fn report_writes_every_format_from_stored_scans_and_needs_one_first() {
    let project = tempfile::tempdir().unwrap();
    let secret = "ghp_16C7e42F292c6912E7710c838347Ae178B4a";
    std::fs::write(
        project.path().join("app.py"),
        format!("import os\ntoken = \"{secret}\"\n\ndef run(request):\n    os.system('ping ' + request.args.get('host'))\n"),
    )
    .unwrap();
    let storage = tempfile::tempdir().unwrap();
    let db = storage.path().join("private/findings.sqlite");
    let db = db.to_string_lossy().into_owned();
    let path = project.path().to_string_lossy().into_owned();
    let write = |format: &str, output: &Path| {
        run(&[
            "report",
            &path,
            "--db",
            &db,
            "--format",
            format,
            "--output",
            &output.to_string_lossy(),
            "--prepared-by",
            "Dana Reviewer",
        ])
    };

    let empty = write("html", &storage.path().join("none.html"));
    assert_eq!(code(&empty), 2, "{}", stderr(&empty));
    assert!(stderr(&empty).contains("holds no completed scan"));
    assert!(!storage.path().join("none.html").exists());

    assert_eq!(code(&run(&["scan", &path, "--db", &db, "--quiet"])), 0);
    for (format, start) in [
        ("pdf", "%PDF"),
        ("html", "<!doctype html>"),
        ("markdown", "# Security findings"),
        ("csv", "severity,type,status"),
        ("json", "{"),
    ] {
        let output = storage.path().join(format!("report.{format}"));
        let written = write(format, &output);
        assert_eq!(code(&written), 0, "{}", stderr(&written));
        let bytes = std::fs::read(&output).unwrap();
        assert!(bytes.starts_with(start.as_bytes()), "{format}");
        let text = String::from_utf8_lossy(&bytes);
        assert!(!text.contains(secret), "{format} must not leak the token");
        if format != "pdf" {
            assert!(text.contains("app.py:5"), "{format}: {text}");
        }
    }
}

#[test]
fn compliance_assessment_counts_cli_runs_and_project_files_as_evidence() {
    let fixture = assessed_project();
    let db = fixture.db();
    let cc9 = control(&fixture.soc2, "soc-cc9");
    assert_eq!(cc9["automatedStatus"], "supported", "{cc9}");
    let evidence = cc9["evidence"].as_array().unwrap();
    assert!(
        evidence
            .iter()
            .any(|item| item["kind"] == "run" && item["locator"] == fixture.run_id.as_str()),
        "the stored dependency run must count as evidence: {cc9}"
    );
    let document = evidence
        .iter()
        .find(|item| item["locator"] == "docs/vendor-risk-assessment.md")
        .expect("vendor document is evidence");
    assert_eq!(document["contentSha256"].as_str().unwrap().len(), 64);
    // Nothing on disk speaks to SOC 2 CC1; it stays a gap rather than being
    // credited for unrelated evidence.
    assert_eq!(control(&fixture.soc2, "soc-cc1")["automatedStatus"], "gap");
    assert!(fixture.soc2["disclaimer"]
        .as_str()
        .unwrap()
        .contains("not a SOC 2 report"));

    let listed = run(&["compliance", "list", "--db", &db, "--json"]);
    assert_eq!(code(&listed), 0);
    let listed: Vec<serde_json::Value> = serde_json::from_slice(&listed.stdout).unwrap();
    let ids = listed
        .iter()
        .map(|assessment| assessment["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&fixture.soc2["id"].as_str().unwrap()));
    assert!(ids.contains(&fixture.owasp["id"].as_str().unwrap()));

    let text = run(&["compliance", "list", "--db", &db]);
    assert_eq!(code(&text), 0);
    assert!(stdout(&text).ends_with(&format!("{CLAIM_BOUNDARY}\n")));

    let shown = run(&[
        "compliance",
        "show",
        "--db",
        &db,
        "--latest",
        "--profile",
        "soc-2-tsc",
    ]);
    assert_eq!(code(&shown), 0, "{}", stderr(&shown));
    let shown = stdout(&shown);
    assert!(shown.contains(fixture.soc2["id"].as_str().unwrap()));
    assert!(shown.contains(fixture.soc2["disclaimer"].as_str().unwrap()));
    assert!(shown.contains("[soc-cc9]"));
    assert!(shown.contains(&format!("evidence run {}", fixture.run_id)));
    assert!(shown.ends_with(&format!("{CLAIM_BOUNDARY}\n")));

    let view = run(&[
        "compliance",
        "show",
        "--db",
        &db,
        "--assessment",
        fixture.owasp["id"].as_str().unwrap(),
        "--json",
    ]);
    assert_eq!(code(&view), 0);
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    assert_eq!(view["assessment"], fixture.owasp);
    assert_eq!(view["reviews"], serde_json::json!([]));
}

#[test]
fn compliance_reports_every_format_with_the_claim_boundary_and_a_receipt() {
    use sha2::Digest;

    let fixture = assessed_project();
    let db = fixture.db();
    let soc2_id = fixture.soc2["id"].as_str().unwrap();
    let out = tempfile::tempdir().unwrap();

    // Before any reviewer decision, the report says so on stderr.
    let unreviewed = out.path().join("unreviewed.csv");
    let output = run(&[
        "compliance",
        "report",
        "--db",
        &db,
        "--assessment",
        soc2_id,
        "--format",
        "csv",
        "--output",
        &unreviewed.to_string_lossy(),
    ]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stderr(&output).contains("No human review decisions are recorded"));
    assert!(stdout(&output).ends_with(&format!("{CLAIM_BOUNDARY}\n")));

    let review = run(&[
        "compliance",
        "review",
        "--db",
        &db,
        "--assessment",
        soc2_id,
        "--control",
        "soc-cc1",
        "--status",
        "not-applicable",
        "--note",
        "Governance is covered by the parent company's programme.",
        "--by",
        "Dana Reviewer",
        "--json",
    ]);
    assert_eq!(code(&review), 0, "{}", stderr(&review));
    let review: serde_json::Value = serde_json::from_slice(&review.stdout).unwrap();
    assert_eq!(review["status"], "notApplicable");
    assert_eq!(review["controlId"], "soc-cc1");

    for (format, file) in [
        ("pdf", "report.pdf"),
        ("html", "report.html"),
        ("markdown", "report.md"),
        ("csv", "report.csv"),
        ("json", "report.json"),
    ] {
        let path = out.path().join(file);
        let output = run(&[
            "compliance",
            "report",
            "--db",
            &db,
            "--latest",
            "--profile",
            "soc-2-tsc",
            "--format",
            format,
            "--output",
            &path.to_string_lossy(),
            "--json",
        ]);
        assert_eq!(code(&output), 0, "{format}: {}", stderr(&output));
        assert!(
            !stderr(&output).contains("No human review decisions"),
            "{format}: a reviewed assessment must not warn"
        );
        let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        assert_eq!(receipt["assessmentId"], soc2_id);
        assert_eq!(receipt["outputPath"], path.to_string_lossy().as_ref());
        assert_eq!(
            receipt["contentSha256"],
            hex::encode(sha2::Sha256::digest(&bytes)),
            "{format}: the receipt must hash exactly what was written"
        );
        assert_eq!(receipt["metadata"]["classification"], "Confidential");
        assert_eq!(receipt["metadata"]["organization"], "Example Corp");
        let content = String::from_utf8_lossy(&bytes);
        match format {
            "pdf" => {
                assert!(bytes.starts_with(b"%PDF"));
                let pdf =
                    printpdf::PdfDocument::parse(&bytes, &Default::default(), &mut Vec::new())
                        .expect("a parseable PDF");
                let text = pdf
                    .pages
                    .iter()
                    .flat_map(|page| page.extract_text(&pdf.resources))
                    .collect::<Vec<_>>()
                    .join("\n");
                assert!(text.contains("not certification"), "{text}");
                assert!(text.contains("SOC 2 Trust Services Criteria"), "{text}");
            }
            "html" => {
                assert!(content.starts_with("<!doctype html>"));
                assert!(content.contains("Evidence coverage is not certification"));
                assert!(content.contains("Dana Reviewer"));
            }
            "markdown" => {
                assert!(content.starts_with("# SOC 2 Trust Services Criteria"));
                assert!(content.contains("**Readiness boundary:**"));
            }
            "csv" => {
                let mut lines = content.lines();
                assert!(lines.next().unwrap().ends_with(",claim_boundary"));
                let rows = lines.collect::<Vec<_>>();
                assert_eq!(rows.len(), 10, "one row per SOC 2 control");
                assert!(rows
                    .iter()
                    .all(|row| row.ends_with(&format!("\"{CLAIM_BOUNDARY}\""))));
                let cc1 = rows
                    .iter()
                    .find(|row| row.starts_with("\"soc-cc1\""))
                    .unwrap();
                assert!(cc1.contains("\"notApplicable\""), "{cc1}");
            }
            "json" => {
                let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(report["claimBoundary"], CLAIM_BOUNDARY);
                assert_eq!(report["assessment"]["id"], soc2_id);
                assert_eq!(report["reviews"][0]["controlId"], "soc-cc1");
                assert!(report["assessment"]["sourceUrl"].is_string());
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn compliance_report_honors_report_studio_disclosure_options() {
    let fixture = assessed_project();
    let out = tempfile::tempdir().unwrap();
    // A relative --output lands in the working directory and the receipt
    // records the absolute path, as the desktop's save dialog would.
    let output = cli()
        .current_dir(out.path())
        .args([
            "compliance",
            "report",
            "--db",
            &fixture.db(),
            "--assessment",
            fixture.soc2["id"].as_str().unwrap(),
            "--format",
            "json",
            "--output",
            "minimal.json",
            "--title",
            "Vendor programme readiness",
            "--classification",
            "Internal",
            "--no-evidence",
            "--no-reviews",
            "--no-references",
            "--json",
            "--quiet",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(
        output.stderr.is_empty(),
        "--quiet silences warnings: {}",
        stderr(&output)
    );
    let receipt: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let recorded = Path::new(receipt["outputPath"].as_str().unwrap());
    assert!(recorded.is_absolute());
    assert!(recorded.ends_with("minimal.json"));
    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(out.path().join("minimal.json")).unwrap()).unwrap();
    assert_eq!(report["report"]["title"], "Vendor programme readiness");
    assert_eq!(report["report"]["classification"], "Internal");
    assert_eq!(report["reviews"], serde_json::json!([]));
    assert!(report["assessment"]["sourceUrl"].is_null());
    assert!(report["assessment"]["controls"]
        .as_array()
        .unwrap()
        .iter()
        .all(|control| control["evidence"] == serde_json::json!([])));
    assert_eq!(report["claimBoundary"], CLAIM_BOUNDARY);
}

#[test]
fn compliance_input_mistakes_are_usage_errors_that_save_nothing() {
    let fixture = assessed_project();
    let db = fixture.db();
    let project = fixture.project.path().to_string_lossy().into_owned();
    let soc2_id = fixture.soc2["id"].as_str().unwrap();
    let out = tempfile::tempdir().unwrap();
    let report_path = out.path().join("report.pdf").to_string_lossy().into_owned();

    // An unknown profile anywhere in the list stops the run before the valid
    // ones are saved.
    let fresh = tempfile::tempdir().unwrap();
    let fresh_db = fresh
        .path()
        .join("private/fresh.sqlite")
        .to_string_lossy()
        .into_owned();
    let unknown = run(&[
        "compliance",
        "assess",
        &project,
        "--db",
        &fresh_db,
        "--profile",
        "gdpr",
        "--profile",
        "iso-9001",
        "--organization",
        "Example Corp",
        "--assessor",
        "Dana Reviewer",
    ]);
    assert_eq!(code(&unknown), 2);
    assert!(stderr(&unknown).contains("unknown compliance profile: iso-9001"));
    assert!(stderr(&unknown).contains("compliance profiles"));
    let listed = run(&["compliance", "list", "--db", &fresh_db, "--json"]);
    assert_eq!(code(&listed), 0);
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&listed.stdout).unwrap(),
        serde_json::json!([])
    );

    // With no assessments at all, --latest has nothing to report on.
    let empty = run(&[
        "compliance",
        "report",
        "--db",
        &fresh_db,
        "--latest",
        "--output",
        &report_path,
    ]);
    assert_eq!(code(&empty), 2);
    assert!(stderr(&empty).contains("no compliance assessment"));
    assert!(stderr(&empty).contains("compliance assess"));

    let review = |control: &'static str, status: &'static str, note: &'static str| {
        vec![
            "review",
            "--db",
            &db,
            "--assessment",
            soc2_id,
            "--control",
            control,
            "--status",
            status,
            "--note",
            note,
            "--by",
            "Dana Reviewer",
        ]
    };
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (
            vec![
                "assess",
                "/definitely/not/a/project",
                "--db",
                &fresh_db,
                "--profile",
                "gdpr",
                "--organization",
                "Example Corp",
                "--assessor",
                "Dana Reviewer",
            ],
            "compliance target is unavailable",
        ),
        (
            vec![
                "report",
                "--db",
                &db,
                "--assessment",
                "assessment_missing",
                "--output",
                &report_path,
            ],
            "assessment_missing was not found",
        ),
        (
            vec![
                "report",
                "--db",
                &db,
                "--latest",
                "--profile",
                "gdpr",
                "--output",
                &report_path,
            ],
            "no gdpr compliance assessment",
        ),
        (
            vec![
                "report",
                "--db",
                &db,
                "--latest",
                "--profile",
                "iso-9001",
                "--output",
                &report_path,
            ],
            "unknown compliance profile",
        ),
        (
            vec![
                "report",
                "--db",
                &db,
                "--assessment",
                soc2_id,
                "--output",
                "/definitely/not/a/dir/report.pdf",
            ],
            "does not exist",
        ),
        (
            vec![
                "report",
                "--db",
                &db,
                "--assessment",
                soc2_id,
                "--organization",
                " ",
                "--output",
                &report_path,
            ],
            "Organization must contain",
        ),
        (
            review("owasp-a01", "gap", "Not this framework."),
            "is not part of assessment",
        ),
        (review("soc-cc1", "gap", "no"), "meaningful review note"),
        // Flag-level mistakes are clap's, and still exit 2.
        (
            vec!["report", "--db", &db, "--assessment", soc2_id],
            "--output",
        ),
        (
            vec![
                "report",
                "--db",
                &db,
                "--assessment",
                soc2_id,
                "--latest",
                "--output",
                &report_path,
            ],
            "cannot be used with",
        ),
        (
            review("soc-cc1", "approved", "Approved by the board."),
            "invalid value 'approved'",
        ),
    ];
    for (arguments, expected) in cases {
        let mut full = vec!["compliance"];
        full.extend(arguments.iter().copied());
        let output = run(&full);
        assert_eq!(code(&output), 2, "{full:?}: {}", stderr(&output));
        assert!(
            stderr(&output).contains(expected),
            "{full:?}: expected {expected:?} in {}",
            stderr(&output)
        );
        assert!(output.stdout.is_empty(), "{full:?}");
    }
    assert!(
        std::fs::read_dir(out.path()).unwrap().next().is_none(),
        "no refused command may leave a report behind"
    );

    // And none of the refused reviews reached the append-only log.
    let view = run(&[
        "compliance",
        "show",
        "--db",
        &db,
        "--assessment",
        soc2_id,
        "--json",
    ]);
    let view: serde_json::Value = serde_json::from_slice(&view.stdout).unwrap();
    assert_eq!(view["reviews"], serde_json::json!([]));
}

/// An rpm SQLite database (WAL-flagged, as rpm writes it) holding these
/// packages, as image bytes.
fn rpmdb_sqlite(packages: &[oxaudit_parsers::rpm_header::RpmPackage]) -> Vec<u8> {
    let mut connection = rusqlite::Connection::open_in_memory().expect("memory db");
    connection
        .execute_batch(
            "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL);",
        )
        .expect("schema");
    for package in packages {
        connection
            .execute(
                "INSERT INTO Packages (blob) VALUES (?1)",
                [oxaudit_parsers::rpm_header::encode_header_blob(package)],
            )
            .expect("row");
    }
    let mut bytes = connection
        .serialize(rusqlite::MAIN_DB)
        .expect("serialize")
        .to_vec();
    bytes[18] = 2;
    bytes[19] = 2;
    bytes
}

fn openssl_libs_rpm() -> oxaudit_parsers::rpm_header::RpmPackage {
    oxaudit_parsers::rpm_header::RpmPackage {
        name: "openssl-libs".into(),
        epoch: Some(1),
        version: "3.0.1".into(),
        release: "1.el9".into(),
        arch: Some("x86_64".into()),
        source_rpm: Some("openssl-3.0.1-1.el9.src.rpm".into()),
    }
}

fn rpm_image_tar(dir: &Path, name: &str, os_release: &[u8]) -> PathBuf {
    let mut builder = tar::Builder::new(Vec::new());
    let mut add = |path: &str, body: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_size(body.len() as u64);
        header.set_cksum();
        builder
            .append_data(&mut header, path, body)
            .expect("image member");
    };
    add("etc/os-release", os_release);
    add(
        "var/lib/rpm/rpmdb.sqlite",
        &rpmdb_sqlite(&[openssl_libs_rpm()]),
    );
    let path = dir.join(name);
    std::fs::write(&path, builder.into_inner().expect("image tar")).expect("write image");
    path
}

fn rpm_dump_zip(ecosystem: &str, package: &str) -> Vec<u8> {
    let advisory = serde_json::json!({
        "id": "CVE-2099-3333",
        "summary": "rpm image e2e fixture advisory",
        "severity": [{ "type": "CVSS_V3",
            "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
        "affected": [{
            "package": { "ecosystem": ecosystem, "name": package },
            "ranges": [{ "type": "ECOSYSTEM",
                "events": [{"introduced": "0"}, {"fixed": "1:3.0.7-16.el9_2"}] }]
        }]
    })
    .to_string();
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer
        .start_file(
            "CVE-2099-3333.json".to_string(),
            zip::write::SimpleFileOptions::default(),
        )
        .expect("zip member");
    std::io::Write::write_all(&mut writer, advisory.as_bytes()).expect("zip body");
    writer.finish().expect("zip").into_inner()
}

fn offline_image_scan(
    dump: Vec<u8>,
    ecosystem: &str,
    image: &dyn Fn(&Path) -> PathBuf,
) -> (i32, serde_json::Value) {
    let server = DumpServer::start(dump);
    let workspace = tempfile::tempdir().expect("workspace");
    let db = workspace.path().join("advisories.sqlite3");
    let output = run(&[
        "advisory-db",
        "update",
        "--db",
        &db.to_string_lossy(),
        "--source",
        &server.base(),
        "--ecosystem",
        ecosystem,
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let image = image(workspace.path());
    let output = run(&[
        "image",
        &image.to_string_lossy(),
        "--advisory-db",
        &db.to_string_lossy(),
        "--offline",
        "--format",
        "json",
    ]);
    let exit = code(&output);
    (exit, serde_json::from_slice(&output.stdout).unwrap())
}

fn component<'a>(document: &'a serde_json::Value, product: &str) -> &'a serde_json::Value {
    document["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["product"] == product)
        .unwrap_or_else(|| panic!("{product} component in {document}"))
}

#[test]
fn image_scans_answer_rpm_packages_offline() {
    // Rocky files advisories under the source RPM (`openssl`); the image
    // installs the binary `openssl-libs` built from it.
    let (exit, document) = offline_image_scan(
        rpm_dump_zip("Rocky Linux:9", "openssl"),
        "Rocky Linux:9",
        &|dir| {
            rpm_image_tar(
                dir,
                "rocky9.tar",
                b"NAME=\"Rocky Linux\"\nID=\"rocky\"\nVERSION_ID=\"9.4\"\n",
            )
        },
    );
    assert_eq!(exit, 0, "a complete image scan exits clean");
    let openssl = component(&document, "openssl-libs");
    let vulnerabilities = openssl["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 1, "{openssl}");
    assert_eq!(vulnerabilities[0]["cveId"], "CVE-2099-3333");
    assert_eq!(vulnerabilities[0]["fixedIn"], "1:3.0.7-16.el9_2");
}

#[test]
fn a_rhel_image_with_one_stream_downloaded_is_incomplete_coverage() {
    // Red Hat names binary RPMs and splits releases into streams; with only
    // baseos downloaded the appstream half is named as uncovered, never
    // silently treated as clean.
    let (exit, document) = offline_image_scan(
        rpm_dump_zip("Red Hat:enterprise_linux:9::baseos", "openssl-libs"),
        "Red Hat:enterprise_linux:9::baseos",
        &|dir| rpm_image_tar(dir, "ubi9.tar", b"ID=\"rhel\"\nVERSION_ID=\"9.4\"\n"),
    );
    // Partial inventory is not a clean CI result: the incomplete run must exit
    // non-zero (exit 3) even though the one stream it did see found nothing
    // at or above the fail-on threshold.
    assert_eq!(exit, 3, "an incomplete image scan exits 3, not 0");
    let openssl = component(&document, "openssl-libs");
    assert_eq!(
        openssl["vulnerabilities"].as_array().unwrap().len(),
        1,
        "{openssl}"
    );
    let notes = document["notes"].as_array().unwrap();
    assert!(
        notes.iter().any(|note| note
            .as_str()
            .is_some_and(|note| note.contains("Red Hat:enterprise_linux:9::appstream"))),
        "{notes:?}"
    );
}

/// An advisory database holding the fixture advisory (`GHSA-e2e-fixture`,
/// alias `CVE-2099-1234`, critical, on `example` below 2.0.0), and a project
/// whose lockfile installs `example@1.0.0`.
fn advisory_policy_fixture() -> (tempfile::TempDir, PathBuf, tempfile::TempDir) {
    let server = DumpServer::start(fixture_dump_zip());
    let workspace = tempfile::tempdir().expect("workspace");
    let db = workspace.path().join("advisories.sqlite3");
    let output = run(&[
        "advisory-db",
        "update",
        "--db",
        &db.to_string_lossy(),
        "--source",
        &server.base(),
        "--ecosystem",
        "npm",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let project = tempfile::tempdir().expect("project");
    std::fs::write(
        project.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"}}}"#,
    )
    .expect("lockfile");
    (workspace, db, project)
}

fn write_project_advisory_policy(project: &Path, body: &str) {
    std::fs::create_dir_all(project.join(".oxaudit")).unwrap();
    std::fs::write(project.join(".oxaudit/advisory-policy.json"), body).unwrap();
}

/// Dismisses the fixture advisory by its CVE alias.
const ADVISORY_POLICY: &str = r#"{"version": 1, "entries": [
    {"advisory": "CVE-2099-1234", "package": "example", "state": "acceptedRisk",
     "reason": "Only used by the build"}]}"#;

fn offline_deps(project: &Path, db: &Path, extra: &[&str]) -> Output {
    let project = project.to_string_lossy();
    let db = db.to_string_lossy();
    let mut args = vec![
        "deps",
        project.as_ref(),
        "--offline",
        "--advisory-db",
        db.as_ref(),
    ];
    args.extend_from_slice(extra);
    run(&args)
}

#[test]
fn a_committed_advisory_policy_stops_a_dependency_gating_the_build() {
    let (_workspace, db, project) = advisory_policy_fixture();
    let output = offline_deps(project.path(), &db, &["--fail-on", "low"]);
    assert_eq!(code(&output), 1, "gates before the policy exists");

    write_project_advisory_policy(project.path(), ADVISORY_POLICY);
    let output = offline_deps(
        project.path(),
        &db,
        &["--fail-on", "low", "--format", "json"],
    );
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let vulnerability = &document["vulnerabilities"][0];
    assert_eq!(vulnerability["id"], "GHSA-e2e-fixture", "still reported");
    assert_eq!(vulnerability["review"]["state"], "acceptedRisk");
    assert_eq!(vulnerability["review"]["reason"], "Only used by the build");

    let output = offline_deps(project.path(), &db, &["--fail-on", "low"]);
    assert_eq!(code(&output), 0);
    let text = stdout(&output);
    assert!(text.contains("dismissed by advisory policy"), "{text}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("dismissed"),
        "a dismissal is not a warning: {stderr}"
    );
}

#[test]
fn dependency_sarif_carries_advisory_policy_suppressions() {
    let (workspace, db, project) = advisory_policy_fixture();
    write_project_advisory_policy(project.path(), ADVISORY_POLICY);
    let runs = workspace.path().join("runs.sqlite3");
    let output = offline_deps(
        project.path(),
        &db,
        &[
            "--db",
            &runs.to_string_lossy(),
            "--format",
            "sarif",
            "--sarif-uri-prefix",
            "",
        ],
    );
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sarif: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let result = results
        .iter()
        .find(|result| result["ruleId"] == "GHSA-e2e-fixture")
        .expect("the advisory is a SARIF result");
    assert_eq!(result["suppressions"][0]["kind"], "external");
    assert_eq!(result["suppressions"][0]["status"], "accepted");
    assert_eq!(
        result["suppressions"][0]["justification"],
        "Only used by the build"
    );
}

#[test]
fn an_invalid_advisory_policy_stops_the_dependency_scan() {
    let (_workspace, db, project) = advisory_policy_fixture();
    write_project_advisory_policy(project.path(), r#"{"version": 2, "entries": []}"#);
    let output = offline_deps(project.path(), &db, &["--fail-on", "low"]);
    assert_eq!(code(&output), 3);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("advisory-policy.json"), "{stderr}");
    let output = offline_deps(
        project.path(),
        &db,
        &["--fail-on", "low", "--ignore-invalid-policy"],
    );
    assert_eq!(
        code(&output),
        1,
        "the advisory gates when the policy is ignored"
    );
}

#[test]
fn an_explicit_advisory_policy_flag_is_used_for_dependencies() {
    let (workspace, db, project) = advisory_policy_fixture();
    let policy = workspace.path().join("ci-advisory-policy.json");
    std::fs::write(&policy, ADVISORY_POLICY).unwrap();
    let output = offline_deps(
        project.path(),
        &db,
        &[
            "--fail-on",
            "low",
            "--advisory-policy",
            &policy.to_string_lossy(),
        ],
    );
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_dismissed_new_advisory_does_not_gate_fail_on_new() {
    let (workspace, db, project) = advisory_policy_fixture();
    // A baseline from before the dependency existed.
    let empty = empty_dependency_project();
    let output = offline_deps(empty.path(), &db, &["--format", "json"]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let baseline = workspace.path().join("baseline.json");
    std::fs::write(&baseline, &output.stdout).unwrap();
    let new_only = [
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on-new",
        "low",
    ];

    let output = offline_deps(project.path(), &db, &new_only);
    assert_eq!(code(&output), 1, "a new advisory gates");
    write_project_advisory_policy(project.path(), ADVISORY_POLICY);
    let output = offline_deps(project.path(), &db, &new_only);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn an_image_advisory_policy_stops_the_image_gating() {
    let server = DumpServer::start(debian_dump_zip());
    let workspace = tempfile::tempdir().expect("workspace");
    let db = workspace.path().join("advisories.sqlite3");
    let output = run(&[
        "advisory-db",
        "update",
        "--db",
        &db.to_string_lossy(),
        "--source",
        &server.base(),
        "--ecosystem",
        "Debian:12",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let image = debian_image_tar(workspace.path());
    let scan = |extra: &[&str]| {
        let image = image.to_string_lossy();
        let db = db.to_string_lossy();
        let mut args = vec![
            "image",
            image.as_ref(),
            "--advisory-db",
            db.as_ref(),
            "--offline",
            "--fail-on",
            "high",
        ];
        args.extend_from_slice(extra);
        run(&args)
    };
    assert_eq!(code(&scan(&[])), 1, "the critical libc6 advisory gates");
    let policy = workspace.path().join("image-policy.json");
    std::fs::write(
        &policy,
        r#"{"version": 1, "entries": [{"advisory": "CVE-2099-2222", "package": "libc6",
            "state": "falsePositive", "reason": "Patched in our base image build"}]}"#,
    )
    .unwrap();
    let output = scan(&["--advisory-policy", &policy.to_string_lossy()]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let output = scan(&[
        "--advisory-policy",
        &policy.to_string_lossy(),
        "--format",
        "json",
    ]);
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let libc6 = component(&document, "libc6");
    assert_eq!(
        libc6["vulnerabilities"][0]["review"]["state"],
        "falsePositive"
    );
    // The dismissal is on the advisory, not a coverage note that would read
    // as something to resolve.
    let notes = document["notes"].as_array().unwrap();
    assert!(
        !notes
            .iter()
            .any(|note| note.as_str().is_some_and(|note| note.contains("dismissed"))),
        "{notes:?}"
    );
}

// --------------------------------------------------------- project config

fn write_project_config(root: &Path, body: &str) {
    std::fs::create_dir_all(root.join(".oxaudit")).unwrap();
    std::fs::write(root.join(".oxaudit/config.toml"), body).unwrap();
}

/// `project()` plus a finding under `vendored/`.
fn project_with_vendored() -> tempfile::TempDir {
    let project = project();
    std::fs::create_dir_all(project.path().join("vendored")).unwrap();
    std::fs::write(
        project.path().join("vendored/legacy.js"),
        "export function legacy(input) {\n  return eval(input);\n}\n",
    )
    .unwrap();
    project
}

fn finding_paths(output: &Output) -> Vec<String> {
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).expect("json");
    document["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .map(|finding| finding["filePath"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn a_committed_config_ignores_directories_and_sets_the_gate() {
    let project = project_with_vendored();
    write_project_config(
        project.path(),
        "version = 1\n[scan]\nignore_dirs = [\"vendored\"]\nfail_on = \"high\"\n",
    );
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "json",
    ]);
    assert_eq!(
        code(&output),
        1,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let paths = finding_paths(&output);
    assert!(!paths.is_empty());
    assert!(
        !paths.iter().any(|path| path.contains("vendored")),
        "{paths:?}"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Settings from .oxaudit/config.toml: --fail-on high; ignore_dirs vendored"),
        "{stderr}"
    );
}

#[test]
fn no_config_ignores_the_file() {
    let project = project_with_vendored();
    write_project_config(
        project.path(),
        "version = 1\n[scan]\nignore_dirs = [\"vendored\"]\nfail_on = \"high\"\n",
    );
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "json",
        "--no-config",
        "-q",
    ]);
    assert_eq!(code(&output), 0, "no gate without the config");
    assert!(finding_paths(&output)
        .iter()
        .any(|path| path.contains("vendored")));
}

#[test]
fn an_invalid_config_is_a_usage_error() {
    let project = project();
    write_project_config(project.path(), "version = 1\n[scan]\nfail_onn = \"high\"\n");
    let output = run(&["scan", &project.path().to_string_lossy(), "-q"]);
    assert_eq!(code(&output), 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("config.toml") && stderr.contains("fail_onn"),
        "{stderr}"
    );
}

#[test]
fn a_subdirectory_scan_reads_its_own_config() {
    let project = project_with_vendored();
    // The scanned subdirectory's own config applies, not the repository
    // root's: only the subdirectory's sets a gate.
    write_project_config(project.path(), "version = 1\n[scan]\nfail_on = \"none\"\n");
    write_project_config(
        &project.path().join("src"),
        "version = 1\n[scan]\nfail_on = \"low\"\n",
    );
    let output = run(&["scan", &project.path().join("src").to_string_lossy(), "-q"]);
    assert_eq!(
        code(&output),
        1,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn deps_reads_its_gate_and_ignores_from_config() {
    let (_workspace, db, project) = advisory_policy_fixture();
    std::fs::create_dir_all(project.path().join("examples")).unwrap();
    std::fs::write(
        project.path().join("examples/package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"}}}"#,
    )
    .unwrap();
    write_project_config(
        project.path(),
        "version = 1\n[deps]\nignore_dirs = [\"examples\"]\nfail_on = \"low\"\n",
    );
    let output = offline_deps(project.path(), &db, &["--format", "json"]);
    assert_eq!(
        code(&output),
        1,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let lockfiles = document["summary"]["lockfilesFound"].as_array().unwrap();
    assert_eq!(lockfiles.len(), 1, "{lockfiles:?}");
    assert!(!lockfiles[0].as_str().unwrap().contains("examples"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Settings from .oxaudit/config.toml: --fail-on low; ignore_dirs examples"),
        "{stderr}"
    );

    let output = offline_deps(project.path(), &db, &["--no-config", "--format", "json"]);
    assert_eq!(code(&output), 0, "no gate without the config");
}

#[test]
fn a_config_fail_on_new_without_a_baseline_is_ignored() {
    // The documented example sets fail_on_new; a run with no --baseline
    // (a push build, the editor, a local scan) must not become a usage error.
    let project = project();
    write_project_config(
        project.path(),
        "version = 1\n[scan]\nfail_on_new = \"low\"\n",
    );
    let output = run(&["scan", &project.path().to_string_lossy(), "-q"]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let (_workspace, db, deps_project) = advisory_policy_fixture();
    write_project_config(
        deps_project.path(),
        "version = 1\n[deps]\nfail_on_new = \"low\"\n",
    );
    let output = offline_deps(deps_project.path(), &db, &["-q"]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn config_settings_that_narrow_the_scan_are_announced_even_quietly() {
    let project = project_with_vendored();
    write_project_config(
        project.path(),
        "version = 1\n[scan]\nignore_dirs = [\"vendored\"]\nsecrets = false\nmax_file_size_kb = 64\n",
    );
    let output = run(&["scan", &project.path().to_string_lossy(), "-q"]);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(
            "Settings from .oxaudit/config.toml: ignore_dirs vendored; secrets off; max_file_size_kb 64"
        ),
        "{stderr}"
    );
    // Nothing is announced without a config.
    let plain = project_with_vendored();
    let output = run(&["scan", &plain.path().to_string_lossy(), "-q"]);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Settings from"));
}

fn git_in(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .current_dir(dir)
        .args(args)
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?}");
}

fn staged_repo() -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    git_in(repo.path(), &["init", "-q", "-b", "main"]);
    std::fs::write(
        repo.path().join(".env"),
        "AWS_ACCESS_KEY_ID=AKIAZ9X8W7U6T5S4R3Q2\n",
    )
    .unwrap();
    git_in(repo.path(), &["add", ".env"]);
    repo
}

#[test]
fn a_config_that_loosens_the_hook_is_announced_even_quietly() {
    let repo = staged_repo();
    // fail_on_new does not apply to staged scans and is not announced.
    write_project_config(
        repo.path(),
        "version = 1\n[scan]\nfail_on = \"none\"\nfail_on_new = \"medium\"\n",
    );
    // The installed hook runs exactly this.
    let output = run(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--staged",
        "--quiet",
    ]);
    assert_eq!(code(&output), 0);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Settings from .oxaudit/config.toml: --fail-on none"),
        "{stderr}"
    );
    assert!(!stderr.contains("fail-on-new"), "{stderr}");
    // A config gate equal to the hook's own default is not news.
    write_project_config(repo.path(), "version = 1\n[scan]\nfail_on = \"high\"\n");
    let output = run(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--staged",
        "--quiet",
    ]);
    assert_eq!(code(&output), 1);
    assert!(!String::from_utf8_lossy(&output.stderr).contains("Settings from"));
}

#[test]
fn an_invalid_config_stops_a_staged_scan_before_it_writes_anything() {
    let repo = staged_repo();
    write_project_config(repo.path(), "version = 1\n[scan]\nfail_onn = \"high\"\n");
    let report = repo.path().join("staged.json");
    let output = run(&[
        "scan",
        &repo.path().to_string_lossy(),
        "--staged",
        "--quiet",
        "--format",
        "json",
        "--output",
        &report.to_string_lossy(),
    ]);
    assert_eq!(code(&output), 2);
    assert!(
        !report.exists(),
        "no report is written when the config is invalid"
    );
}

#[test]
fn an_empty_staged_scan_still_prints_its_report_and_honours_output() {
    let repo = tempfile::tempdir().unwrap();
    git_in(repo.path(), &["init", "-q", "-b", "main"]);
    let path = repo.path().to_string_lossy().into_owned();
    // The document on stdout is what a pipeline parses: "nothing staged",
    // not a silent success with no output.
    let output = run(&["scan", &path, "--staged", "--quiet", "--format", "json"]);
    assert_eq!(code(&output), 0);
    let document: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("a JSON document on stdout");
    assert_eq!(document["findings"], serde_json::json!([]));
    assert_eq!(document["summary"]["totalFindings"], 0);
    let warnings = document["summary"]["coverageWarnings"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    assert_eq!(warnings, 0);
    assert!(String::from_utf8_lossy(&output.stderr).contains("no staged files"));
    // --output receives the same document instead of leaving no file behind.
    let report = repo.path().join("staged.json");
    let output = run(&[
        "scan",
        &path,
        "--staged",
        "--quiet",
        "--format",
        "json",
        "--output",
        report.to_str().unwrap(),
    ]);
    assert_eq!(code(&output), 0);
    assert!(stdout(&output).is_empty());
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).expect("--output writes the report"))
            .unwrap();
    assert_eq!(document["summary"]["totalFindings"], 0);
    // The text report says the same.
    let output = run(&["scan", &path, "--staged", "--quiet"]);
    assert_eq!(code(&output), 0);
    assert_eq!(stdout(&output), "No findings in 0 file(s).\n");
}

#[test]
fn a_staged_scan_stopped_by_the_byte_budget_exits_3_and_says_so_even_quietly() {
    let repo = tempfile::tempdir().unwrap();
    git_in(repo.path(), &["init", "-q", "-b", "main"]);
    let path = repo.path().to_string_lossy().into_owned();
    // One blob past the 64 MiB scanned-bytes budget, admitted by an explicit
    // cap: it is the budget, not the per-blob skip, that stops the scan.
    let mut content = String::with_capacity(64 * 1024 * 1024 + 64);
    while content.len() <= 64 * 1024 * 1024 {
        content.push_str("inert generated fixture text\n");
    }
    std::fs::write(repo.path().join("generated.txt"), content).unwrap();
    git_in(repo.path(), &["add", "generated.txt"]);
    let report = repo.path().join("staged.json");
    let output = run(&[
        "scan",
        &path,
        "--staged",
        "--quiet",
        "--max-file-size",
        "130560",
        "--format",
        "json",
        "--output",
        report.to_str().unwrap(),
    ]);
    assert_eq!(
        code(&output),
        3,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout(&output).is_empty());
    // --quiet hides progress; it must not hide an incomplete scan.
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Staged scan stopped early: total scanned-bytes budget reached"),
        "{stderr}"
    );
    assert!(stderr.contains("not evaluated"), "{stderr}");
    let document: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&report).unwrap()).unwrap();
    let warnings = document["summary"]["coverageWarnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert!(
        warnings[0]
            .as_str()
            .unwrap()
            .contains("total scanned-bytes budget reached"),
        "{warnings:?}"
    );
    assert_eq!(document["summary"]["totalFindings"], 0);
}

#[test]
fn a_staged_scan_outside_a_checkout_passes_and_an_unusable_path_is_a_usage_error() {
    // The hook runs wherever git was invoked; outside a checkout there is
    // nothing to block.
    let plain = tempfile::tempdir().unwrap();
    let output = run(&[
        "scan",
        plain.path().to_str().unwrap(),
        "--staged",
        "--quiet",
    ]);
    assert_eq!(code(&output), 0);
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("not a git repository; nothing staged to scan"));
    assert!(stdout(&output).is_empty());
    // A path that cannot locate a repository is the caller's mistake.
    let missing = plain.path().join("missing");
    let output = run(&["scan", missing.to_str().unwrap(), "--staged", "--quiet"]);
    assert_eq!(code(&output), 2);
    assert!(String::from_utf8_lossy(&output.stderr).contains("is not a directory"));
    let file = plain.path().join("notes.txt");
    std::fs::write(&file, "not a directory").unwrap();
    let output = run(&["scan", file.to_str().unwrap(), "--staged", "--quiet"]);
    assert_eq!(code(&output), 2);
    assert!(stdout(&output).is_empty());
}

#[test]
fn a_staged_object_missing_from_the_database_fails_the_scan() {
    let repo = staged_repo();
    let path = repo.path().to_string_lossy().into_owned();
    // A damaged object database: the index still names the blob, but git can
    // no longer serve it. The stage was not evaluated, so it cannot pass.
    let oid = Command::new("git")
        .current_dir(repo.path())
        .args(["rev-parse", ":.env"])
        .output()
        .unwrap();
    let oid = String::from_utf8(oid.stdout).unwrap().trim().to_owned();
    std::fs::remove_file(
        repo.path()
            .join(format!(".git/objects/{}/{}", &oid[..2], &oid[2..])),
    )
    .unwrap();
    let output = run(&["scan", &path, "--staged", "--quiet"]);
    assert_eq!(code(&output), 3);
    assert!(String::from_utf8_lossy(&output.stderr).contains("missing from the object database"));
    assert!(stdout(&output).is_empty());
}

/// Run the CLI from `dir` with `bin` as its whole `PATH`: the `git` that
/// directory holds is the only git the hardened command can find.
#[cfg(unix)]
fn run_with_path(arguments: &[&str], dir: &Path, bin: &Path) -> Output {
    cli()
        .args(arguments)
        .current_dir(dir)
        .env("PATH", bin)
        .env_remove("GITHUB_ACTIONS")
        .env_remove("GITHUB_WORKSPACE")
        .output()
        .expect("cli runs")
}

/// A directory whose `git` fails with `complaint` on stderr and git's exit
/// status for fatal errors, the way a checkout it refuses to serve makes the
/// real one fail.
#[cfg(unix)]
fn failing_git(complaint: &str) -> tempfile::TempDir {
    use std::os::unix::fs::PermissionsExt;
    let bin = tempfile::tempdir().unwrap();
    let git = bin.path().join("git");
    std::fs::write(
        &git,
        format!("#!/bin/sh\necho '{complaint}' >&2\nexit 128\n"),
    )
    .unwrap();
    std::fs::set_permissions(&git, std::fs::Permissions::from_mode(0o755)).unwrap();
    bin
}

#[cfg(unix)]
#[test]
fn a_staged_scan_fails_when_git_is_missing_or_broken() {
    let repo = staged_repo();
    let path = repo.path().to_string_lossy().into_owned();
    let scan = ["scan", &path, "--staged", "--quiet"];
    // No git to run at all.
    let nowhere = tempfile::tempdir().unwrap();
    let output = run_with_path(&scan, repo.path(), nowhere.path());
    assert_eq!(
        code(&output),
        3,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("git could not be run"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(stdout(&output).is_empty());
    // Git present and failing for another reason: exit 3, with git's own
    // complaint, instead of a clean "not a repository".
    let broken = failing_git("fatal: fixture: this checkout cannot be served");
    let output = run_with_path(&scan, repo.path(), broken.path());
    assert_eq!(
        code(&output),
        3,
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot resolve the git repository containing"),
        "{stderr}"
    );
    assert!(
        stderr.contains("fatal: fixture: this checkout cannot be served"),
        "{stderr}"
    );
    // Only git's own "not a git repository" is the answer that passes.
    let outside =
        failing_git("fatal: not a git repository (or any of the parent directories): .git");
    let output = run_with_path(&scan, repo.path(), outside.path());
    assert_eq!(code(&output), 0);
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("not a git repository; nothing staged to scan"));
    assert!(stdout(&output).is_empty());
}

#[test]
fn hook_commands_refuse_outside_a_checkout() {
    let plain = tempfile::tempdir().unwrap();
    for subcommand in ["install", "uninstall", "status"] {
        let output = cli()
            .args(["hook", subcommand])
            .current_dir(plain.path())
            .env_remove("GITHUB_ACTIONS")
            .output()
            .unwrap();
        assert_eq!(code(&output), 3, "{subcommand}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("must run inside a git repository"),
            "{subcommand}"
        );
        assert!(stdout(&output).is_empty(), "{subcommand}");
    }
    assert!(!plain.path().join(".git").exists());
}

#[cfg(unix)]
#[test]
fn hook_commands_say_when_git_cannot_serve_the_checkout() {
    let repo = staged_repo();
    let broken = failing_git("fatal: fixture: this checkout cannot be served");
    for subcommand in ["install", "status"] {
        let output = run_with_path(&["hook", subcommand], repo.path(), broken.path());
        assert_eq!(
            code(&output),
            3,
            "{subcommand}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("fatal: fixture: this checkout cannot be served"),
            "{subcommand}"
        );
        assert!(stdout(&output).is_empty(), "{subcommand}");
    }
    assert!(!repo.path().join(".git/hooks/pre-commit").exists());
}

fn go_stdlib_dump_zip() -> Vec<u8> {
    let advisory = serde_json::json!({
        "id": "GO-2099-0001",
        "aliases": ["CVE-2099-4444"],
        "summary": "go stdlib e2e fixture advisory",
        // Like real Go vulnerability records: no severity at all.
        "affected": [{
            "package": { "ecosystem": "Go", "name": "stdlib" },
            "ranges": [{ "type": "SEMVER",
                "events": [{"introduced": "0"}, {"fixed": "1.22.5"}] }]
        }]
    })
    .to_string();
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    writer
        .start_file(
            "GO-2099-0001.json".to_string(),
            zip::write::SimpleFileOptions::default(),
        )
        .expect("zip member");
    std::io::Write::write_all(&mut writer, advisory.as_bytes()).expect("zip body");
    writer.finish().expect("zip").into_inner()
}

#[test]
fn image_scans_answer_go_stdlib_offline() {
    let (exit, document) = offline_image_scan(go_stdlib_dump_zip(), "Go", &|dir| {
        let binary = oxaudit_parsers::go_buildinfo::encode_for_tests(
            "go1.22.4",
            "path\texample.com/app\nmod\texample.com/app\t(devel)\t\ndep\tgolang.org/x/net\tv0.17.0\th1:a=\n",
        );
        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(binary.len() as u64);
        header.set_mode(0o755);
        header.set_cksum();
        builder
            .append_data(&mut header, "usr/local/bin/app", binary.as_slice())
            .expect("image member");
        let path = dir.join("go-app.tar");
        std::fs::write(&path, builder.into_inner().expect("image tar")).expect("write image");
        path
    });
    assert_eq!(exit, 0, "a complete image scan exits clean");
    let stdlib = component(&document, "go-stdlib");
    let vulnerabilities = stdlib["vulnerabilities"].as_array().unwrap();
    assert_eq!(vulnerabilities.len(), 1, "{stdlib}");
    assert_eq!(vulnerabilities[0]["cveId"], "CVE-2099-4444");
    assert_eq!(vulnerabilities[0]["fixedIn"], "1.22.5");
    // Go's records carry no severity, so the finding is reported as
    // unknown and does not trip a severity gate (as with other unrated
    // distribution records); the docs say so.
    assert_eq!(vulnerabilities[0]["severity"], "unknown");
}

/// An advisory database with two npm advisories: the fixture
/// `GHSA-e2e-fixture` on `example` below 2.0.0 and `GHSA-e2e-second` on
/// `other` below 2.0.0.
fn two_advisory_dump_zip() -> Vec<u8> {
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (id, package) in [
        ("GHSA-e2e-fixture", "example"),
        ("GHSA-e2e-second", "other"),
    ] {
        let advisory = serde_json::json!({
            "id": id, "summary": "fixture",
            "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
            "affected": [{ "package": { "ecosystem": "npm", "name": package },
                "ranges": [{ "type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}] }] }]
        })
        .to_string();
        writer
            .start_file(
                format!("{id}.json"),
                zip::write::SimpleFileOptions::default(),
            )
            .expect("zip member");
        std::io::Write::write_all(&mut writer, advisory.as_bytes()).expect("zip body");
    }
    writer.finish().expect("zip").into_inner()
}

fn two_advisory_db(workspace: &Path) -> PathBuf {
    let server = DumpServer::start(two_advisory_dump_zip());
    let db = workspace.join("advisories.sqlite3");
    let output = run(&[
        "advisory-db",
        "update",
        "--db",
        &db.to_string_lossy(),
        "--source",
        &server.base(),
        "--ecosystem",
        "npm",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    db
}

#[test]
fn fail_on_new_gates_the_undismissed_and_not_the_dismissed_in_one_run() {
    let workspace = tempfile::tempdir().unwrap();
    let db = two_advisory_db(workspace.path());
    let empty = empty_dependency_project();
    let output = offline_deps(empty.path(), &db, &["--format", "json"]);
    let baseline = workspace.path().join("baseline.json");
    std::fs::write(&baseline, &output.stdout).unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"},"node_modules/other":{"version":"1.0.0"}}}"#,
    )
    .unwrap();
    write_project_advisory_policy(
        project.path(),
        r#"{"version":1,"entries":[{"advisory":"GHSA-e2e-fixture","state":"acceptedRisk","reason":"Build only"}]}"#,
    );
    let new_only = [
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on-new",
        "low",
        "--format",
        "json",
    ];
    let output = offline_deps(project.path(), &db, &new_only);
    assert_eq!(code(&output), 1, "the undismissed new advisory still gates");
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let reviewed: Vec<(&str, bool)> = document["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| (v["id"].as_str().unwrap(), v.get("review").is_some()))
        .collect();
    assert!(
        reviewed.contains(&("GHSA-e2e-fixture", true)),
        "{reviewed:?}"
    );
    assert!(
        reviewed.contains(&("GHSA-e2e-second", false)),
        "{reviewed:?}"
    );
}

#[test]
fn a_version_narrowed_entry_dismisses_only_that_version() {
    let workspace = tempfile::tempdir().unwrap();
    let db = two_advisory_db(workspace.path());
    let project = tempfile::tempdir().unwrap();
    std::fs::write(
        project.path().join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"},"node_modules/nested/node_modules/example":{"version":"1.5.0"}}}"#,
    )
    .unwrap();
    write_project_advisory_policy(
        project.path(),
        r#"{"version":1,"entries":[{"advisory":"GHSA-e2e-fixture","version":"1.0.0","state":"falsePositive","reason":"Patched copy"}]}"#,
    );
    let output = offline_deps(project.path(), &db, &["--format", "json"]);
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut versions: Vec<(String, bool)> = document["vulnerabilities"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["id"] == "GHSA-e2e-fixture")
        .map(|v| {
            (
                v["installedVersion"].as_str().unwrap().to_string(),
                v.get("review").is_some(),
            )
        })
        .collect();
    versions.sort();
    assert_eq!(
        versions,
        [("1.0.0".to_string(), true), ("1.5.0".to_string(), false)]
    );
}

#[test]
fn a_directory_at_the_policy_path_is_refused() {
    let (_workspace, db, project) = advisory_policy_fixture();
    std::fs::create_dir_all(project.path().join(".oxaudit/advisory-policy.json")).unwrap();
    let output = offline_deps(project.path(), &db, &["-q"]);
    assert_eq!(code(&output), 3);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("is a directory, not a file"), "{stderr}");
}

#[test]
fn config_rule_pack_files_are_applied() {
    let project = rule_pack_project();
    // The pack lives inside the project, as a committed config requires.
    let packs = project.path().join("security");
    std::fs::create_dir_all(&packs).unwrap();
    rule_pack_fixture(&packs);
    write_project_config(
        project.path(),
        "version = 1\n[scan]\nrule_pack_files = [\"security/pack.toml\"]\n",
    );
    let output = run(&[
        "scan",
        &project.path().to_string_lossy(),
        "--format",
        "json",
        "-q",
    ]);
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["ruleId"] == "rulepack.e2e/source.e2e-marker"));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("1 rule pack(s)"), "{stderr}");
}

#[test]
fn a_subdirectory_scan_resolves_config_rule_packs_from_that_directory() {
    // A subproject's config names packs relative to the subproject, and the
    // scan finds them whatever the working directory is.
    let repository = tempfile::tempdir().unwrap();
    let project = repository.path().join("services/api");
    std::fs::create_dir_all(project.join("src")).unwrap();
    std::fs::write(
        project.join("src/marker.js"),
        "function go() { e2eMarkerCall(payload); }\n",
    )
    .unwrap();
    let packs = project.join("security");
    std::fs::create_dir_all(&packs).unwrap();
    rule_pack_fixture(&packs);
    write_project_config(
        &project,
        "version = 1\n[scan]\nrule_pack_files = [\"security/pack.toml\"]\n",
    );
    let output = cli()
        .current_dir(repository.path())
        .args(["scan", "services/api", "--format", "json", "-q"])
        .output()
        .unwrap();
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(document["findings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["ruleId"] == "rulepack.e2e/source.e2e-marker"));
}

#[test]
fn the_config_notice_reaches_the_github_step_summary() {
    let project = project();
    write_project_config(
        project.path(),
        "version = 1\n[scan]\nfail_on = \"critical\"\n",
    );
    let summary = tempfile::NamedTempFile::new().unwrap();
    let output = cli()
        .args(["scan", &project.path().to_string_lossy(), "-q"])
        .env("GITHUB_ACTIONS", "true")
        .env_remove("GITHUB_WORKSPACE")
        .env("GITHUB_STEP_SUMMARY", summary.path())
        .output()
        .expect("cli runs");
    assert!(output.status.code().is_some());
    let written = std::fs::read_to_string(summary.path()).unwrap();
    assert!(
        written.contains("Settings from .oxaudit/config.toml: --fail-on critical"),
        "{written}"
    );
}

#[test]
fn a_deps_fail_on_flag_overrides_the_config() {
    let (_workspace, db, project) = advisory_policy_fixture();
    write_project_config(project.path(), "version = 1\n[deps]\nfail_on = \"low\"\n");
    assert_eq!(code(&offline_deps(project.path(), &db, &["-q"])), 1);
    assert_eq!(
        code(&offline_deps(
            project.path(),
            &db,
            &["-q", "--fail-on", "none"]
        )),
        0
    );
}

#[cfg(unix)]
#[test]
fn an_unreadable_oxaudit_directory_is_a_failure_not_a_usage_error() {
    let project = project();
    let elsewhere = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), project.path().join(".oxaudit")).unwrap();
    let output = run(&["scan", &project.path().to_string_lossy(), "-q"]);
    assert_eq!(
        code(&output),
        3,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("at most"), "{stderr}");
}

// ------------------------------------------------- composition analysis

/// A Cargo project whose one third-party crate comes from git, so nothing
/// here needs a registry or an advisory provider.
fn cargo_project(policy: Option<&str>) -> tempfile::TempDir {
    let directory = tempfile::tempdir().expect("temporary project");
    let root = directory.path();
    std::fs::write(
        root.join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"helper\"]\n\n\
         [[package]]\nname = \"helper\"\nversion = \"1.0.0\"\n\
         source = \"git+https://example.com/helper#0123456789abcdef\"\n",
    )
    .expect("lockfile");
    if let Some(policy) = policy {
        std::fs::create_dir(root.join(".oxaudit")).expect(".oxaudit");
        std::fs::write(root.join(".oxaudit/component-policy.json"), policy).expect("policy");
    }
    directory
}

const DENY_UNKNOWN: &str = r#"{"version": 1, "licenses": {"unknown": "deny"}}"#;

#[test]
fn sca_reports_without_a_policy_and_fails_on_a_denied_component_with_one() {
    let unjudged = cargo_project(None);
    let path = unjudged.path().to_str().unwrap();
    let output = run(&["sca", path, "--offline", "--quiet"]);
    assert_eq!(code(&output), 0, "{}", stdout(&output));
    assert!(
        stdout(&output).contains("Policy: none"),
        "{}",
        stdout(&output)
    );

    let judged = cargo_project(Some(DENY_UNKNOWN));
    let path = judged.path().to_str().unwrap();
    let output = run(&["sca", path, "--offline", "--quiet", "--format", "json"]);
    assert_eq!(code(&output), 1);
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("json report");
    assert_eq!(report["kind"], "sca");
    // The project's own crate is not a third-party component.
    assert_eq!(report["summary"]["components"], 1);
    assert_eq!(report["components"][0]["name"], "helper");
    assert_eq!(report["components"][0]["direct"], true);
    assert_eq!(report["components"][0]["registry"], false);
    assert_eq!(report["violations"][0]["rule"], "licenses.unknown");
    assert_eq!(report["summary"]["releases"]["status"], "notCollected");

    let output = run(&["sca", path, "--offline", "--quiet", "--report-only"]);
    assert_eq!(code(&output), 0, "--report-only never fails on policy");
    assert!(
        stdout(&output).contains("DENY   license"),
        "{}",
        stdout(&output)
    );

    let output = run(&["sca", path, "--offline", "--quiet", "--format", "junit"]);
    assert_eq!(code(&output), 1);
    assert!(
        stdout(&output).contains("failures=\"1\""),
        "{}",
        stdout(&output)
    );
}

#[test]
fn an_invalid_component_policy_is_a_usage_error_before_any_scan() {
    let project = cargo_project(Some(r#"{"version": 1, "licenses": {"deny": ["GPL-9"]}}"#));
    let path = project.path().to_str().unwrap();
    let output = run(&["sca", path, "--offline"]);
    assert_eq!(code(&output), 2);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("invalid .oxaudit/component-policy.json"),
        "{stderr}"
    );
    assert!(stdout(&output).is_empty());

    let output = run(&[
        "sca",
        path,
        "--offline",
        "--quiet",
        "--ignore-invalid-policy",
    ]);
    assert_eq!(code(&output), 0);
    assert!(
        stdout(&output).contains("was ignored"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn the_portfolio_reads_stored_runs_and_can_gate_on_them() {
    let project = cargo_project(Some(DENY_UNKNOWN));
    let path = project.path().to_str().unwrap();
    let store = tempfile::tempdir().expect("store");
    let db = store.path().join("db/findings.db");
    let db = db.to_str().unwrap();
    assert_eq!(
        code(&run(&["sca", path, "--offline", "--quiet", "--db", db])),
        1
    );

    let output = run(&["portfolio", "summary", "--db", db, "--json"]);
    assert_eq!(code(&output), 0);
    let summary: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("json");
    assert_eq!(
        summary["totals"]["failing_projects"],
        serde_json::Value::Null
    );
    assert_eq!(summary["totals"]["failingProjects"], 1);
    assert_eq!(summary["projects"][0]["status"], "fail");
    assert_eq!(
        code(&run(&[
            "portfolio",
            "summary",
            "--db",
            db,
            "--fail-on-deny"
        ])),
        1
    );

    let output = run(&["portfolio", "where-used", "--db", db, "helper"]);
    assert!(
        stdout(&output).contains("crates.io helper 1.0.0  direct"),
        "{}",
        stdout(&output)
    );
    let output = run(&["portfolio", "where-used", "--db", db, "absent"]);
    assert!(stdout(&output).contains("is not in the latest stored inventory"));
}

#[test]
fn ci_formats_render_source_findings_and_are_refused_where_they_do_not_apply() {
    let project = project();
    let path = project.path().to_str().unwrap();
    let output = run(&[
        "scan",
        path,
        "--quiet",
        "--format",
        "junit",
        "--fail-on",
        "high",
    ]);
    assert_eq!(code(&output), 1);
    let report = stdout(&output);
    assert!(report.starts_with("<?xml"), "{report}");
    assert!(report.contains("<failure message="), "{report}");

    // Without a gate, every finding is reported and none is a failure.
    let output = run(&["scan", path, "--quiet", "--format", "junit"]);
    assert_eq!(code(&output), 0);
    assert!(stdout(&output).contains("failures=\"0\""));

    let output = run(&["scan", path, "--quiet", "--format", "gitlab-code-quality"]);
    let entries: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("json");
    let first = &entries.as_array().expect("an array of issues")[0];
    assert!(first["fingerprint"]
        .as_str()
        .is_some_and(|value| value.len() == 64));
    assert!(first["location"]["path"]
        .as_str()
        .is_some_and(|value| value.starts_with("src/")));

    for arguments in [
        vec!["scan", path, "--format", "gitlab-dependency-scanning"],
        vec!["image", path, "--format", "junit"],
        vec!["history", path, "--format", "gitlab-code-quality"],
        vec!["scan", path, "--staged", "--format", "junit"],
    ] {
        let output = run(&arguments);
        assert_eq!(code(&output), 2, "{arguments:?}");
        assert!(stdout(&output).is_empty(), "{arguments:?}");
    }
}

#[test]
fn cache_dir_is_created_private_and_a_non_directory_is_refused() {
    let project = project();
    let path = project.path().to_str().unwrap();
    let store = tempfile::tempdir().expect("store");
    let cache = store.path().join("nested/cache");
    let output = run(&[
        "scan",
        path,
        "--quiet",
        "--cache-dir",
        cache.to_str().unwrap(),
    ]);
    assert_eq!(code(&output), 0);
    assert!(cache.is_dir());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&cache).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "the cache directory is owner-only");
    }

    let file = store.path().join("not-a-directory");
    std::fs::write(&file, "x").unwrap();
    let output = run(&[
        "scan",
        path,
        "--quiet",
        "--cache-dir",
        file.to_str().unwrap(),
    ]);
    assert_eq!(code(&output), 2);
    assert!(stdout(&output).is_empty());
}

#[test]
fn a_subdirectory_scan_under_github_actions_writes_valid_prefixed_sarif() {
    // Under Actions the CLI prefixes SARIF paths with the scan root's place
    // in the checkout. The prefixed report is re-validated before it is
    // written, so a prefixing fault fails the scan itself.
    let project = project();
    let workspace = project.path();
    let output = cli()
        .args(["scan", "src", "--format", "sarif", "--quiet"])
        .current_dir(workspace)
        .env("GITHUB_ACTIONS", "true")
        .env("GITHUB_WORKSPACE", workspace)
        .env_remove("GITHUB_STEP_SUMMARY")
        .output()
        .expect("the CLI runs");
    assert_eq!(
        code(&output),
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let sarif: serde_json::Value = serde_json::from_str(&stdout(&output)).expect("sarif");
    let results = sarif["runs"][0]["results"].as_array().expect("results");
    assert!(!results.is_empty());
    for result in results {
        let uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("a location");
        assert!(uri.starts_with("src/"), "{uri}");
        assert!(result
            .get("relatedLocations")
            .is_none_or(|value| value.is_array()));
    }
}

// ------------------------------------------------------------------- yara
//
// Every rule below is authored for these tests.

#[cfg(feature = "yara")]
mod yara {
    use super::*;

    const RULE_HIGH: &str = r#"rule fixture_marker_high {
    meta:
        severity = "high"
    strings:
        $a = "OXAUDIT-FIXTURE-ALPHA"
    condition:
        $a
}
"#;

    const RULE_LOW: &str = r#"rule fixture_marker_low {
    meta:
        severity = "low"
    strings:
        $a = "OXAUDIT-FIXTURE-BETA"
    condition:
        $a
}
"#;

    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            std::fs::create_dir_all(root.join("target/sub")).unwrap();
            std::fs::write(
                root.join("target/sub/hit.bin"),
                b"xx OXAUDIT-FIXTURE-ALPHA yy",
            )
            .unwrap();
            std::fs::write(root.join("target/plain.txt"), b"nothing here").unwrap();
            std::fs::write(root.join("high.yar"), RULE_HIGH).unwrap();
            std::fs::write(root.join("low.yar"), RULE_LOW).unwrap();
            Self { dir }
        }

        fn path(&self, relative: &str) -> String {
            self.dir
                .path()
                .join(relative)
                .to_string_lossy()
                .into_owned()
        }
    }

    fn stderr(output: &Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    #[test]
    fn a_match_is_reported_with_its_offset_and_gates_by_severity() {
        let f = Fixture::new();
        let output = run(&["yara", &f.path("target"), "--rules", &f.path("high.yar")]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("sub/hit.bin"), "{text}");
        assert!(text.contains("fixture_marker_high"), "{text}");
        assert!(text.contains("$a at offset 3 (21 byte(s))"), "{text}");

        let gated = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("high.yar"),
            "--fail-on",
            "high",
        ]);
        assert_eq!(code(&gated), 1, "{}", stderr(&gated));
        let not_gated = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("high.yar"),
            "--fail-on",
            "critical",
        ]);
        assert_eq!(code(&not_gated), 0);
    }

    #[test]
    fn json_output_carries_matches_and_the_run() {
        let f = Fixture::new();
        let output = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("high.yar"),
            "--format",
            "json",
            "-q",
        ]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["kind"], "yara");
        assert_eq!(value["state"], "completed");
        assert_eq!(value["matches"][0]["path"], "sub/hit.bin");
        assert_eq!(value["matches"][0]["strings"][0]["offset"], 3);
        assert_eq!(value["filesScanned"], 2);
    }

    #[test]
    fn no_match_exits_zero_and_says_no_rule_matched() {
        let f = Fixture::new();
        let output = run(&["yara", &f.path("target"), "--rules", &f.path("low.yar")]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("No rule matched"), "{text}");
        let lowered = text.to_lowercase();
        assert!(
            !lowered.contains("clean") && !lowered.contains("safe"),
            "{text}"
        );
    }

    const RULE_SECRET: &str = r#"rule fixture_secret : secrets {
    strings:
        $k = "AKIAIOSFODNN7EXAMPLE"
    condition:
        $k
}
"#;

    #[test]
    fn excerpts_of_rules_that_report_secrets_are_masked_in_text_json_and_sarif() {
        let f = Fixture::new();
        std::fs::write(
            f.dir.path().join("target/creds.txt"),
            b"key=AKIAIOSFODNN7EXAMPLE",
        )
        .unwrap();
        std::fs::write(f.dir.path().join("secret.yar"), RULE_SECRET).unwrap();
        let full = hex::encode(b"AKIAIOSFODNN7EXAMPLE");
        let prefix = hex::encode(b"AKIA");

        let text_out = run(&["yara", &f.path("target"), "--rules", &f.path("secret.yar")]);
        assert_eq!(code(&text_out), 0, "{}", stderr(&text_out));
        let text = stdout(&text_out);
        assert!(
            text.contains(&format!(
                "$k at offset 4 (20 byte(s)): {prefix}\u{2026} (masked"
            )),
            "{text}"
        );
        assert!(!text.contains(&full), "{text}");

        let json_out = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("secret.yar"),
            "--format",
            "json",
            "-q",
        ]);
        let json = String::from_utf8_lossy(&json_out.stdout).into_owned();
        assert!(!json.contains(&full), "{json}");
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        let string = &value["matches"][0]["strings"][0];
        assert_eq!(string["excerptHex"], prefix);
        assert_eq!(string["excerptMasked"], true);
        assert_eq!(string["length"], 20);

        let sarif_out = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("secret.yar"),
            "--format",
            "sarif",
            "-q",
        ]);
        let sarif = String::from_utf8_lossy(&sarif_out.stdout).into_owned();
        assert!(!sarif.contains(&full), "{sarif}");
        let value: serde_json::Value = serde_json::from_str(&sarif).unwrap();
        let region = &value["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"];
        assert_eq!(region["byteLength"], 20, "the length survives masking");
    }

    #[test]
    fn an_empty_target_is_incomplete_not_no_rule_matched() {
        let f = Fixture::new();
        std::fs::create_dir_all(f.dir.path().join("empty")).unwrap();
        let output = run(&["yara", &f.path("empty"), "--rules", &f.path("high.yar")]);
        assert_eq!(code(&output), 3, "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("No file was scanned"), "{text}");
        assert!(!text.contains("No rule matched"), "{text}");
        assert!(
            stderr(&output).contains("no file was scanned"),
            "{}",
            stderr(&output)
        );
    }

    #[test]
    fn sarif_output_is_a_valid_document_with_byte_regions() {
        let f = Fixture::new();
        let output = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("high.yar"),
            "--format",
            "sarif",
            "-q",
        ]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["version"], "2.1.0");
        let result = &value["runs"][0]["results"][0];
        assert_eq!(result["level"], "error");
        assert!(result["ruleId"]
            .as_str()
            .unwrap()
            .ends_with(":fixture_marker_high"));
        let region = &result["locations"][0]["physicalLocation"]["region"];
        assert_eq!(region["byteOffset"], 3);
        assert_eq!(region["byteLength"], 21);
        assert_eq!(
            result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "sub/hit.bin"
        );
        assert_eq!(
            value["runs"][0]["invocations"][0]["executionSuccessful"],
            true
        );
    }

    #[test]
    fn running_without_any_rules_is_a_usage_error() {
        let f = Fixture::new();
        let output = run(&["yara", &f.path("target")]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("no YARA rules"),
            "{}",
            stderr(&output)
        );

        // A pack database with nothing enabled in it is the same mistake.
        let output = run(&[
            "yara",
            &f.path("target"),
            "--pack-db",
            &f.path("packs.sqlite3"),
        ]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("no enabled YARA pack"),
            "{}",
            stderr(&output)
        );

        let output = run(&[
            "yara",
            &f.path("target"),
            "--pack",
            "x",
            "--rules",
            &f.path("high.yar"),
        ]);
        assert_eq!(code(&output), 2);
    }

    #[test]
    fn a_broken_rule_is_skipped_and_the_good_rules_still_scan() {
        let f = Fixture::new();
        std::fs::create_dir_all(f.dir.path().join("rules")).unwrap();
        std::fs::write(f.dir.path().join("rules/good.yar"), RULE_HIGH).unwrap();
        std::fs::write(
            f.dir.path().join("rules/broken.yar"),
            "rule broken { condition: $missing }",
        )
        .unwrap();
        let output = run(&["yara", &f.path("target"), "--rules", &f.path("rules")]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("fixture_marker_high"), "{text}");
        assert!(text.contains("1 rule file(s) did not compile"), "{text}");
        assert!(text.contains("broken.yar"), "{text}");
    }

    #[test]
    fn installed_packs_scan_and_a_tampered_pack_makes_the_run_incomplete() {
        let f = Fixture::new();
        let db = f.path("store/rule-packs.sqlite3");
        let install = run(&[
            "signature-pack",
            "install",
            "--db",
            &db,
            "--kind",
            "yara",
            "--name",
            "Fixture pack",
            "--license",
            "Apache-2.0",
            &f.path("high.yar"),
        ]);
        assert_eq!(code(&install), 0, "{}", stderr(&install));
        assert!(
            stdout(&install).contains("1 rule(s)"),
            "{}",
            stdout(&install)
        );

        let listed = run(&["signature-pack", "list", "--db", &db, "--json"]);
        let packs: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
        let id = packs[0]["id"].as_str().unwrap().to_owned();
        assert_eq!(packs[0]["license"], "Apache-2.0");

        let scan = run(&["yara", &f.path("target"), "--pack-db", &db, "-q"]);
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        assert!(stdout(&scan).contains("fixture_marker_high"));

        // Disabled: no pack applies by default (usage error), but --pack still selects it.
        assert_eq!(
            code(&run(&["signature-pack", "disable", "--db", &db, &id])),
            0
        );
        let none = run(&["yara", &f.path("target"), "--pack-db", &db, "-q"]);
        assert_eq!(code(&none), 2);
        let explicit = run(&[
            "yara",
            &f.path("target"),
            "--pack-db",
            &db,
            "--pack",
            &id,
            "-q",
        ]);
        assert_eq!(code(&explicit), 0, "{}", stderr(&explicit));
        assert_eq!(
            code(&run(&["signature-pack", "enable", "--db", &db, &id])),
            0
        );

        // Tamper with the stored file: the pack is skipped, the other rules
        // still run, and the run ends incomplete (exit 3) with the reason.
        let stored = f
            .dir
            .path()
            .join("store/sigpacks/yara")
            .join(&id)
            .join("high.yar");
        std::fs::write(&stored, "rule evil { condition: true }").unwrap();
        let tampered = run(&[
            "yara",
            &f.path("target"),
            "--pack-db",
            &db,
            "--rules",
            &f.path("low.yar"),
            "-q",
        ]);
        assert_eq!(code(&tampered), 3, "{}", stderr(&tampered));
        assert!(
            stderr(&tampered).contains("incomplete"),
            "{}",
            stderr(&tampered)
        );
        assert!(stderr(&tampered).contains(&id), "{}", stderr(&tampered));
        // The report is printed above, so the wording points up, and only the
        // reasons are listed as reasons.
        assert!(
            stderr(&tampered)
                .contains("the matches reported above are real findings; coverage was partial"),
            "{}",
            stderr(&tampered)
        );
        assert!(
            !stderr(&tampered).contains("matches below"),
            "{}",
            stderr(&tampered)
        );
        assert!(
            stdout(&tampered).contains("No rule matched"),
            "{}",
            stdout(&tampered)
        );

        // Only the tampered pack: no rules apply, so the scan fails outright.
        let only = run(&["yara", &f.path("target"), "--pack-db", &db, "-q"]);
        assert_eq!(code(&only), 3, "{}", stderr(&only));
        assert!(stderr(&only).contains("No YARA rules"), "{}", stderr(&only));
        // The pack exists; it failed verification. The message says that,
        // names the pack and the reason, and does not claim none is installed.
        assert!(
            stderr(&only).contains("failed verification"),
            "{}",
            stderr(&only)
        );
        assert!(stderr(&only).contains(&id), "{}", stderr(&only));
        assert!(
            !stderr(&only).contains("No enabled YARA pack is installed"),
            "{}",
            stderr(&only)
        );

        assert_eq!(
            code(&run(&["signature-pack", "remove", "--db", &db, &id])),
            0
        );
        assert!(!f.dir.path().join("store/sigpacks/yara").join(&id).exists());
    }

    #[test]
    fn a_stored_yara_run_exports_sarif_and_refuses_inventory_formats() {
        let f = Fixture::new();
        let db = f.path("runs/runs.sqlite3");
        let scan = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("high.yar"),
            "--db",
            &db,
            "--format",
            "json",
            "-q",
        ]);
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let value: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
        let run_id = value["runId"].as_str().unwrap().to_owned();

        let sarif = run(&["export", "--db", &db, "--run", &run_id, "--format", "sarif"]);
        assert_eq!(code(&sarif), 0, "{}", stderr(&sarif));
        let doc: serde_json::Value = serde_json::from_slice(&sarif.stdout).unwrap();
        assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 1);
        assert_eq!(doc["runs"][0]["results"][0]["level"], "error");

        let sbom = run(&[
            "export",
            "--db",
            &db,
            "--run",
            &run_id,
            "--format",
            "cyclonedx",
        ]);
        // Same as every other export that cannot be rendered (OpenVEX with no
        // advisories, ticket CSV of a partial run): a failure, exit 3.
        assert_eq!(code(&sbom), 3, "{}", stderr(&sbom));
        assert!(
            stderr(&sbom).contains("not supported for YARA"),
            "{}",
            stderr(&sbom)
        );

        let listed = run(&["runs", "--db", &db, "--kind", "yara", "--json"]);
        assert_eq!(code(&listed), 0, "{}", stderr(&listed));
        assert!(stdout(&listed).contains(&run_id));
    }

    #[test]
    fn every_rule_file_failing_to_compile_is_reported_as_that() {
        let f = Fixture::new();
        std::fs::create_dir_all(f.dir.path().join("broken")).unwrap();
        std::fs::write(
            f.dir.path().join("broken/broken.yar"),
            "rule broken { condition: $missing }",
        )
        .unwrap();
        let output = run(&["yara", &f.path("target"), "--rules", &f.path("broken")]);
        assert_eq!(code(&output), 3, "{}", stderr(&output));
        let message = stderr(&output);
        assert!(message.contains("none of them compiled"), "{message}");
        assert!(message.contains("broken.yar"), "{message}");
        assert!(
            !message.contains("No enabled YARA pack is installed"),
            "{message}"
        );
    }

    #[test]
    fn signature_pack_install_needs_a_name_and_a_licence() {
        let f = Fixture::new();
        let db = f.path("store/rule-packs.sqlite3");
        for (name, license, flag) in [
            ("Pack", "", "--license"),
            ("Pack", "   ", "--license"),
            ("", "Apache-2.0", "--name"),
            ("  ", "Apache-2.0", "--name"),
        ] {
            let output = run(&[
                "signature-pack",
                "install",
                "--db",
                &db,
                "--kind",
                "yara",
                "--name",
                name,
                "--license",
                license,
                &f.path("high.yar"),
            ]);
            assert_eq!(
                code(&output),
                2,
                "{name:?} {license:?}: {}",
                stderr(&output)
            );
            let message = stderr(&output);
            assert!(
                message.contains(&format!("{flag} must not be empty")),
                "{message}"
            );
            assert!(!message.contains("you recorded"), "{message}");
        }
        let listed = run(&["signature-pack", "list", "--db", &db, "--json"]);
        assert_eq!(stdout(&listed).trim(), "[]", "nothing was installed");
    }

    #[test]
    fn format_accepts_only_the_four_report_formats() {
        let f = Fixture::new();
        for format in [
            "cyclonedx",
            "spdx",
            "openvex",
            "junit",
            "gitlab-code-quality",
        ] {
            let output = run(&[
                "yara",
                &f.path("target"),
                "--rules",
                &f.path("high.yar"),
                "--format",
                format,
            ]);
            assert_eq!(code(&output), 2, "{format}: {}", stderr(&output));
            assert!(
                stderr(&output).contains("[possible values: text, json, sarif, oxaudit-json]"),
                "{}",
                stderr(&output)
            );
        }
        let help = stdout(&run(&["yara", "--help"]));
        let section = help
            .split("--format <FORMAT>")
            .nth(1)
            .and_then(|rest| rest.split("--output").next())
            .expect("the --format help");
        let listed: Vec<&str> = section
            .lines()
            .filter_map(|line| line.trim().strip_prefix("- "))
            .filter_map(|line| line.split(':').next())
            .collect();
        assert_eq!(listed, ["text", "json", "sarif", "oxaudit-json"], "{help}");
    }

    #[test]
    fn strict_makes_uncompilable_rule_files_a_failure_and_is_off_by_default() {
        let f = Fixture::new();
        std::fs::create_dir_all(f.dir.path().join("rules")).unwrap();
        std::fs::write(f.dir.path().join("rules/good.yar"), RULE_HIGH).unwrap();
        std::fs::write(
            f.dir.path().join("rules/broken.yar"),
            "rule broken { condition: $missing }",
        )
        .unwrap();
        let rules = f.path("rules");

        let lenient = run(&["yara", &f.path("target"), "--rules", &rules]);
        assert_eq!(code(&lenient), 0, "{}", stderr(&lenient));
        assert!(stdout(&lenient).contains("broken.yar"));

        let strict = run(&["yara", &f.path("target"), "--rules", &rules, "--strict"]);
        assert_eq!(code(&strict), 3, "{}", stderr(&strict));
        assert!(
            stdout(&strict).contains("fixture_marker_high"),
            "the report is still printed"
        );
        let message = stderr(&strict);
        assert!(message.contains("--strict: 1 rule file(s)"), "{message}");
        assert!(message.contains("broken.yar"), "{message}");

        // Every rule compiled: --strict changes nothing, and --fail-on still gates.
        let clean = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("high.yar"),
            "--strict",
        ]);
        assert_eq!(code(&clean), 0, "{}", stderr(&clean));
        let gated = run(&[
            "yara",
            &f.path("target"),
            "--rules",
            &f.path("high.yar"),
            "--strict",
            "--fail-on",
            "high",
        ]);
        assert_eq!(code(&gated), 1, "{}", stderr(&gated));
    }
}

// --------------------------------------------------------------- template
//
// Every template below is authored for these tests.

#[cfg(feature = "templates")]
mod template {
    use super::*;

    const WORD: &str = r#"id: fixture-marker-word
info:
  name: Fixture marker word
  author: oxaudit-tests
  severity: high
  tags: fixture,marker
file:
  - extensions:
      - conf
    matchers:
      - type: word
        words:
          - "OXAUDIT-FIXTURE-MARKER"
"#;

    const SECRET: &str = r#"id: fixture-token
info:
  name: Fixture token
  author: oxaudit-tests
  severity: medium
  tags: token,exposure
file:
  - extensions:
      - env
    matchers:
      - type: regex
        regex:
          - 'FIXTURE_TOKEN=[A-Za-z0-9]{20,}'
    extractors:
      - type: regex
        name: value
        group: 1
        regex:
          - 'FIXTURE_TOKEN=([A-Za-z0-9]{20,})'
"#;

    const DOS: &str = r#"id: fixture-dos
info:
  name: Fixture dos
  author: oxaudit-tests
  severity: high
  tags: dos
file:
  - extensions: [all]
    matchers:
      - type: word
        words: ["DOS-FIXTURE-MARKER"]
"#;

    const HTTP_ONLY: &str = r#"id: fixture-http-only
info:
  name: Fixture http only
  author: oxaudit-tests
  severity: info
http:
  - path:
      - "{{BaseURL}}/fixture"
    matchers:
      - type: status
        status:
          - 200
"#;

    const SECRET_VALUE: &str = "Zx9Qw3Lm7Rt2Vb5Nc8Kd";

    struct Fixture {
        dir: tempfile::TempDir,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            std::fs::create_dir_all(root.join("target/sub")).unwrap();
            std::fs::create_dir_all(root.join("templates")).unwrap();
            std::fs::write(
                root.join("target/sub/app.conf"),
                "alpha\nbeta OXAUDIT-FIXTURE-MARKER here\n",
            )
            .unwrap();
            std::fs::write(
                root.join("target/app.env"),
                format!("FIXTURE_TOKEN={SECRET_VALUE}\n"),
            )
            .unwrap();
            std::fs::write(root.join("target/plain.txt"), b"nothing here").unwrap();
            std::fs::write(root.join("templates/word.yaml"), WORD).unwrap();
            std::fs::write(root.join("templates/secret.yaml"), SECRET).unwrap();
            std::fs::write(root.join("templates/dos.yaml"), DOS).unwrap();
            std::fs::write(root.join("templates/http.yaml"), HTTP_ONLY).unwrap();
            Self { dir }
        }

        fn path(&self, relative: &str) -> String {
            self.dir
                .path()
                .join(relative)
                .to_string_lossy()
                .into_owned()
        }
    }

    fn stderr(output: &Output) -> String {
        String::from_utf8_lossy(&output.stderr).into_owned()
    }

    #[test]
    fn a_match_is_reported_with_its_line_gates_by_severity_and_lists_what_was_not_evaluated() {
        let f = Fixture::new();
        let output = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--templates",
            &f.path("templates"),
        ]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("sub/app.conf"), "{text}");
        assert!(text.contains("[high] Fixture marker word"), "{text}");
        assert!(
            text.contains("2:6  beta OXAUDIT-FIXTURE-MARKER here"),
            "{text}"
        );
        // The dos template and the network-only template are counted and
        // grouped by reason, and the summary states the count.
        assert!(
            text.contains("2 template(s) or template check(s) were not evaluated"),
            "{text}"
        );
        assert!(text.contains("1 x tagged `dos`"), "{text}");
        assert!(text.contains("1 x needs a live target"), "{text}");
        // Not evaluated does not make the scan incomplete.
        assert!(
            !stderr(&output).contains("incomplete"),
            "{}",
            stderr(&output)
        );

        let gated = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--templates",
            &f.path("templates"),
            "--fail-on",
            "high",
        ]);
        assert_eq!(code(&gated), 1, "{}", stderr(&gated));
        let not_gated = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--templates",
            &f.path("templates"),
            "--fail-on",
            "critical",
        ]);
        assert_eq!(code(&not_gated), 0);
    }

    #[test]
    fn filters_select_templates_and_credentials_are_masked_in_every_format() {
        let f = Fixture::new();
        for format in ["text", "json", "sarif", "oxaudit-json"] {
            let output = run(&[
                "template",
                "--path",
                &f.path("target"),
                "--templates",
                &f.path("templates"),
                "--tags",
                "token",
                "--severity",
                "medium,high",
                "--id",
                "fixture-token",
                "--format",
                format,
                "-q",
            ]);
            assert_eq!(code(&output), 0, "{format}: {}", stderr(&output));
            let text = stdout(&output);
            assert!(
                !text.contains(SECRET_VALUE),
                "{format} leaked the credential"
            );
            assert!(
                !text.contains("FIXTURE_TOKEN="),
                "{format} leaked matched text"
            );
            if format == "json" {
                let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(value["kind"], "template");
                assert_eq!(value["state"], "completed");
                assert_eq!(value["mode"], "path");
                assert_eq!(value["templatesRun"], 1);
                assert_eq!(value["matches"].as_array().unwrap().len(), 1);
                assert_eq!(
                    value["matches"][0]["extracted"][0][1][0],
                    "Zx9Q\u{2026} (20 chars)"
                );
                assert_eq!(value["requestsSent"], 0);
            }
        }
        let text = stdout(&run(&[
            "template",
            "--path",
            &f.path("target"),
            "--templates",
            &f.path("templates"),
            "--id",
            "fixture-token",
        ]));
        assert!(text.contains("value: Zx9Q\u{2026} (20 chars)"), "{text}");
    }

    #[test]
    fn dos_never_runs_and_intrusive_needs_its_switch() {
        let f = Fixture::new();
        std::fs::write(f.dir.path().join("target/dos.conf"), "DOS-FIXTURE-MARKER").unwrap();
        let output = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--templates",
            &f.path("templates"),
            "--include-intrusive",
            "--format",
            "json",
            "-q",
        ]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(value["matches"]
            .as_array()
            .unwrap()
            .iter()
            .all(|m| m["templateId"] != "fixture-dos"));
        assert!(value["notEvaluated"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["templateId"] == "fixture-dos"));
    }

    #[test]
    fn no_match_exits_zero_and_says_no_template_matched() {
        let f = Fixture::new();
        // Without an .env file under target/sub, the token template reads
        // nothing: that is incomplete, not "no template matched".
        let args = [
            "template",
            "--path",
            &f.path("target/sub"),
            "--templates",
            &f.path("templates"),
            "--id",
            "fixture-token",
        ];
        let nothing = run(&args);
        assert_eq!(code(&nothing), 3, "{}", stderr(&nothing));
        assert!(
            stdout(&nothing).contains("No file was evaluated"),
            "{}",
            stdout(&nothing)
        );
        assert!(!stdout(&nothing).contains("No template matched"));
        assert!(
            stderr(&nothing).contains("none could be evaluated"),
            "{}",
            stderr(&nothing)
        );

        std::fs::write(f.dir.path().join("target/sub/other.env"), "NOTHING=here\n").unwrap();
        let output = run(&args);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let text = stdout(&output);
        assert!(text.contains("No template matched"), "{text}");
        let lowered = text.to_lowercase();
        assert!(
            !lowered.contains("clean") && !lowered.contains("safe") && !lowered.contains("secure"),
            "{text}"
        );
    }

    #[test]
    fn sarif_output_is_a_valid_document_with_line_regions() {
        let f = Fixture::new();
        let output = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--templates",
            &f.path("templates"),
            "--id",
            "fixture-marker-word",
            "--format",
            "sarif",
            "-q",
        ]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["version"], "2.1.0");
        let result = &value["runs"][0]["results"][0];
        assert_eq!(result["level"], "error");
        assert_eq!(result["ruleId"], "adhoc/fixture-marker-word");
        let physical = &result["locations"][0]["physicalLocation"];
        assert_eq!(physical["artifactLocation"]["uri"], "sub/app.conf");
        assert_eq!(physical["region"]["startLine"], 2);
        assert_eq!(physical["region"]["startColumn"], 6);
        assert_eq!(physical["region"]["endColumn"], 28);
        assert_eq!(result["properties"]["tags"][0], "fixture");
        assert_eq!(
            value["runs"][0]["tool"]["driver"]["rules"][0]["name"],
            "Fixture marker word"
        );
    }

    #[test]
    fn usage_errors_exit_two_and_explain_themselves() {
        let f = Fixture::new();
        let target = f.path("target");
        let templates = f.path("templates");

        let output = run(&["template", "--templates", &templates]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("nothing to scan"),
            "{}",
            stderr(&output)
        );

        let output = run(&[
            "template",
            "--path",
            &target,
            "--target",
            "https://lab.example.test",
            "--i-am-authorized",
            "--templates",
            &templates,
        ]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("separate scans"),
            "{}",
            stderr(&output)
        );

        let output = run(&[
            "template",
            "--target",
            "https://lab.example.test",
            "--templates",
            &templates,
        ]);
        assert_eq!(code(&output), 2);
        let message = stderr(&output);
        assert!(message.contains("sends network traffic"), "{message}");
        assert!(message.contains("--i-am-authorized"), "{message}");

        let output = run(&["template", "--path", &target]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("no templates"),
            "{}",
            stderr(&output)
        );

        let output = run(&[
            "template",
            "--path",
            &target,
            "--templates",
            &templates,
            "--pack",
            "x",
        ]);
        assert_eq!(code(&output), 2);

        let output = run(&[
            "template",
            "--path",
            &target,
            "--templates",
            &templates,
            "--severity",
            "urgent",
        ]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("unknown --severity"),
            "{}",
            stderr(&output)
        );

        let output = run(&[
            "template",
            "--target-file",
            &f.path("missing.txt"),
            "--i-am-authorized",
            "--templates",
            &templates,
        ]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("--target-file"),
            "{}",
            stderr(&output)
        );
    }

    const LIVE_MARKER: &str = r#"id: live-marker
info:
  name: Live marker
  author: oxaudit-tests
  severity: high
  tags: fixture
http:
  - method: GET
    path:
      - "{{BaseURL}}/fixture"
    matchers:
      - type: word
        name: marker
        words:
          - "OXAUDIT-LIVE-MARKER"
"#;

    const LIVE_TOKEN: &str = r#"id: live-token
info:
  name: Live token
  author: oxaudit-tests
  severity: medium
  tags: token,exposure
http:
  - method: GET
    path:
      - "{{BaseURL}}/token"
    matchers:
      - type: regex
        regex:
          - 'LIVE_TOKEN=[A-Za-z0-9]{20,}'
    extractors:
      - type: regex
        name: value
        group: 1
        regex:
          - 'LIVE_TOKEN=([A-Za-z0-9]{20,})'
"#;

    const LIVE_TOKEN_VALUE: &str = "Mn3Bv5Cx7Zl9Kj2Hg4Fd";

    /// A loopback HTTP server on a thread, recording each request path.
    /// Nothing else on the network is contacted.
    struct Listener {
        port: u16,
        paths: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    }

    impl Listener {
        fn start() -> Self {
            use std::io::{Read, Write};
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let paths = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen = paths.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") && head.len() < 65536 {
                        match stream.read(&mut byte) {
                            Ok(1) => head.push(byte[0]),
                            _ => break,
                        }
                        if head.first() == Some(&0x16) {
                            break;
                        }
                    }
                    if !head.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let text = String::from_utf8_lossy(&head).into_owned();
                    let path = text.split_whitespace().nth(1).unwrap_or("").to_owned();
                    seen.lock().unwrap().push(path.clone());
                    let (status, body) = match path.as_str() {
                        "/fixture" => (
                            200,
                            format!("hello OXAUDIT-LIVE-MARKER {}", "x".repeat(400)),
                        ),
                        "/token" => (200, format!("LIVE_TOKEN={LIVE_TOKEN_VALUE}\n")),
                        _ => (404, "not here".to_string()),
                    };
                    let _ = stream.write_all(
                        format!(
                            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    );
                }
            });
            Self { port, paths }
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }

        fn hits(&self) -> usize {
            self.paths.lock().unwrap().len()
        }
    }

    fn live_templates(f: &Fixture) -> String {
        let dir = f.dir.path().join("live-templates");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("marker.yaml"), LIVE_MARKER).unwrap();
        std::fs::write(dir.join("token.yaml"), LIVE_TOKEN).unwrap();
        dir.to_string_lossy().into_owned()
    }

    #[test]
    fn a_live_target_scan_reports_matches_by_target_and_the_scope_it_used() {
        let f = Fixture::new();
        let templates = live_templates(&f);
        let server = Listener::start();
        let target = server.url();
        let output = run(&[
            "template",
            "--target",
            &target,
            "--i-am-authorized",
            "--templates",
            &templates,
            "--rate-limit",
            "200",
            "--concurrency",
            "2",
            "--timeout",
            "5",
            "--max-requests",
            "50",
        ]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        assert_eq!(server.hits(), 2, "one request per template");
        let text = stdout(&output);
        assert!(text.contains(&format!("\n{target}\n")), "{text}");
        assert!(
            text.contains("[high] Live marker  (adhoc/live-marker, http)"),
            "{text}"
        );
        assert!(text.contains("matchers: marker"), "{text}");
        assert!(
            text.contains(&format!("request: GET {target}/fixture HTTP/1.1")),
            "{text}"
        );
        // The response excerpt is cut at 300 characters in text mode.
        let response = text
            .lines()
            .find(|line| line.trim_start().starts_with("response: HTTP/1.1 200"))
            .expect("the marker's response line");
        assert!(response.contains("OXAUDIT-LIVE-MARKER"), "{response}");
        assert!(!response.contains(&"x".repeat(350)), "{response}");
        // A credential template's response is never printed.
        assert!(
            text.contains("response: withheld (this template reports credentials)"),
            "{text}"
        );
        assert!(!text.contains(LIVE_TOKEN_VALUE), "{text}");
        assert!(text.contains("value: Mn3B\u{2026} (20 chars)"), "{text}");
        assert!(text.contains("\nScope:\n  requests sent: 2\n"), "{text}");
        assert!(
            text.contains("requests refused by scope (not sent): 0"),
            "{text}"
        );
        assert!(text.contains("unreachable targets: none"), "{text}");
        let lowered = text.to_lowercase();
        assert!(
            !lowered.contains("clean") && !lowered.contains(" safe") && !lowered.contains("secure"),
            "{text}"
        );

        let json = run(&[
            "template",
            "--target",
            &target,
            "--i-am-authorized",
            "--templates",
            &templates,
            "--format",
            "json",
            "-q",
        ]);
        assert_eq!(code(&json), 0, "{}", stderr(&json));
        let value: serde_json::Value = serde_json::from_slice(&json.stdout).unwrap();
        assert_eq!(value["mode"], "targets");
        assert_eq!(value["state"], "completed");
        assert_eq!(value["authorization"]["acknowledged"], true);
        assert!(value["authorization"]["statement"]
            .as_str()
            .unwrap()
            .contains("--i-am-authorized"));
        assert!(value["authorization"]["acknowledgedAtMs"].as_u64().unwrap() > 0);
        assert_eq!(value["requestsSent"], 2);
        let marker = value["matches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["templateId"] == "live-marker")
            .unwrap();
        assert_eq!(marker["exchange"]["target"], target.as_str());
        assert!(!String::from_utf8_lossy(&json.stdout).contains(LIVE_TOKEN_VALUE));

        let sarif = run(&[
            "template",
            "--target",
            &target,
            "--i-am-authorized",
            "--templates",
            &templates,
            "--format",
            "sarif",
            "-q",
        ]);
        assert_eq!(code(&sarif), 0, "{}", stderr(&sarif));
        let document = String::from_utf8_lossy(&sarif.stdout).into_owned();
        let value: serde_json::Value = serde_json::from_str(&document).unwrap();
        let results = value["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        for result in results {
            assert_eq!(
                result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                target.as_str()
            );
        }
        for leaked in ["GET ", "HTTP/1.1", "OXAUDIT-LIVE-MARKER", LIVE_TOKEN_VALUE] {
            assert!(!document.contains(leaked), "SARIF carries {leaked}");
        }
    }

    #[test]
    fn live_target_usage_errors_send_nothing() {
        let f = Fixture::new();
        let templates = live_templates(&f);
        let server = Listener::start();
        let target = server.url();

        let output = run(&["template", "--target", &target, "--templates", &templates]);
        assert_eq!(code(&output), 2);
        let message = stderr(&output);
        assert!(message.contains("--i-am-authorized"), "{message}");

        let output = run(&[
            "template",
            "--target",
            &target,
            "--i-am-authorized",
            "--templates",
            &templates,
            "--concurrency",
            "0",
        ]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("--concurrency"),
            "{}",
            stderr(&output)
        );

        let output = run(&[
            "template",
            "--target",
            &target,
            "--i-am-authorized",
            "--templates",
            &templates,
            "--proxy",
            "http://user:pw@127.0.0.1:9",
        ]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("user name or password"),
            "{}",
            stderr(&output)
        );

        let output = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--templates",
            &templates,
            "--rate-limit",
            "5",
        ]);
        assert_eq!(code(&output), 2);
        assert!(
            stderr(&output).contains("live scans"),
            "{}",
            stderr(&output)
        );

        // A target the scope cannot parse is a usage error before anything is
        // sent, and names the target.
        let output = run(&[
            "template",
            "--target",
            &target,
            "--target",
            "ftp://lab.invalid",
            "--i-am-authorized",
            "--templates",
            &templates,
        ]);
        assert_eq!(code(&output), 2, "{}", stderr(&output));
        assert!(
            stderr(&output).contains("`ftp://lab.invalid`"),
            "{}",
            stderr(&output)
        );
        assert!(stdout(&output).is_empty(), "no report for a failed scan");

        assert_eq!(server.hits(), 0, "no usage error sent anything");
    }

    #[test]
    fn bad_targets_are_usage_errors_and_send_nothing() {
        let f = Fixture::new();
        let templates = live_templates(&f);
        let server = Listener::start();
        let live = server.url();
        let many = std::iter::repeat_n("10.0.0.1\n", 1001).collect::<String>();
        std::fs::write(f.dir.path().join("many.txt"), many).unwrap();
        let cases: [(&str, Vec<&str>); 5] = [
            ("wildcard", vec!["--target", "*.example.com"]),
            ("cidr", vec!["--target", "10.0.0.0/16"]),
            (
                "credentials",
                vec!["--target", "http://user:secret@lab.invalid/"],
            ),
            ("scheme", vec!["--target", "gopher://lab.invalid"]),
            ("count", vec!["--target-file", "many.txt"]),
        ];
        for (label, extra) in cases {
            let mut args = vec!["template".to_string(), "--target".into(), live.clone()];
            for arg in extra {
                args.push(if arg == "many.txt" {
                    f.path("many.txt")
                } else {
                    arg.to_string()
                });
            }
            args.extend([
                "--i-am-authorized".into(),
                "--templates".into(),
                templates.clone(),
            ]);
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let output = run(&refs);
            assert_eq!(code(&output), 2, "{label}: {}", stderr(&output));
            assert!(stdout(&output).is_empty(), "{label}");
            if label == "count" {
                // One shared limit: the scope's, named in the message.
                assert!(
                    stderr(&output).contains("at most 1000 targets"),
                    "{}",
                    stderr(&output)
                );
            }
        }
        assert_eq!(server.hits(), 0, "nothing was sent");
    }

    #[test]
    fn a_scan_with_no_runnable_template_says_why() {
        let f = Fixture::new();
        let target = f.path("target");
        let scan = |dir: &str, extra: &[&str]| {
            let mut args = vec!["template", "--path", &target, "--templates", dir, "-q"];
            args.extend_from_slice(extra);
            run(&args)
        };
        let only = |name: &str, body: &str| {
            let dir = f.dir.path().join(format!("only-{name}"));
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(format!("{name}.yaml")), body).unwrap();
            dir.to_string_lossy().into_owned()
        };

        let output = scan(&f.path("templates"), &["--tags", "no-such-tag"]);
        assert_eq!(code(&output), 3, "{}", stderr(&output));
        assert!(
            stderr(&output).contains("left out by the tag, severity or id filters"),
            "{}",
            stderr(&output)
        );

        let output = scan(&only("dos", DOS), &[]);
        assert_eq!(code(&output), 3, "{}", stderr(&output));
        assert!(
            stderr(&output).contains("tagged `dos`, which never run"),
            "{}",
            stderr(&output)
        );

        let output = scan(&only("http", HTTP_ONLY), &[]);
        assert_eq!(code(&output), 3, "{}", stderr(&output));
        assert!(
            stderr(&output).contains("are not file-protocol templates for a local path scan"),
            "{}",
            stderr(&output)
        );

        let output = scan(&only("broken", "id: [\n"), &[]);
        assert_eq!(code(&output), 3, "{}", stderr(&output));
        assert!(
            stderr(&output).contains("none of them loaded as a template"),
            "{}",
            stderr(&output)
        );
    }

    #[test]
    fn format_accepts_only_the_four_report_formats() {
        let f = Fixture::new();
        for format in ["cyclonedx", "spdx", "openvex", "junit", "jira-csv"] {
            let output = run(&[
                "template",
                "--path",
                &f.path("target"),
                "--templates",
                &f.path("templates"),
                "--format",
                format,
            ]);
            assert_eq!(code(&output), 2, "{format}: {}", stderr(&output));
            assert!(
                stderr(&output).contains("[possible values: text, json, sarif, oxaudit-json]"),
                "{}",
                stderr(&output)
            );
        }
        let help = stdout(&run(&["template", "--help"]));
        let section = help
            .split("--format <FORMAT>")
            .nth(1)
            .and_then(|rest| rest.split("--output").next())
            .expect("the --format help");
        let listed: Vec<&str> = section
            .lines()
            .filter_map(|line| line.trim().strip_prefix("- "))
            .filter_map(|line| line.split(':').next())
            .collect();
        assert_eq!(listed, ["text", "json", "sarif", "oxaudit-json"], "{help}");
    }

    #[test]
    fn strict_makes_unloadable_template_files_a_failure_but_not_unsupported_ones() {
        let f = Fixture::new();
        let target = f.path("target");
        // The fixture's own templates include a `dos` one and a network-only
        // one: "not evaluated" is expected in any pack, and --strict ignores it.
        let clean = run(&[
            "template",
            "--path",
            &target,
            "--templates",
            &f.path("templates"),
            "--strict",
        ]);
        assert_eq!(code(&clean), 0, "{}", stderr(&clean));
        assert!(stdout(&clean).contains("were not evaluated"));

        let dir = f.dir.path().join("strict-templates");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("word.yaml"), WORD).unwrap();
        std::fs::write(dir.join("broken.yaml"), "id: [\n").unwrap();
        let dir = dir.to_string_lossy().into_owned();

        let lenient = run(&["template", "--path", &target, "--templates", &dir]);
        assert_eq!(code(&lenient), 0, "{}", stderr(&lenient));
        assert!(
            stdout(&lenient).contains("broken.yaml"),
            "{}",
            stdout(&lenient)
        );

        let strict = run(&[
            "template",
            "--path",
            &target,
            "--templates",
            &dir,
            "--strict",
        ]);
        assert_eq!(code(&strict), 3, "{}", stderr(&strict));
        assert!(
            stdout(&strict).contains("fixture-marker-word"),
            "the report is still printed"
        );
        let message = stderr(&strict);
        assert!(
            message.contains("--strict: 1 template file(s)"),
            "{message}"
        );
        assert!(message.contains("broken.yaml"), "{message}");
    }

    #[test]
    fn a_target_file_is_read_and_its_targets_are_scanned() {
        let f = Fixture::new();
        let templates = live_templates(&f);
        let server = Listener::start();
        std::fs::write(
            f.dir.path().join("targets.txt"),
            format!("# lab\n{}\n\n", server.url()),
        )
        .unwrap();
        let output = run(&[
            "template",
            "--target-file",
            &f.path("targets.txt"),
            "--i-am-authorized",
            "--templates",
            &templates,
            "--format",
            "json",
            "-q",
        ]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(value["target"], server.url().as_str());
        assert_eq!(server.hits(), 2);
    }

    #[test]
    fn installed_packs_scan_and_a_tampered_pack_makes_the_run_incomplete() {
        let f = Fixture::new();
        let db = f.path("store/rule-packs.sqlite3");
        let install = run(&[
            "signature-pack",
            "install",
            "--db",
            &db,
            "--kind",
            "nuclei",
            "--name",
            "Fixture pack",
            "--license",
            "Apache-2.0",
            &f.path("templates"),
        ]);
        assert_eq!(code(&install), 0, "{}", stderr(&install));
        let listed = run(&["signature-pack", "list", "--db", &db, "--json"]);
        let packs: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
        let id = packs[0]["id"].as_str().unwrap().to_owned();
        assert_eq!(packs[0]["protocols"]["file"], 3);
        assert_eq!(packs[0]["protocols"]["http"], 1);

        let scan = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--pack-db",
            &db,
            "-q",
        ]);
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        assert!(
            stdout(&scan).contains(&format!("{id}/fixture-marker-word")),
            "{}",
            stdout(&scan)
        );

        let stored = f
            .dir
            .path()
            .join("store/sigpacks/nuclei")
            .join(&id)
            .join("word.yaml");
        std::fs::write(&stored, "id: evil\n").unwrap();
        let tampered = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--pack-db",
            &db,
            "--templates",
            &f.path("templates"),
            "-q",
        ]);
        assert_eq!(code(&tampered), 3, "{}", stderr(&tampered));
        assert!(
            stderr(&tampered).contains("incomplete"),
            "{}",
            stderr(&tampered)
        );
        assert!(stderr(&tampered).contains(&id), "{}", stderr(&tampered));
        assert!(
            stdout(&tampered).contains("fixture-marker-word"),
            "the report still prints"
        );
        // Reasons and notes are separate sections: the pack is a reason, the
        // "not evaluated" count is only a note.
        let message = stderr(&tampered);
        assert!(
            message.contains("the matches reported above are real findings; coverage was partial"),
            "{message}"
        );
        assert!(!message.contains("matches below"), "{message}");
        let (reasons, notes) = message
            .split_once("Notes (not reasons):")
            .expect("a notes section");
        assert!(reasons.contains(&id), "{message}");
        assert!(!reasons.contains("not evaluated"), "{message}");
        assert!(notes.contains("not evaluated"), "{message}");

        // Only the tampered pack: no templates apply, and the message says
        // the pack failed verification rather than that none is installed.
        let only = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--pack-db",
            &db,
            "-q",
        ]);
        assert_eq!(code(&only), 3, "{}", stderr(&only));
        assert!(
            stderr(&only).contains("failed verification"),
            "{}",
            stderr(&only)
        );
        assert!(stderr(&only).contains(&id), "{}", stderr(&only));
        assert!(
            !stderr(&only).contains("No enabled Nuclei pack is installed"),
            "{}",
            stderr(&only)
        );
    }

    #[test]
    fn a_stored_template_run_exports_sarif_lists_by_kind_and_refuses_inventory_formats() {
        let f = Fixture::new();
        let db = f.path("runs/runs.sqlite3");
        let scan = run(&[
            "template",
            "--path",
            &f.path("target"),
            "--templates",
            &f.path("templates"),
            "--db",
            &db,
            "--format",
            "json",
            "-q",
        ]);
        assert_eq!(code(&scan), 0, "{}", stderr(&scan));
        let value: serde_json::Value = serde_json::from_slice(&scan.stdout).unwrap();
        let run_id = value["runId"].as_str().unwrap().to_owned();

        let sarif = run(&["export", "--db", &db, "--run", &run_id, "--format", "sarif"]);
        assert_eq!(code(&sarif), 0, "{}", stderr(&sarif));
        let doc: serde_json::Value = serde_json::from_slice(&sarif.stdout).unwrap();
        assert_eq!(doc["runs"][0]["results"].as_array().unwrap().len(), 2);

        let sbom = run(&[
            "export",
            "--db",
            &db,
            "--run",
            &run_id,
            "--format",
            "cyclonedx",
        ]);
        assert_eq!(code(&sbom), 3, "{}", stderr(&sbom));
        assert!(
            stderr(&sbom).contains("not supported for template"),
            "{}",
            stderr(&sbom)
        );

        let listed = run(&["runs", "--db", &db, "--kind", "template", "--json"]);
        assert_eq!(code(&listed), 0, "{}", stderr(&listed));
        assert!(stdout(&listed).contains(&run_id));
    }
}

// --- CLI core/ci/sca audit regressions

#[test]
fn audit_scan_json_contains_the_persistence_receipt() {
    let project = project();
    let output = run(&[
        "scan",
        project.path().to_str().unwrap(),
        "--format",
        "json",
        "--quiet",
    ]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["persistence"]["status"], "saved");
    assert!(!report["findings"].as_array().unwrap().is_empty());
}

#[test]
fn audit_junit_fail_on_new_marks_introduced_cases_failed() {
    let project = project();
    let baseline = project.path().join("baseline.json");
    std::fs::write(&baseline, r#"{"findings":[]}"#).unwrap();
    let output = run(&[
        "scan",
        project.path().to_str().unwrap(),
        "--baseline",
        baseline.to_str().unwrap(),
        "--fail-on-new",
        "high",
        "--format",
        "junit",
        "--quiet",
    ]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = stdout(&output);
    assert!(!report.contains("failures=\"0\""), "{report}");
    assert!(report.contains("<failure message="), "{report}");
}

#[test]
fn audit_equivalent_rule_pack_paths_are_applied_once() {
    let packs = tempfile::tempdir().unwrap();
    rule_pack_fixture(packs.path());
    let project = rule_pack_project();
    let output = cli()
        .current_dir(packs.path())
        .args([
            "scan",
            project.path().to_str().unwrap(),
            "--rule-pack-file",
            "pack.toml",
            "--rule-pack-file",
            "./pack.toml",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(stderr(&output).contains("Applying 1 rule pack(s)"));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    let matches = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["ruleId"] == "rulepack.e2e/source.e2e-marker")
        .count();
    assert_eq!(matches, 1);
}

fn audit_external_corpus() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let sources = directory
        .path()
        .join("src/main/java/org/owasp/benchmark/testcode");
    std::fs::create_dir_all(&sources).unwrap();
    std::fs::write(
        sources.join("BenchmarkTest00002.java"),
        "class T { void f() throws Exception { Runtime.getRuntime().exec(\"ls -la\"); } }\n",
    )
    .unwrap();
    std::fs::write(
        directory.path().join("expectedresults-1.2.csv"),
        "# test name, category, real vulnerability, cwe\nBenchmarkTest00002,cmdi,false,78\n",
    )
    .unwrap();
    directory
}

#[test]
fn audit_external_score_breach_is_a_findings_exit() {
    let corpus = audit_external_corpus();
    let output = run(&[
        "external-benchmark",
        "--path",
        corpus.path().to_str().unwrap(),
        "--min-score",
        "1",
        "--json",
        "--quiet",
    ]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_str(&stdout(&output)).unwrap();
    assert_eq!(report["cases"], 1);
}

#[test]
fn audit_non_finite_thresholds_are_rejected_before_loading_a_corpus() {
    for arguments in [
        vec![
            "benchmark",
            "--corpus",
            "/definitely/not/here",
            "--min-precision",
            "NaN",
        ],
        vec![
            "benchmark",
            "--corpus",
            "/definitely/not/here",
            "--min-recall",
            "inf",
        ],
        vec![
            "external-benchmark",
            "--path",
            "/definitely/not/here",
            "--min-score",
            "NaN",
        ],
    ] {
        let output = run(&arguments);
        assert_eq!(code(&output), 2, "{arguments:?}: {}", stderr(&output));
        assert!(stderr(&output).contains("finite"), "{}", stderr(&output));
    }
}

#[test]
fn audit_monitor_validates_usage_before_creating_databases() {
    let workspace = tempfile::tempdir().unwrap();
    let findings = workspace.path().join("private/findings.sqlite");
    let advisories = workspace.path().join("private/advisories.sqlite");
    let output = run(&[
        "monitor",
        "--db",
        findings.to_str().unwrap(),
        "--advisory-db",
        advisories.to_str().unwrap(),
        "--format",
        "junit",
    ]);
    assert_eq!(code(&output), 2);
    assert!(!findings.exists());
    assert!(!advisories.exists());

    let output = run(&[
        "monitor",
        "--db",
        findings.to_str().unwrap(),
        "--advisory-db",
        advisories.to_str().unwrap(),
        "--output",
        workspace
            .path()
            .join("missing/report.json")
            .to_str()
            .unwrap(),
    ]);
    assert_eq!(code(&output), 2);
    assert!(!findings.exists());
    assert!(!advisories.exists());
}

#[test]
fn audit_monitor_empty_or_invalid_inputs_are_not_clean() {
    let workspace = tempfile::tempdir().unwrap();
    let findings = workspace.path().join("private/findings.sqlite");
    let advisories = workspace.path().join("private/advisories.sqlite");
    oxaudit_lib::findings::repository::FindingsRepository::open(&findings).unwrap();
    oxaudit_lib::advisories::store::AdvisoryDb::open(&advisories).unwrap();
    let output = run(&[
        "monitor",
        "--db",
        findings.to_str().unwrap(),
        "--advisory-db",
        advisories.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(stdout(&output).contains("No completed dependency runs"));

    std::fs::write(&advisories, "not sqlite").unwrap();
    let output = run(&[
        "monitor",
        "--db",
        findings.to_str().unwrap(),
        "--advisory-db",
        advisories.to_str().unwrap(),
        "--quiet",
    ]);
    assert_eq!(code(&output), 3);
    assert!(
        stderr(&output).contains("cannot open"),
        "{}",
        stderr(&output)
    );
}

#[test]
fn audit_sca_report_only_junit_has_no_failed_policy_cases() {
    let project = cargo_project(Some(DENY_UNKNOWN));
    let output = run(&[
        "sca",
        project.path().to_str().unwrap(),
        "--offline",
        "--quiet",
        "--report-only",
        "--format",
        "junit",
    ]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = stdout(&output);
    assert!(report.contains("failures=\"0\""), "{report}");
    assert!(report.contains("--report-only"), "{report}");
}

#[test]
fn audit_empty_portfolio_cannot_pass_the_deny_gate() {
    let workspace = tempfile::tempdir().unwrap();
    let db = workspace.path().join("private/findings.sqlite");
    oxaudit_lib::findings::repository::FindingsRepository::open(&db).unwrap();
    let output = run(&[
        "portfolio",
        "summary",
        "--db",
        db.to_str().unwrap(),
        "--fail-on-deny",
    ]);
    assert_eq!(code(&output), 3, "{}", stderr(&output));
    assert!(stdout(&output).contains("No completed dependency runs"));
}

#[cfg(unix)]
#[test]
fn a_database_may_be_a_bare_file_name_and_a_shared_directory_is_explained() {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("app");
    std::fs::create_dir(&project).unwrap();
    std::fs::write(project.join("a.py"), "print(1)\n").unwrap();
    let scan = |mode: u32| {
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode)).unwrap();
        Command::new(env!("CARGO_BIN_EXE_oxaudit-cli"))
            .current_dir(directory.path())
            .args(["scan", "app", "--db", "scans.db"])
            .output()
            .unwrap()
    };
    let private = scan(0o700);
    assert!(private.status.success(), "{}", stderr(&private));
    assert!(directory.path().join("scans.db").is_file());

    let shared = scan(0o755);
    assert!(!shared.status.success());
    assert!(
        stderr(&shared).contains("other accounts can read"),
        "{}",
        stderr(&shared)
    );
}
