use super::*;

fn full_vulnerability() -> crate::models::Vulnerability {
    crate::models::Vulnerability {
        affected_functions: Vec::new(),
        referenced_functions: Vec::new(),
        occurrence: Default::default(),
        affected_evidence: None,
        id: "GHSA-full-detail".into(),
        aliases: vec!["CVE-2026-0001".into()],
        summary: "full advisory".into(),
        details: "resolved OSV detail".into(),
        severity: Some("high".into()),
        cvss_score: Some(8.1),
        epss: None,
        epss_percentile: None,
        known_exploited: false,
        ransomware: false,
        public_exploit: false,
        direct_usage: Default::default(),
        ecosystem: "npm".into(),
        package_name: "example".into(),
        installed_version: "1.0.0".into(),
        fixed_versions: vec!["1.0.1".into()],
        affected_range: Some("< 1.0.1".into()),
        references: vec![],
        published: None,
        modified: None,
        lockfile: "package-lock.json".into(),
        review: None,
    }
}

#[test]
fn legacy_batch_snapshot_cannot_be_promoted_to_complete_offline_coverage() {
    let key = "npm\u{0}example\u{0}1.0.0".to_string();
    // Schema 1 wrote batch skeletons before detail resolution. Its empty
    // map can represent a previously truncated response, so it cannot
    // become a clean result merely because the query key is present.
    let legacy = serde_json::json!({
        "schemaVersion": 1,
        "queryKeys": [key],
        "results": {},
        "recordCount": 0,
    });

    let error = load_complete_osv_receipt(&legacy, &[key])
        .expect_err("legacy cache must require an online refresh");

    assert!(
        error.contains("not a validated complete receipt"),
        "{error}"
    );
}

#[test]
fn incomplete_batch_only_receipt_cannot_succeed_on_an_offline_retry() {
    let key = "npm\u{0}example\u{0}1.0.0".to_string();
    // This is what existed after a batch found an advisory but the detail
    // request failed. New code never writes it; old cache must fail too.
    let batch_only = serde_json::json!({
        "schemaVersion": 1,
        "queryKeys": [key],
        "results": { key.clone(): [{ "id": "GHSA-skeleton" }] },
        "recordCount": 1,
    });

    assert!(load_complete_osv_receipt(&batch_only, &[key]).is_err());
}

#[test]
fn complete_receipt_round_trip_preserves_full_advisory_details() {
    let key = "npm\u{0}example\u{0}1.0.0".to_string();
    let results = std::collections::HashMap::from([(key.clone(), vec![full_vulnerability()])]);
    let receipt = complete_osv_receipt_payload(vec![key.clone()], &results)
        .expect("resolved advisory data is cacheable");

    let restored = load_complete_osv_receipt(&receipt, std::slice::from_ref(&key))
        .expect("validated full receipt is reusable offline");
    let vulnerability = &restored[&key][0];
    assert_eq!(vulnerability.severity.as_deref(), Some("high"));
    assert_eq!(vulnerability.fixed_versions, vec!["1.0.1"]);
    assert_eq!(vulnerability.aliases, vec!["CVE-2026-0001"]);
}

#[test]
fn complete_receipt_requires_an_explicit_results_object() {
    let key = "npm\u{0}example\u{0}1.0.0".to_string();
    let missing_results = serde_json::json!({
        "schemaVersion": 2,
        "advisoryCoverage": "complete",
        "queryKeys": [key],
        "recordCount": 0,
    });

    let error = load_complete_osv_receipt(&missing_results, &[key])
        .expect_err("missing results must not look clean");
    assert!(error.contains("results must be an object"), "{error}");
}

struct Events(std::sync::Mutex<Vec<String>>);
impl ScanEventSink for Events {
    fn emit(
        &self,
        event: &str,
        payload: serde_json::Value,
    ) -> Result<(), crate::findings::error::CommandError> {
        let mut events = self.0.lock().unwrap();
        events.push(event.into());
        if let Some(phase) = payload.get("phase").and_then(serde_json::Value::as_str) {
            events.push(format!("{event}:{phase}"));
        }
        Ok(())
    }
}
struct Provider<'a> {
    calls: std::sync::atomic::AtomicUsize,
    failure: bool,
    expected_queries: usize,
    cancel_after_query: Option<&'a AtomicBool>,
}
impl DependencyProviders for Provider<'_> {
    fn query_full<'a>(
        &'a self,
        dependencies: &'a [Dependency],
    ) -> PortFuture<'a, Result<AdvisoryResults, String>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            if self.failure {
                return Err("deterministic advisory detail unavailable".into());
            }
            assert_eq!(
                dependencies.len(),
                self.expected_queries,
                "only distinct provider queries"
            );
            let dependency = &dependencies[0];
            let mut vulnerability = full_vulnerability();
            vulnerability.ecosystem = dependency.ecosystem.clone();
            vulnerability.package_name = dependency.name.clone();
            vulnerability.installed_version = dependency.version.clone();
            if let Some(cancel) = self.cancel_after_query {
                cancel.store(true, Ordering::SeqCst);
            }
            Ok(AdvisoryResults::from([(
                crate::deps::osv::dependency_query_key(dependency),
                vec![vulnerability],
            )]))
        })
    }
    fn enrich<'a>(
        &'a self,
        _: &'a mut [Vulnerability],
        _: &'a [String],
        _: &'a Path,
    ) -> PortFuture<'a, EnrichmentStatus> {
        Box::pin(async {
            EnrichmentStatus {
                status: "partial".into(),
                checked_at_ms: Some(42),
                warnings: vec!["deterministic optional feed unavailable".into()],
                ..Default::default()
            }
        })
    }
}
fn provider() -> Provider<'static> {
    Provider {
        calls: Default::default(),
        failure: false,
        expected_queries: 1,
        cancel_after_query: None,
    }
}
fn events() -> Events {
    Events(Default::default())
}
fn project(root: &Path) {
    std::fs::create_dir_all(root).unwrap();
    std::fs::write(
        root.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{"node_modules/example":{"version":"1.0.0"}}}"#,
    )
    .unwrap();
}

#[tokio::test]
async fn dependency_edges_resolve_installations_within_their_own_lockfile() {
    use crate::adapters::reporting::{generate, ReportData, ReportFormat};
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        r#"{
      "lockfileVersion":3,"packages":{
        "":{"dependencies":{"a":"1.0.0","b":"1.0.0"}},
        "node_modules/a":{"version":"1.0.0","dependencies":{"shared":"1.0.0"}},
        "node_modules/b":{"version":"1.0.0","dependencies":{"shared":"2.0.0"}},
        "node_modules/b/node_modules/shared":{"version":"2.0.0"},
        "node_modules/shared":{"version":"1.0.0"}
      }}"#,
    )
    .unwrap();
    let workspace = directory.path().join("workspace");
    std::fs::create_dir(&workspace).unwrap();
    std::fs::write(
        workspace.join("package-lock.json"),
        r#"{
      "lockfileVersion":3,"packages":{
        "":{"dependencies":{"a":"9.0.0"}},
        "node_modules/a":{"version":"9.0.0","dependencies":{"shared":"3.0.0"}},
        "node_modules/shared":{"version":"3.0.0"}
      }}"#,
    )
    .unwrap();
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let provider = Provider {
        expected_queries: 6,
        ..provider()
    };
    let result = execute(
        directory.path(),
        &repository,
        &provider,
        false,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    let run_id = oxaudit_domain::RunId::parse(result.summary.run_id.unwrap()).unwrap();
    let (artifacts, components, observations) =
        repository.canonical_load_report_graph(&run_id).unwrap();
    for (name, version, target_version) in [
        ("a", "1.0.0", "1.0.0"),
        ("b", "1.0.0", "2.0.0"),
        ("a", "9.0.0", "3.0.0"),
    ] {
        let from = components
            .iter()
            .find(|c| c.name == name && c.version.as_deref() == Some(version))
            .unwrap();
        let target = components
            .iter()
            .find(|c| c.name == "shared" && c.version.as_deref() == Some(target_version))
            .unwrap();
        assert_eq!(from.depends_on, [target.id.to_string()], "{name}@{version}");
    }
    let data = ReportData {
        run: repository.canonical_load_run(&run_id).unwrap().unwrap(),
        artifacts,
        components,
        observations,
        findings: vec![],
        projection: repository.canonical_load_projection(&run_id).unwrap(),
    };
    let bom: serde_json::Value =
        serde_json::from_slice(&generate(&data, ReportFormat::CycloneDx).unwrap().bytes).unwrap();
    let exported = bom["dependencies"].as_array().unwrap();
    for component in data.components.iter().filter(|c| !c.depends_on.is_empty()) {
        let edge = exported
            .iter()
            .find(|edge| edge["ref"] == component.id.as_str())
            .unwrap();
        assert_eq!(edge["dependsOn"], serde_json::json!(component.depends_on));
    }
}

#[tokio::test]
async fn go_scan_excludes_history_and_persists_static_inventory_limits() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("go.mod"), "module example.com/app\nrequire example.com/original v1.0.0\nreplace example.com/original => example.com/fork v1.2.0\n").unwrap();
    std::fs::write(
        directory.path().join("go.sum"),
        "example.com/original v0.1.0 h1:old\nexample.com/fork v1.2.0 h1:new\n",
    )
    .unwrap();
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let result = execute(
        directory.path(),
        &repository,
        &provider(),
        false,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    assert_eq!(result.summary.packages_found, 1);
    assert_eq!(result.summary.packages_queried, 1);
    assert!(result
        .summary
        .inventory_notes
        .iter()
        .any(|s| s.contains("selected transitive/workspace build list")));
    let run = oxaudit_domain::RunId::parse(result.summary.run_id.unwrap()).unwrap();
    let (_, components, _) = repository.canonical_load_report_graph(&run).unwrap();
    assert_eq!(components.len(), 1);
    assert_eq!(components[0].name, "example.com/fork");
    assert_eq!(components[0].version.as_deref(), Some("1.2.0"));
    assert!(repository
        .canonical_load_projection(&run)
        .unwrap()
        .unwrap()
        .to_string()
        .contains("checksum"));
}

#[tokio::test]
async fn skipped_pom_dependencies_and_git_crates_surface_as_inventory_notes() {
    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("app");
    std::fs::create_dir_all(&project).unwrap();
    std::fs::write(
        project.join("pom.xml"),
        r#"<project>
  <groupId>example</groupId><artifactId>app</artifactId><version>1.0.0</version>
  <dependencies>
    <dependency><groupId>org.example</groupId><artifactId>pinned</artifactId><version>2.0.0</version></dependency>
    <dependency><groupId>org.example</groupId><artifactId>inherited</artifactId><version>${parent.only.version}</version></dependency>
  </dependencies>
</project>"#,
    )
    .unwrap();
    std::fs::write(
        directory.path().join("Cargo.lock"),
        "version = 3\n\n[[package]]\nname = \"forked\"\nversion = \"0.1.0\"\nsource = \"git+https://example.com/forked#abc\"\n",
    )
    .unwrap();
    let repo = FindingsRepository::open_in_memory().unwrap();
    let result = execute(
        directory.path(),
        &repo,
        &provider(),
        false,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    let notes = &result.summary.inventory_notes;
    assert!(
        notes.iter().any(|note| note.contains("pom.xml")
            && note.contains("org.example:inherited")
            && note.contains("not checked against advisories")),
        "unresolved pom property is reported: {notes:?}"
    );
    assert!(
        notes.iter().any(|note| note.contains("Cargo.lock")
            && note.contains("forked")
            && note.contains("git source")),
        "git crate's skipped registry lookup is reported: {notes:?}"
    );
    assert_eq!(
        result.summary.packages_queried, 1,
        "only the pinned Maven artifact is queried"
    );
}

#[tokio::test]
async fn requirements_variants_and_includes_are_scanned_with_unchecked_lines_noted() {
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("shared.txt"), "outside-only==1.0\n").unwrap();
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::create_dir_all(root.join("requirements")).unwrap();
    std::fs::create_dir_all(root.join("common")).unwrap();
    std::fs::write(
        root.join("requirements.txt"),
        format!(
            "-r requirements/base.txt\n-r common/py-deps.txt\n-r missing.txt\n-r {}\n-r https://example.com/remote.txt\nflask>=2.0\n-e .\n",
            outside.path().join("shared.txt").display()
        ),
    )
    .unwrap();
    std::fs::write(root.join("requirements/base.txt"), "requests==2.31.0\n").unwrap();
    // Reached only through the include, under a name discovery would skip.
    std::fs::write(
        root.join("common/py-deps.txt"),
        "urllib3==2.0.7\n-r ../requirements.txt\n",
    )
    .unwrap();
    std::fs::write(root.join("requirements-dev.txt"), "pytest==8.0.0\n").unwrap();
    let repo = FindingsRepository::open_in_memory().unwrap();
    let provider = Provider {
        expected_queries: 3,
        ..provider()
    };
    let result = execute(
        root,
        &repo,
        &provider,
        false,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    let mut names = result
        .summary
        .lockfiles_found
        .iter()
        .map(|path| {
            path.replace('\\', "/")
                .rsplit('/')
                .next()
                .unwrap()
                .to_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        vec![
            "base.txt",
            "py-deps.txt",
            "requirements-dev.txt",
            "requirements.txt"
        ]
    );
    let mut packages = result
        .dependencies
        .iter()
        .map(|dependency| (dependency.ecosystem.as_str(), dependency.name.as_str()))
        .collect::<Vec<_>>();
    packages.sort();
    assert_eq!(
        packages,
        vec![
            ("PyPI", "pytest"),
            ("PyPI", "requests"),
            ("PyPI", "urllib3")
        ]
    );
    let notes = result.summary.inventory_notes.join("\n");
    assert!(notes.contains("flask"), "{notes}");
    assert!(notes.contains("editable"), "{notes}");
    assert!(
        notes.contains("missing.txt") && notes.contains("not found"),
        "{notes}"
    );
    assert!(
        notes.contains("shared.txt") && notes.contains("outside"),
        "{notes}"
    );
    assert!(
        notes.contains("remote.txt") && notes.contains("not fetched"),
        "{notes}"
    );
    assert!(
        !notes.contains("outside-only"),
        "files outside the project are never read"
    );
}

#[tokio::test]
async fn non_registry_gems_do_not_shadow_or_receive_registry_advisories() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("Gemfile.lock"),
        "GIT\n  specs:\n    example (1.0.0)\nGEM\n  specs:\n    example (1.0.0)\n",
    )
    .unwrap();
    let repo = FindingsRepository::open_in_memory().unwrap();
    let result = execute(
        directory.path(),
        &repo,
        &provider(),
        false,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    assert_eq!(result.summary.packages_queried, 1);
    assert_eq!(result.vulnerabilities.len(), 1);
    assert_eq!(
        result.vulnerabilities[0].occurrence.source.as_deref(),
        Some("registry")
    );
    let run = oxaudit_domain::RunId::parse(result.summary.run_id.unwrap()).unwrap();
    let (_, components, _) = repo.canonical_load_report_graph(&run).unwrap();
    assert_eq!(
        components.len(),
        2,
        "git and registry origins are distinct components"
    );
    assert_eq!(components.iter().filter(|c| c.purl.is_some()).count(), 1);
}

#[tokio::test]
async fn cancellation_interrupts_pending_license_advisory_and_enrichment_providers() {
    struct PendingProvider<'a> {
        stage: &'static str,
        cancel: &'a AtomicBool,
    }
    impl DependencyProviders for PendingProvider<'_> {
        fn licenses<'a>(
            &'a self,
            _: &'a mut [Dependency],
        ) -> PortFuture<'a, crate::licenses::LicenseFetchSummary> {
            Box::pin(async move {
                if self.stage == "licenses" {
                    self.cancel.store(true, Ordering::SeqCst);
                    std::future::pending().await
                } else {
                    Default::default()
                }
            })
        }
        fn query_full<'a>(
            &'a self,
            dependencies: &'a [Dependency],
        ) -> PortFuture<'a, Result<AdvisoryResults, String>> {
            Box::pin(async move {
                if self.stage == "advisories" {
                    self.cancel.store(true, Ordering::SeqCst);
                    std::future::pending().await
                } else {
                    Ok(AdvisoryResults::from([(
                        crate::deps::osv::dependency_query_key(&dependencies[0]),
                        vec![full_vulnerability()],
                    )]))
                }
            })
        }
        fn enrich<'a>(
            &'a self,
            _: &'a mut [Vulnerability],
            _: &'a [String],
            _: &'a Path,
        ) -> PortFuture<'a, EnrichmentStatus> {
            Box::pin(async move {
                self.cancel.store(true, Ordering::SeqCst);
                std::future::pending().await
            })
        }
    }
    for stage in ["licenses", "advisories", "enrichment"] {
        let directory = tempfile::tempdir().unwrap();
        project(directory.path());
        let repository =
            FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
        let cancel = AtomicBool::new(false);
        let provider = PendingProvider {
            stage,
            cancel: &cancel,
        };
        let events = events();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            execute(
                directory.path(),
                &repository,
                &provider,
                false,
                &cancel,
                &events,
            ),
        )
        .await
        .expect("cancellation must not wait for a stalled provider");
        assert!(result.unwrap_err().contains("cancelled"));
        assert_eq!(
            repository.canonical_list_runs(None, 10).unwrap()[0].state,
            oxaudit_domain::RunState::Cancelled
        );
        assert!(!events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|event| event == "deps://done"));
        if stage != "enrichment" {
            assert!(repository
                .provider_latest_snapshot("osv-query")
                .unwrap()
                .is_none());
        }
    }
}
async fn execute(
    root: &Path,
    repo: &FindingsRepository,
    provider: &dyn DependencyProviders,
    offline: bool,
    cancel: &AtomicBool,
    events: &dyn ScanEventSink,
) -> Result<DependencyScanResult, String> {
    scan(ScanRequest {
        project_root: root,
        root,
        repository: repo,
        providers: provider,
        offline,
        advisory_db: None,
        cancel,
        events,
        cache_path: root,
        ignored_dirs: &[],
        advisory_policy: crate::deps::service::AdvisoryPolicySource::Project,
        ignore_invalid_policy: false,
    })
    .await
}
#[tokio::test]
async fn durable_online_offline_retains_occurrences_details_and_canonical_provenance() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("project");
    project(&root);
    project(&root.join("workspace"));
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let provider = provider();
    let cancel = AtomicBool::new(false);
    let events = events();
    let online = execute(&root, &repository, &provider, false, &cancel, &events)
        .await
        .unwrap();
    assert_eq!(online.summary.packages_found, 2);
    assert_eq!(online.summary.packages_queried, 1);
    assert_eq!(online.dependencies.len(), 2);
    assert_eq!(online.vulnerabilities.len(), 2);
    assert_ne!(
        online.vulnerabilities[0].lockfile,
        online.vulnerabilities[1].lockfile
    );
    assert_eq!(
        online.summary.enrichment.warnings,
        ["deterministic optional feed unavailable"]
    );
    let run_id = oxaudit_domain::RunId::parse(online.summary.run_id.clone().unwrap()).unwrap();
    let run = repository.canonical_load_run(&run_id).unwrap().unwrap();
    assert_eq!(run.state, oxaudit_domain::RunState::Completed);
    let (artifacts, components, observations) =
        repository.canonical_load_report_graph(&run_id).unwrap();
    assert_eq!(artifacts.len(), 2);
    assert_eq!(components.len(), 1);
    assert_eq!(components[0].identities.len(), 2);
    assert_eq!(observations.len(), 4);
    events.0.lock().unwrap().clear();
    let offline = execute(&root, &repository, &provider, true, &cancel, &events)
        .await
        .unwrap();
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert_eq!(offline.vulnerabilities.len(), 2);
    assert_eq!(offline.vulnerabilities[0].details, "resolved OSV detail");
    assert_eq!(offline.vulnerabilities[0].fixed_versions, ["1.0.1"]);
    assert_eq!(
        online.summary.advisory_fetched_at_ms,
        offline.summary.advisory_fetched_at_ms
    );
    assert_eq!(offline.summary.enrichment.status, "unavailable");
    let phases = events.0.lock().unwrap();
    assert!(phases
        .iter()
        .any(|event| event == "deps://progress:loading-cache"));
    assert!(!phases
        .iter()
        .any(|event| event == "deps://progress:querying-osv"));
    assert_eq!(
        repository
            .canonical_list_runs(Some("dependencies"), 10)
            .unwrap()
            .len(),
        2
    );
}
#[tokio::test]
async fn empty_inventory_never_calls_any_provider_online_or_offline() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("package-lock.json"),
        r#"{"packages":{}}"#,
    )
    .unwrap();
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let provider = provider();
    let observed = events();
    for offline in [false, true] {
        let result = execute(
            directory.path(),
            &repository,
            &provider,
            offline,
            &AtomicBool::new(false),
            &observed,
        )
        .await
        .unwrap();
        assert_eq!(result.summary.packages_queried, 0);
        assert_eq!(result.summary.enrichment.status, "notApplicable");
    }
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert!(!observed
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event == "deps://progress:querying-osv"));
    assert!(repository
        .provider_latest_snapshot("osv-query")
        .unwrap()
        .is_none());
}
#[tokio::test]
async fn parse_failure_is_a_failed_durable_run_before_provider_lookup() {
    let directory = tempfile::tempdir().unwrap();
    project(directory.path());
    std::fs::write(directory.path().join("Cargo.lock"), "invalid [").unwrap();
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let provider = provider();
    let events = events();
    let error = execute(
        directory.path(),
        &repository,
        &provider,
        false,
        &AtomicBool::new(false),
        &events,
    )
    .await
    .unwrap_err();
    assert!(error.contains("incomplete dependency coverage"));
    assert_eq!(provider.calls.load(Ordering::SeqCst), 0);
    assert_eq!(
        repository.canonical_list_runs(None, 1).unwrap()[0].state,
        oxaudit_domain::RunState::Failed
    );
    assert!(!events.0.lock().unwrap().iter().any(|e| e == "deps://done"));
}
#[tokio::test]
async fn missing_receipt_and_advisory_failure_cannot_complete_or_write_receipts() {
    let directory = tempfile::tempdir().unwrap();
    project(directory.path());
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let provider = Provider {
        failure: true,
        ..provider()
    };
    for offline in [true, false] {
        let error = execute(
            directory.path(),
            &repository,
            &provider,
            offline,
            &AtomicBool::new(false),
            &events(),
        )
        .await
        .unwrap_err();
        assert!(error.contains("incomplete advisory coverage"), "{error}");
    }
    assert_eq!(provider.calls.load(Ordering::SeqCst), 1);
    assert!(repository
        .provider_latest_snapshot("osv-query")
        .unwrap()
        .is_none());
    assert!(repository
        .canonical_list_runs(None, 10)
        .unwrap()
        .iter()
        .all(|r| r.state == oxaudit_domain::RunState::Failed));
}
#[tokio::test]
async fn malformed_osv_batch_cannot_complete_or_persist_a_receipt() {
    struct BatchProvider(serde_json::Value);
    impl DependencyProviders for BatchProvider {
        fn query_full<'a>(
            &'a self,
            dependencies: &'a [Dependency],
        ) -> PortFuture<'a, Result<AdvisoryResults, String>> {
            Box::pin(async move {
                crate::deps::osv::decode_batch_results(&self.0, dependencies.len())?;
                Ok(AdvisoryResults::new())
            })
        }
        fn enrich<'a>(
            &'a self,
            _: &'a mut [Vulnerability],
            _: &'a [String],
            _: &'a Path,
        ) -> PortFuture<'a, EnrichmentStatus> {
            Box::pin(async { EnrichmentStatus::default() })
        }
    }
    for response in [
        serde_json::json!({"results":[null]}),
        serde_json::json!({"results":[{"vulns":{}}]}),
    ] {
        let directory = tempfile::tempdir().unwrap();
        project(directory.path());
        let repository =
            FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
        let events = events();
        let error = execute(
            directory.path(),
            &repository,
            &BatchProvider(response),
            false,
            &AtomicBool::new(false),
            &events,
        )
        .await
        .unwrap_err();
        assert!(error.contains("incomplete advisory coverage"), "{error}");
        assert!(repository
            .provider_latest_snapshot("osv-query")
            .unwrap()
            .is_none());
        assert_eq!(
            repository.canonical_list_runs(None, 10).unwrap()[0].state,
            oxaudit_domain::RunState::Failed
        );
        assert!(!events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|event| event == "deps://done"));
    }
}

#[tokio::test]
async fn malformed_registry_inventory_cannot_complete_or_persist_a_receipt() {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(
        directory.path().join("packages.lock.json"),
        r#"{
        "version":1,"dependencies":{"net8.0":{
            "Good":{"type":"Direct","resolved":"1.0.0"},
            "Broken":{"type":"Transitive"}
        }}
    }"#,
    )
    .unwrap();
    let repository = FindingsRepository::open_in_memory().unwrap();
    let events = events();
    let error = execute(
        directory.path(),
        &repository,
        &provider(),
        false,
        &AtomicBool::new(false),
        &events,
    )
    .await
    .unwrap_err();
    assert!(error.contains("incomplete"), "{error}");
    assert!(repository
        .provider_latest_snapshot("osv-query")
        .unwrap()
        .is_none());
    assert_eq!(
        repository.canonical_list_runs(None, 10).unwrap()[0].state,
        oxaudit_domain::RunState::Failed
    );
    assert!(!events
        .0
        .lock()
        .unwrap()
        .iter()
        .any(|event| event == "deps://done"));
}

#[tokio::test]
async fn cancellation_before_discovery_and_after_provider_never_completes() {
    let directory = tempfile::tempdir().unwrap();
    project(directory.path());
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    for initial in [true, false] {
        let cancel = AtomicBool::new(initial);
        let provider = Provider {
            cancel_after_query: Some(&cancel),
            ..provider()
        };
        let events = events();
        assert!(execute(
            directory.path(),
            &repository,
            &provider,
            false,
            &cancel,
            &events
        )
        .await
        .unwrap_err()
        .contains("cancelled"));
        assert!(!events.0.lock().unwrap().iter().any(|e| e == "deps://done"));
    }
    assert!(repository
        .canonical_list_runs(None, 10)
        .unwrap()
        .iter()
        .all(|r| r.state == oxaudit_domain::RunState::Cancelled));
    assert!(
        repository
            .provider_latest_snapshot("osv-query")
            .unwrap()
            .is_none(),
        "cancelled provider work must stop before writing a receipt"
    );
}

#[tokio::test]
async fn cancellation_during_final_stages_never_completes() {
    struct CancelAtStage<'a> {
        cancel: &'a AtomicBool,
        stage: &'a str,
        events: Events,
    }
    impl ScanEventSink for CancelAtStage<'_> {
        fn emit(
            &self,
            event: &str,
            payload: serde_json::Value,
        ) -> Result<(), crate::findings::error::CommandError> {
            if event == "run://event" && payload["event"]["state"] == self.stage {
                self.cancel.store(true, Ordering::SeqCst);
            }
            self.events.emit(event, payload)
        }
    }
    for stage in ["assessing", "persisting"] {
        let directory = tempfile::tempdir().unwrap();
        project(directory.path());
        let repository = FindingsRepository::open_in_memory().unwrap();
        let cancel = AtomicBool::new(false);
        let events = CancelAtStage {
            cancel: &cancel,
            stage,
            events: events(),
        };
        let error = execute(
            directory.path(),
            &repository,
            &provider(),
            false,
            &cancel,
            &events,
        )
        .await
        .unwrap_err();
        assert!(error.contains("cancelled"), "{error}");
        assert_eq!(
            repository.canonical_list_runs(None, 10).unwrap()[0].state,
            oxaudit_domain::RunState::Cancelled
        );
        assert!(!events
            .events
            .0
            .lock()
            .unwrap()
            .iter()
            .any(|event| event == "deps://done"));
    }
}
#[tokio::test]
async fn projection_persistence_failure_is_not_reported_as_saved_or_done() {
    let directory = tempfile::tempdir().unwrap();
    project(directory.path());
    let db = directory.path().join("data/runs.sqlite");
    let repository = FindingsRepository::open(&db).unwrap();
    rusqlite::Connection::open(db).unwrap().execute_batch("CREATE TRIGGER fail_projection BEFORE INSERT ON canonical_projections BEGIN SELECT RAISE(FAIL, 'test persistence failure'); END;").unwrap();
    let events = events();
    assert!(execute(
        directory.path(),
        &repository,
        &provider(),
        false,
        &AtomicBool::new(false),
        &events
    )
    .await
    .is_err());
    assert_eq!(
        repository.canonical_list_runs(None, 1).unwrap()[0].state,
        oxaudit_domain::RunState::Failed
    );
    assert!(!events.0.lock().unwrap().iter().any(|e| e == "deps://done"));
}
#[test]
fn receipt_validates_membership_identity_and_filters_to_selected_queries() {
    let key = "npm\0example\u{0}1.0.0".to_owned();
    let other = "npm\0unrelated\u{0}1.0.0".to_owned();
    let mut vulnerability = full_vulnerability();
    vulnerability.package_name = "unrelated".into();
    let results = AdvisoryResults::from([
        (key.clone(), vec![full_vulnerability()]),
        (other.clone(), vec![vulnerability]),
    ]);
    let mut payload =
        complete_osv_receipt_payload(vec![key.clone(), other.clone()], &results).unwrap();
    let selected = load_complete_osv_receipt(&payload, std::slice::from_ref(&key)).unwrap();
    assert_eq!(selected.len(), 1);
    assert!(load_complete_osv_receipt(&payload, &["npm\0new\u{0}2.0.0".into()]).is_err());
    payload["queryKeys"] = serde_json::json!([key]);
    assert!(
        load_complete_osv_receipt(&payload, std::slice::from_ref(&key))
            .unwrap_err()
            .contains("membership")
    );
    payload["queryKeys"] = serde_json::json!([key, other]);
    payload["results"][&key][0]["packageName"] = "wrong-package".into();
    assert!(load_complete_osv_receipt(&payload, &[key])
        .unwrap_err()
        .contains("identity mismatch"));
}
#[tokio::test]
async fn offline_detects_tampered_receipt_hash() {
    let directory = tempfile::tempdir().unwrap();
    project(directory.path());
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let payload = complete_osv_receipt_payload(
        vec!["npm\0example\u{0}1.0.0".into()],
        &AdvisoryResults::new(),
    )
    .unwrap();
    repository
        .provider_save_snapshot(&crate::findings::repository::ProviderSnapshotRecord {
            id: "provider_tampered".into(),
            provider_id: "osv-query".into(),
            fetched_at_ms: 1,
            content_sha256: "wrong".into(),
            payload,
        })
        .unwrap();
    assert!(execute(
        directory.path(),
        &repository,
        &provider(),
        true,
        &AtomicBool::new(false),
        &events()
    )
    .await
    .unwrap_err()
    .contains("integrity"));
}

fn save_receipt(
    repository: &FindingsRepository,
    id: &str,
    fetched: u64,
    keys: Vec<String>,
    corrupt: Option<&str>,
) {
    use sha2::Digest;
    let mut payload = complete_osv_receipt_payload(keys, &AdvisoryResults::new()).unwrap();
    if corrupt == Some("schema") {
        payload["schemaVersion"] = 1.into();
    }
    if corrupt == Some("count") {
        payload["recordCount"] = 99.into();
    }
    let hash = if corrupt == Some("hash") {
        "wrong".into()
    } else {
        hex::encode(sha2::Sha256::digest(
            oxaudit_parsers::canonical_json::canonical_bytes(&payload).unwrap(),
        ))
    };
    repository
        .provider_save_snapshot(&crate::findings::repository::ProviderSnapshotRecord {
            id: format!("provider_{id}"),
            provider_id: "osv-query".into(),
            fetched_at_ms: fetched,
            content_sha256: hash,
            payload,
        })
        .unwrap();
}

#[tokio::test]
async fn offline_receipts_select_freshest_coverage_across_projects_and_versions() {
    let directory = tempfile::tempdir().unwrap();
    project(directory.path());
    let repo = FindingsRepository::open_in_memory().unwrap();
    let key = "npm\0example\u{0}1.0.0".to_string();
    save_receipt(&repo, "a_old", 10, vec![key.clone()], None);
    save_receipt(&repo, "a_new", 15, vec![key.clone()], None);
    // More unrelated receipts than the candidate budget must not hide A.
    for i in 0..100 {
        save_receipt(
            &repo,
            &format!("b_{i}"),
            20 + i,
            vec!["npm\0other\u{0}1.0.0".into()],
            None,
        );
    }
    let result = execute(
        directory.path(),
        &repo,
        &provider(),
        true,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    assert_eq!(result.summary.advisory_fetched_at_ms, Some(15));
    let run_id = oxaudit_domain::RunId::parse(result.summary.run_id.unwrap()).unwrap();
    let run = repo.canonical_load_run(&run_id).unwrap().unwrap();
    assert!(run
        .provider_snapshot_ids
        .iter()
        .any(|id| id.as_str() == "provider_a_new"));
    std::fs::write(
        directory.path().join("package-lock.json"),
        r#"{"packages":{"node_modules/example":{"version":"2.0.0"}}}"#,
    )
    .unwrap();
    assert!(execute(
        directory.path(),
        &repo,
        &provider(),
        true,
        &AtomicBool::new(false),
        &events()
    )
    .await
    .is_err());
    save_receipt(
        &repo,
        "a_v2",
        150,
        vec!["npm\0example\u{0}2.0.0".into()],
        None,
    );
    save_receipt(&repo, "a_v1_newer", 200, vec![key], None);
    let result = execute(
        directory.path(),
        &repo,
        &provider(),
        true,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    assert_eq!(result.summary.advisory_fetched_at_ms, Some(150));
}

#[tokio::test]
async fn offline_receipts_skip_invalid_covering_candidates_with_visible_notes() {
    for corruption in ["hash", "schema", "count"] {
        let directory = tempfile::tempdir().unwrap();
        project(directory.path());
        let repo = FindingsRepository::open_in_memory().unwrap();
        let key = "npm\0example\u{0}1.0.0".to_string();
        save_receipt(&repo, "valid", 10, vec![key.clone()], None);
        save_receipt(&repo, "corrupt", 20, vec![key], Some(corruption));
        let result = execute(
            directory.path(),
            &repo,
            &provider(),
            true,
            &AtomicBool::new(false),
            &events(),
        )
        .await
        .unwrap();
        assert_eq!(result.summary.advisory_fetched_at_ms, Some(10));
        assert!(result
            .summary
            .advisory_notes
            .iter()
            .any(|note| note.contains("discarded") && note.contains("invalid")));
    }
}

#[tokio::test]
async fn offline_receipt_validation_budget_is_explicit_and_never_looks_clean() {
    let directory = tempfile::tempdir().unwrap();
    project(directory.path());
    let repo = FindingsRepository::open_in_memory().unwrap();
    let key = "npm\0example\u{0}1.0.0".to_string();
    save_receipt(&repo, "old_valid", 1, vec![key.clone()], None);
    for i in 0..64 {
        save_receipt(
            &repo,
            &format!("invalid_{i}"),
            10 + i,
            vec![key.clone()],
            Some("hash"),
        );
    }
    let error = execute(
        directory.path(),
        &repo,
        &provider(),
        true,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap_err();
    assert!(
        error.contains("resource limit") && error.contains("64"),
        "{error}"
    );
    let runs = repo.canonical_list_runs(Some("dependencies"), 10).unwrap();
    assert_eq!(runs[0].state, oxaudit_domain::RunState::Failed);
    assert!(repo
        .canonical_load_projection(&runs[0].id)
        .unwrap()
        .is_none());
}
#[tokio::test]
async fn dependency_standards_link_advisory_only_to_affected_component_and_lockfile() {
    use crate::adapters::reporting::{generate, ReportData, ReportFormat};
    let directory = tempfile::tempdir().unwrap();
    project(directory.path());
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let result = execute(
        directory.path(),
        &repository,
        &provider(),
        false,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    let id = oxaudit_domain::RunId::parse(result.summary.run_id.clone().unwrap()).unwrap();
    let (artifacts, mut components, observations) =
        repository.canonical_load_report_graph(&id).unwrap();
    let mut unrelated = components[0].clone();
    unrelated.id = oxaudit_domain::ComponentId::new();
    unrelated.name = "unrelated".into();
    unrelated.purl = Some("pkg/npm/unrelated@1.0.0".into());
    unrelated.license = Some("Apache-2.0".into());
    unrelated.depends_on = vec![components[0].id.as_str().to_string()];
    components.push(unrelated);
    let affected_id = components[0].id.to_string();
    let data = ReportData {
        run: repository.canonical_load_run(&id).unwrap().unwrap(),
        artifacts,
        components,
        observations,
        findings: vec![],
        projection: repository.canonical_load_projection(&id).unwrap(),
    };
    let openvex: serde_json::Value =
        serde_json::from_slice(&generate(&data, ReportFormat::OpenVex).unwrap().bytes).unwrap();
    assert_eq!(
        openvex["statements"][0]["products"]
            .as_array()
            .unwrap()
            .len(),
        1,
        "only evidence-linked affected package belongs in a statement"
    );
    assert!(!openvex.to_string().contains("unrelated"));
    let cd: serde_json::Value =
        serde_json::from_slice(&generate(&data, ReportFormat::CycloneDxVex).unwrap().bytes)
            .unwrap();
    assert_eq!(cd["vulnerabilities"][0]["affects"][0]["ref"], affected_id);
    let bom: serde_json::Value =
        serde_json::from_slice(&generate(&data, ReportFormat::CycloneDx).unwrap().bytes).unwrap();
    // The dependency graph section carries only evidenced edges, as
    // bom-refs — never an empty array that would claim "depends on nothing".
    let entries = bom["dependencies"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["dependsOn"], serde_json::json!([affected_id]));
    // Licenses appear where the lockfile declared them, and only there.
    let unrelated = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["name"] == "unrelated")
        .unwrap();
    assert_eq!(unrelated["licenses"][0]["license"]["name"], "Apache-2.0");
    let example = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["name"] == "example")
        .unwrap();
    assert!(example.get("licenses").is_none());
    let sarif: serde_json::Value =
        serde_json::from_slice(&generate(&data, ReportFormat::Sarif).unwrap().bytes).unwrap();
    let finding = &sarif["runs"][0]["results"][0];
    assert_eq!(finding["ruleId"], "GHSA-full-detail");
    assert_eq!(finding["level"], "error");
    assert_eq!(finding["properties"]["packageName"], "example");
    assert!(
        finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .ends_with("package-lock.json")
    );
    assert!(
        finding["locations"][0]["physicalLocation"]
            .get("region")
            .is_none(),
        "lockfile evidence does not invent a source line"
    );
    for format in [ReportFormat::CycloneDx, ReportFormat::Spdx] {
        let exported = generate(&data, format).unwrap();
        let imported = crate::adapters::reporting::import::inspect(&exported.bytes).unwrap();
        assert_eq!(imported.components.len(), 2);
        assert!(imported
            .components
            .iter()
            .any(|c| c.name == "example" && c.version.as_deref() == Some("1.0.0")));
    }
    for format in [
        ReportFormat::Sarif,
        ReportFormat::OpenVex,
        ReportFormat::CycloneDxVex,
    ] {
        let exported = generate(&data, format).unwrap();
        let imported = crate::adapters::reporting::import::inspect(&exported.bytes).unwrap();
        assert_eq!(imported.external_claims.len(), 1, "{format:?}");
        assert_eq!(imported.external_claims[0].trust, "external-unverified");
    }
}

#[tokio::test]
async fn repeated_install_paths_survive_projection_and_canonical_evidence() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("project");
    project(&root);
    project(&root.join("workspace"));
    std::fs::write(
        root.join("package-lock.json"),
        r#"{"lockfileVersion":3,"packages":{
      "":{"dependencies":{"example":"1.0.0","parent":"1.0.0"}},
      "node_modules/example":{"version":"1.0.0"},
      "node_modules/parent":{"version":"1.0.0","dependencies":{"example":"1.0.0"}},
      "node_modules/parent/node_modules/example":{"version":"1.0.0"}}}"#,
    )
    .unwrap();
    let repository = FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
    let provider = Provider {
        expected_queries: 2,
        ..provider()
    };
    let result = execute(
        &root,
        &repository,
        &provider,
        false,
        &AtomicBool::new(false),
        &events(),
    )
    .await
    .unwrap();
    assert_eq!(result.dependencies.len(), 4);
    assert_eq!(result.vulnerabilities.len(), 3);
    let paths = result
        .vulnerabilities
        .iter()
        .map(|v| (v.lockfile.clone(), v.occurrence.install_path.clone()))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(paths.len(), 3);
    let run = oxaudit_domain::RunId::parse(result.summary.run_id.unwrap()).unwrap();
    let (artifacts, components, observations) =
        repository.canonical_load_report_graph(&run).unwrap();
    assert_eq!(components.len(), 2);
    assert_eq!(observations.len(), 7);
    let records = serde_json::to_value(
        observations
            .iter()
            .flat_map(|o| &o.evidence)
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert!(records
        .to_string()
        .contains("node_modules/parent/node_modules/example"));
    use crate::adapters::reporting::{generate, ReportData, ReportFormat};
    let mut projection = repository.canonical_load_projection(&run).unwrap().unwrap();
    for vulnerability in projection["vulnerabilities"].as_array_mut().unwrap() {
        vulnerability["severity"] = serde_json::json!(if vulnerability["lockfile"]
            .as_str()
            .unwrap()
            .contains("workspace")
        {
            "info"
        } else if vulnerability["occurrence"]["installPath"]
            == "node_modules/parent/node_modules/example"
        {
            "medium"
        } else {
            "high"
        });
    }
    let data = ReportData {
        run: repository.canonical_load_run(&run).unwrap().unwrap(),
        artifacts,
        components,
        observations,
        findings: vec![],
        projection: Some(projection),
    };
    let sarif: serde_json::Value =
        serde_json::from_slice(&generate(&data, ReportFormat::Sarif).unwrap().bytes).unwrap();
    let rows = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    let mut levels = rows
        .iter()
        .map(|row| row["level"].as_str().unwrap())
        .collect::<Vec<_>>();
    levels.sort();
    assert_eq!(
        levels,
        ["error", "note", "warning"],
        "detail joins must retain installation and lockfile provenance"
    );
    for format in [ReportFormat::OpenVex, ReportFormat::CycloneDxVex] {
        let output: serde_json::Value =
            serde_json::from_slice(&generate(&data, format).unwrap().bytes).unwrap();
        let (collection, affected) = if format == ReportFormat::OpenVex {
            ("statements", "products")
        } else {
            ("vulnerabilities", "affects")
        };
        let rows = output[collection].as_array().unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows
            .iter()
            .all(|row| row[affected].as_array().unwrap().len() == 1));
    }
}

#[tokio::test]
async fn unnamed_workspace_v2_v3_persists_actual_package_name_without_registry_query() {
    // A workspace member is project code. Its name and version can collide
    // with an unrelated public npm package, so it is inventoried under its
    // package identity but never sent to the advisory provider.
    struct WorkspaceProvider;
    impl DependencyProviders for WorkspaceProvider {
        fn query_full<'a>(
            &'a self,
            dependencies: &'a [Dependency],
        ) -> PortFuture<'a, Result<AdvisoryResults, String>> {
            Box::pin(async move {
                assert!(
                    dependencies.is_empty(),
                    "workspace members must not be queried: {dependencies:?}"
                );
                Ok(AdvisoryResults::new())
            })
        }
        fn enrich<'a>(
            &'a self,
            _: &'a mut [Vulnerability],
            _: &'a [String],
            _: &'a Path,
        ) -> PortFuture<'a, EnrichmentStatus> {
            Box::pin(async { EnrichmentStatus::default() })
        }
    }
    for version in [2, 3] {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("package-lock.json"),serde_json::to_vec(&serde_json::json!({"lockfileVersion":version,"packages":{
            "":{"workspaces":["packages/*"]},"node_modules/a":{"link":true,"resolved":"packages/a"},"packages/a":{"version":"1.0.0"}
        }})).unwrap()).unwrap();
        let repository =
            FindingsRepository::open(directory.path().join("data/runs.sqlite")).unwrap();
        let result = execute(
            directory.path(),
            &repository,
            &WorkspaceProvider,
            false,
            &AtomicBool::new(false),
            &events(),
        )
        .await
        .unwrap();
        assert_eq!(result.dependencies[0].name, "a");
        assert!(result.dependencies[0].occurrence.local_workspace);
        assert!(result.vulnerabilities.is_empty());
        assert_eq!(result.summary.packages_queried, 0);
        // A zero-queryable inventory is complete by definition (nothing was
        // eligible to ask), so baselines and the GUI keep working; the report
        // says out loud that the empty finding list is not a result.
        assert!(
            matches!(
                result.summary.advisory_coverage,
                crate::models::AdvisoryCoverage::Complete
            ),
            "{:?}",
            result.summary.advisory_coverage
        );
        assert!(
            result
                .summary
                .inventory_notes
                .iter()
                .any(|note| note.contains("not a result")),
            "{:?}",
            result.summary.inventory_notes
        );
        let run = oxaudit_domain::RunId::parse(result.summary.run_id.unwrap()).unwrap();
        let (_, components, observations) = repository.canonical_load_report_graph(&run).unwrap();
        assert_eq!(components[0].name, "a");
        // Only registry releases get a registry package URL.
        assert_eq!(components[0].purl, None);
        assert!(observations.iter().flat_map(|o| &o.evidence).any(|e| matches!(&e.evidence,oxaudit_domain::Evidence::PackageDeclaration(d) if d.package_name=="a" && d.install_path.as_deref()==Some("packages/a"))));
    }
}

fn advisory_db_with(records: Vec<(String, String)>) -> crate::advisories::store::AdvisoryDb {
    // (id, package) advisory records affecting the package at <2.0.0
    let mut db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
    for (id, package) in records {
        let record = serde_json::json!({
            "id": id,
            "summary": "fixture advisory",
            "severity": [{ "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
            "affected": [{
                "package": { "ecosystem": "npm", "name": package },
                "ranges": [{ "type": "SEMVER",
                    "events": [{"introduced": "0"}, {"fixed": "2.0.0"}] }]
            }]
        });
        let packages = vec![("npm".to_string(), package)];
        db.insert_record(&id, None, &record, &packages).unwrap();
    }
    db.finish_update(&["npm".to_string()], 12345, 12345)
        .unwrap();
    db
}

#[tokio::test]
async fn local_advisory_db_answers_offline_with_the_same_finding_shape() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    let repo = FindingsRepository::open_in_memory().unwrap();
    let db = advisory_db_with(vec![("GHSA-fixture".to_string(), "example".to_string())]);
    let provider = provider();
    let result = scan(ScanRequest {
        project_root: root,
        root,
        repository: &repo,
        providers: &provider,
        offline: true,
        advisory_db: Some(&db),
        cancel: &AtomicBool::new(false),
        events: &events(),
        cache_path: root,
        ignored_dirs: &[],
        advisory_policy: crate::deps::service::AdvisoryPolicySource::Project,
        ignore_invalid_policy: false,
    })
    .await
    .unwrap();

    assert_eq!(result.summary.advisory_source, "local-db");
    assert_eq!(result.summary.advisory_fetched_at_ms, Some(12345));
    assert_eq!(result.vulnerabilities.len(), 1);
    let vulnerability = &result.vulnerabilities[0];
    assert_eq!(vulnerability.id, "GHSA-fixture");
    assert_eq!(vulnerability.package_name, "example");
    assert_eq!(vulnerability.fixed_versions, vec!["2.0.0"]);
    // The shared parser filled severity and evidence exactly as the
    // network path would.
    assert!(vulnerability.cvss_score.is_some());
    assert!(vulnerability.affected_evidence.is_some());
}

#[tokio::test]
async fn local_advisory_db_requires_full_ecosystem_coverage() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    let repo = FindingsRepository::open_in_memory().unwrap();
    // A database built for PyPI cannot answer an npm query.
    let db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
    db.finish_update(&["PyPI".to_string()], 1, 1).unwrap();
    let error = scan(ScanRequest {
        project_root: root,
        root,
        repository: &repo,
        providers: &provider(),
        offline: true,
        advisory_db: Some(&db),
        cancel: &AtomicBool::new(false),
        events: &events(),
        cache_path: root,
        ignored_dirs: &[],
        advisory_policy: crate::deps::service::AdvisoryPolicySource::Project,
        ignore_invalid_policy: false,
    })
    .await
    .unwrap_err();
    assert!(error.contains("incomplete advisory coverage"), "{error}");
    assert!(error.contains("npm"), "{error}");
}

#[tokio::test]
async fn local_advisory_db_surfaces_undetermined_notes() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    let repo = FindingsRepository::open_in_memory().unwrap();
    let mut db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
    let record = serde_json::json!({
        "id": "GHSA-undecidable",
        "affected": [{
            "package": { "ecosystem": "npm", "name": "example" },
            "ranges": [{ "type": "SEMVER",
                "events": [{"introduced": "not-a-version"}] }]
        }]
    });
    let packages = vec![("npm".to_string(), "example".to_string())];
    db.insert_record("GHSA-undecidable", None, &record, &packages)
        .unwrap();
    db.finish_update(&["npm".to_string()], 1, 1).unwrap();

    let result = scan(ScanRequest {
        project_root: root,
        root,
        repository: &repo,
        providers: &provider(),
        offline: true,
        advisory_db: Some(&db),
        cancel: &AtomicBool::new(false),
        events: &events(),
        cache_path: root,
        ignored_dirs: &[],
        advisory_policy: crate::deps::service::AdvisoryPolicySource::Project,
        ignore_invalid_policy: false,
    })
    .await
    .unwrap();

    // Undetermined keeps the advisory and says so in the summary.
    assert_eq!(result.vulnerabilities.len(), 1);
    assert_eq!(result.summary.advisory_notes.len(), 1);
    assert!(result.summary.advisory_notes[0].contains("undetermined"));
}

/// An offline scan of `project()` answered by the local fixture database,
/// which reports `GHSA-fixture` on `example@1.0.0`.
async fn policy_scan(
    root: &Path,
    advisory_policy: AdvisoryPolicySource<'_>,
    ignore_invalid_policy: bool,
) -> Result<DependencyScanResult, String> {
    let repo = FindingsRepository::open_in_memory().unwrap();
    let db = advisory_db_with(vec![("GHSA-fixture".to_string(), "example".to_string())]);
    let provider = provider();
    scan(ScanRequest {
        project_root: root,
        root,
        repository: &repo,
        providers: &provider,
        offline: true,
        advisory_db: Some(&db),
        cancel: &AtomicBool::new(false),
        events: &events(),
        cache_path: root,
        ignored_dirs: &[],
        advisory_policy,
        ignore_invalid_policy,
    })
    .await
}

fn write_advisory_policy(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

const DISMISS_FIXTURE: &str = r#"{"version": 1, "entries": [
    {"advisory": "ghsa-fixture", "package": "example", "ecosystem": "npm",
     "state": "acceptedRisk", "reason": "Build tooling only"}]}"#;

#[tokio::test]
async fn project_advisory_policy_marks_matching_vulnerabilities_reviewed() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    write_advisory_policy(&root.join(".oxaudit/advisory-policy.json"), DISMISS_FIXTURE);

    let result = policy_scan(root, AdvisoryPolicySource::Project, false)
        .await
        .unwrap();
    assert_eq!(
        result.vulnerabilities.len(),
        1,
        "dismissed advisories are still reported"
    );
    let review = result.vulnerabilities[0].review.as_ref().expect("reviewed");
    assert_eq!(
        review.state,
        crate::findings::domain::ReviewState::AcceptedRisk
    );
    assert_eq!(review.reason, "Build tooling only");
    // A dismissal is a decision, not a coverage caveat: it shows on the
    // advisory itself, and the notes stay about what the scan could not do.
    assert!(
        !result
            .summary
            .advisory_notes
            .iter()
            .any(|note| note.contains("dismissed")),
        "{:?}",
        result.summary.advisory_notes
    );
}

#[tokio::test]
async fn expired_advisory_policy_entries_are_noted_and_gate_again() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    write_advisory_policy(
        &root.join(".oxaudit/advisory-policy.json"),
        r#"{"version": 1, "entries": [{"advisory": "GHSA-fixture", "state": "acceptedRisk",
            "reason": "Until the upgrade", "expiresAt": "2020-01-01T00:00:00Z"}]}"#,
    );
    let result = policy_scan(root, AdvisoryPolicySource::Project, false)
        .await
        .unwrap();
    assert!(result.vulnerabilities[0].review.is_none());
    assert!(result
        .summary
        .advisory_notes
        .iter()
        .any(|note| note.contains("matched but expired")));
}

#[tokio::test]
async fn an_invalid_advisory_policy_fails_the_scan_unless_ignored() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    write_advisory_policy(
        &root.join(".oxaudit/advisory-policy.json"),
        r#"{"version": 2, "entries": []}"#,
    );
    let error = policy_scan(root, AdvisoryPolicySource::Project, false)
        .await
        .unwrap_err();
    assert!(error.contains("advisory-policy.json"), "{error}");
    // Desktop and agent users cannot pass a flag: the remedy names the file.
    assert!(error.contains("fix or remove it"), "{error}");

    let result = policy_scan(root, AdvisoryPolicySource::Project, true)
        .await
        .unwrap();
    assert!(result.vulnerabilities[0].review.is_none());
    assert!(result
        .summary
        .advisory_notes
        .iter()
        .any(|note| note.contains("advisory-policy.json") && note.contains("ignored")));
}

#[tokio::test]
async fn an_explicit_policy_file_replaces_the_project_file() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    // The project file would fail the scan; the explicit one is used instead.
    write_advisory_policy(&root.join(".oxaudit/advisory-policy.json"), "not json");
    let elsewhere = tempfile::tempdir().unwrap();
    let explicit = elsewhere.path().join("ci-policy.json");
    write_advisory_policy(&explicit, DISMISS_FIXTURE);

    let result = policy_scan(root, AdvisoryPolicySource::File(&explicit), false)
        .await
        .unwrap();
    assert!(result.vulnerabilities[0].review.is_some());
}

#[test]
fn stored_runs_without_reviews_still_load_and_serialize_unchanged() {
    let vulnerability = full_vulnerability();
    let json = serde_json::to_value(&vulnerability).unwrap();
    assert!(
        json.get("review").is_none(),
        "no review key when undismissed"
    );
    let back: crate::models::Vulnerability = serde_json::from_value(json).unwrap();
    assert!(back.review.is_none());
}

#[test]
fn stale_reviews_are_cleared_before_the_current_policy_applies() {
    // A vulnerability can arrive carrying a review (a stored receipt, a
    // crafted database); only the policy in force now may dismiss it.
    let mut vulnerabilities = vec![full_vulnerability()];
    vulnerabilities[0].review = Some(crate::findings::advisory_policy::AdvisoryReview {
        state: crate::findings::domain::ReviewState::AcceptedRisk,
        reason: "stale".into(),
        expires_at: None,
    });
    let counts = settle_advisory_reviews(&mut vulnerabilities, None, chrono::Utc::now());
    assert_eq!(counts, (0, 0));
    assert!(vulnerabilities[0].review.is_none());
}

#[tokio::test]
async fn a_shrinkwrap_shadows_the_package_lock_beside_it() {
    // npm installs from npm-shrinkwrap.json when both exist; reading both
    // would count every package twice.
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    std::fs::copy(
        root.join("package-lock.json"),
        root.join("npm-shrinkwrap.json"),
    )
    .unwrap();
    let result = policy_scan(root, AdvisoryPolicySource::Project, false)
        .await
        .unwrap();
    assert_eq!(
        result.summary.packages_found, 1,
        "{:?}",
        result.summary.lockfiles_found
    );
    assert_eq!(result.summary.lockfiles_found.len(), 1);
    assert!(result.summary.lockfiles_found[0].ends_with("npm-shrinkwrap.json"));
    assert!(
        result
            .summary
            .inventory_notes
            .iter()
            .any(|note| note.contains(
                "package-lock.json was skipped because npm-shrinkwrap.json takes precedence"
            )),
        "{:?}",
        result.summary.inventory_notes
    );
}

#[test]
fn a_packages_lock_json_makes_the_project_file_redundant() {
    use std::path::PathBuf;
    let mut files = vec![
        PathBuf::from("/repo/App/App.csproj"),
        PathBuf::from("/repo/App/packages.lock.json"),
        PathBuf::from("/repo/Lib/Lib.fsproj"),
        PathBuf::from("/repo/web/package-lock.json"),
        PathBuf::from("/repo/web/npm-shrinkwrap.json"),
    ];
    let notes = crate::deps::drop_shadowed_lockfiles(&mut files);
    assert_eq!(
        files,
        [
            PathBuf::from("/repo/App/packages.lock.json"),
            PathBuf::from("/repo/Lib/Lib.fsproj"),
            PathBuf::from("/repo/web/npm-shrinkwrap.json"),
        ]
    );
    assert!(notes
        .iter()
        .any(|note| note
            .contains("App.csproj was skipped because packages.lock.json takes precedence")));
}

#[tokio::test]
async fn a_binary_bun_lockfile_is_named_not_silently_skipped() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    project(root);
    std::fs::create_dir_all(root.join("bun-app")).unwrap();
    std::fs::write(root.join("bun-app/bun.lockb"), [0u8, 159, 146, 150]).unwrap();
    // A sibling text lockfile means the binary one says nothing new.
    std::fs::create_dir_all(root.join("both")).unwrap();
    std::fs::write(root.join("both/bun.lockb"), [0u8, 1]).unwrap();
    std::fs::write(
        root.join("both/bun.lock"),
        r#"{"lockfileVersion":1,"workspaces":{"":{}},"packages":{}}"#,
    )
    .unwrap();
    let result = policy_scan(root, AdvisoryPolicySource::Project, false)
        .await
        .unwrap();
    let binary_notes: Vec<&String> = result
        .summary
        .inventory_notes
        .iter()
        .filter(|note| note.contains("bun.lockb"))
        .collect();
    assert_eq!(
        binary_notes.len(),
        1,
        "{:?}",
        result.summary.inventory_notes
    );
    assert!(binary_notes[0].contains("bun-app"));
    assert!(binary_notes[0].contains(
        "bun.lockb is Bun's binary lockfile and is not read; run \"bun install --save-text-lockfile\" to write bun.lock"
    ));
    assert!(!result
        .summary
        .lockfiles_found
        .iter()
        .any(|path| path.ends_with("bun.lockb")));
}

#[tokio::test]
async fn a_project_with_only_a_binary_bun_lockfile_still_says_why() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(root.join("bun.lockb"), [0u8, 159, 146, 150]).unwrap();
    let result = policy_scan(root, AdvisoryPolicySource::Project, false)
        .await
        .unwrap();
    assert_eq!(result.summary.packages_found, 0);
    assert!(
        result
            .summary
            .inventory_notes
            .iter()
            .any(|note| note.contains("bun.lockb")),
        "{:?}",
        result.summary.inventory_notes
    );
}

#[tokio::test]
async fn a_dotnet_project_is_parsed_with_its_central_versions_in_a_scan() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("Directory.Packages.props"),
        r#"<Project><ItemGroup><PackageVersion Include="Newtonsoft.Json" Version="12.0.1" /></ItemGroup></Project>"#,
    )
    .unwrap();
    std::fs::create_dir_all(root.join("App")).unwrap();
    std::fs::write(
        root.join("App/App.csproj"),
        r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="Newtonsoft.Json" /></ItemGroup></Project>"#,
    )
    .unwrap();
    let mut db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
    let record = serde_json::json!({
        "id": "GHSA-nuget-fixture", "summary": "fixture",
        "affected": [{ "package": { "ecosystem": "NuGet", "name": "Newtonsoft.Json" },
            "ranges": [{ "type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "13.0.1"}] }] }]
    });
    db.insert_record(
        "GHSA-nuget-fixture",
        None,
        &record,
        &[("NuGet".to_string(), "Newtonsoft.Json".to_string())],
    )
    .unwrap();
    db.finish_update(&["NuGet".to_string()], 1, 1).unwrap();
    let repo = FindingsRepository::open_in_memory().unwrap();
    let provider = provider();
    let result = scan(ScanRequest {
        project_root: root,
        root,
        repository: &repo,
        providers: &provider,
        offline: true,
        advisory_db: Some(&db),
        cancel: &AtomicBool::new(false),
        events: &events(),
        cache_path: root,
        ignored_dirs: &[],
        advisory_policy: AdvisoryPolicySource::Project,
        ignore_invalid_policy: false,
    })
    .await
    .unwrap();
    assert_eq!(result.vulnerabilities.len(), 1, "{:?}", result.summary);
    assert_eq!(result.vulnerabilities[0].package_name, "Newtonsoft.Json");
    assert_eq!(result.vulnerabilities[0].installed_version, "12.0.1");
}
