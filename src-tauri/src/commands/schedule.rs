//! Portfolio re-scan scheduling commands and the shared scheduled-scan runner.

use super::*;

pub(crate) struct ScheduledScanTarget<'a> {
    pub canonical_path: &'a str,
    pub project_id: &'a str,
    pub schedules: Option<&'a crate::schedule_store::ScheduleStore>,
}

pub(crate) fn completion_payload(
    project_id: &str,
    canonical_path: &str,
    result: &Result<ScanRunDetail, CommandError>,
) -> Value {
    let error = match result {
        Err(error) => Some(error.to_string()),
        Ok(detail) if detail.status != crate::findings::domain::RunStatus::Completed => {
            Some("The scan did not complete.".to_owned())
        }
        Ok(detail) if detail.persistence != crate::findings::domain::RunPersistence::Saved => {
            Some("The scan completed, but results were not saved.".to_owned())
        }
        _ => None,
    };
    // A saved run can carry a maintenance note, one per line: retention or
    // policy state that could not be dealt with, or a schedule whose start
    // could not be recorded.
    let warnings: Vec<&str> = match result {
        Ok(detail) if error.is_none() => detail
            .maintenance_warning
            .iter()
            .flat_map(|warning| warning.lines())
            .collect(),
        _ => Vec::new(),
    };
    serde_json::json!({
        "projectId": project_id,
        "canonicalPath": canonical_path,
        "ok": error.is_none(),
        "runId": result.as_ref().ok().map(|detail| detail.run_id.clone()),
        "findings": result.as_ref().ok().map(|detail| detail.summary.total_findings),
        "error": error,
        "warnings": warnings,
    })
}

/// What a completed scheduled scan says when its start could not be recorded
/// even on a second attempt: the stamp stays old, so the schedule fires again
/// on the next tick.
const CADENCE_WARNING: &str =
    "Run saved, but the schedule's start could not be recorded, so the scan may run again.";

/// Record a launch only after the scan acquired its project and started a run.
/// A rejected target, policy, or colliding scan cannot advance the cadence.
struct ScheduledEvents<'a> {
    events: &'a dyn ScanEventSink,
    target: ScheduledScanTarget<'a>,
    started: AtomicBool,
    /// The start time whose cadence write failed at launch, to write again
    /// once the scan finishes.
    unrecorded_start: Mutex<Option<String>>,
}

impl ScanEventSink for ScheduledEvents<'_> {
    fn emit(&self, event: &str, payload: Value) -> Result<(), CommandError> {
        if event == "scan://progress" && !self.started.swap(true, Ordering::SeqCst) {
            // Scan now is also available to projects without a schedule.
            if let Some(store) = self.target.schedules {
                let started_at = chrono::Utc::now().to_rfc3339();
                if store
                    .mark_started(self.target.project_id, &started_at)
                    .is_err()
                {
                    *self.unrecorded_start.lock().unwrap() = Some(started_at);
                }
            }
        }
        self.events.emit(event, payload)
    }
}

impl ScheduledEvents<'_> {
    /// Write again a start the launch could not record. A failure that stays
    /// is reported with the run as a maintenance note; the run itself keeps
    /// its own outcome.
    fn settle_cadence(&self, result: &mut Result<ScanRunDetail, CommandError>) {
        let Some(store) = self.target.schedules else {
            return;
        };
        let Some(started_at) = self.unrecorded_start.lock().unwrap().take() else {
            return;
        };
        if let Err(error) = store.mark_started(self.target.project_id, &started_at) {
            tracing::warn!(
                project = self.target.project_id,
                reason = %error,
                "the schedule's start could not be recorded; the scan may run again"
            );
            if let Ok(detail) = result {
                if detail.status == crate::findings::domain::RunStatus::Completed
                    && detail.persistence == crate::findings::domain::RunPersistence::Saved
                {
                    detail.maintenance_warning = Some(match detail.maintenance_warning.take() {
                        Some(current) => format!("{current}\n{CADENCE_WARNING}"),
                        None => CADENCE_WARNING.to_owned(),
                    });
                }
            }
        }
    }
}

/// One project's schedule with its next fire time, as the Portfolio shows it.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanScheduleStatus {
    #[serde(flatten)]
    pub record: crate::schedule_store::ScheduleRecord,
    pub next_due_at: Option<String>,
}

/// Every schedule with its next fire time, as the Portfolio shows it, read
/// once for either transport.
pub(crate) fn scan_schedule_statuses(
    schedules: &crate::schedule_store::ScheduleState,
) -> Result<Vec<ScanScheduleStatus>, String> {
    let now = chrono::Utc::now();
    Ok(schedules
        .store()?
        .list()?
        .into_iter()
        .map(|record| ScanScheduleStatus {
            next_due_at: crate::schedule_store::next_due(&record, now)
                .map(|when| when.to_rfc3339()),
            record,
        })
        .collect())
}

#[tauri::command]
pub fn list_scan_schedules(
    schedules: State<'_, crate::schedule_store::ScheduleState>,
) -> Result<Vec<ScanScheduleStatus>, String> {
    scan_schedule_statuses(schedules.inner())
}

#[tauri::command]
pub fn set_scan_schedule(
    schedules: State<'_, crate::schedule_store::ScheduleState>,
    project_id: String,
    canonical_path: String,
    display_name: String,
    interval_hours: u32,
    enabled: bool,
) -> Result<crate::schedule_store::ScheduleRecord, String> {
    schedules.store()?.upsert(
        &project_id,
        &canonical_path,
        &display_name,
        interval_hours,
        enabled,
    )
}

#[tauri::command]
pub fn remove_scan_schedule(
    schedules: State<'_, crate::schedule_store::ScheduleState>,
    project_id: String,
) -> Result<(), String> {
    schedules.store()?.remove(&project_id)
}

/// Run one project's scan now, through the same runner the background
/// scheduler uses, and wait for the result so the Portfolio can show it.
#[tauri::command]
pub async fn run_scan_now(
    app: AppHandle,
    project_id: String,
    canonical_path: String,
) -> Result<ScanRunDetail, CommandError> {
    run_scheduled_scan(&app, &project_id, &canonical_path).await
}

/// The one scan path both the scheduler and "scan now" use. Applies saved
/// scan settings and enabled rule packs, marks the schedule as started only
/// when the scan actually launches, and emits a completion event either way
/// — a scheduled scan that fails is a fact the Portfolio must show, not a
/// silent gap in the cadence.
pub async fn run_scheduled_scan(
    app: &AppHandle,
    project_id: &str,
    canonical_path: &str,
) -> Result<ScanRunDetail, CommandError> {
    let state = app
        .try_state::<AppState>()
        .ok_or_else(CommandError::persistence_unavailable)?;
    let findings = app
        .try_state::<FindingsState>()
        .ok_or_else(CommandError::persistence_unavailable)?;
    let cve = app
        .try_state::<CveState>()
        .ok_or_else(CommandError::persistence_unavailable)?;
    let rule_packs = app.try_state::<crate::rulepack_store::RulePacksState>();
    struct ScheduledEvents(AppHandle);
    impl ScanEventSink for ScheduledEvents {
        fn emit(&self, event: &str, payload: Value) -> Result<(), CommandError> {
            let _ = self.0.emit(event, payload);
            Ok(())
        }
    }
    let events = ScheduledEvents(app.clone());
    let emit_schedule_completed = |result: &Result<ScanRunDetail, CommandError>| {
        let _ = app.emit(
            "schedule://completed",
            completion_payload(project_id, canonical_path, result),
        );
    };
    let schedules = app.try_state::<crate::schedule_store::ScheduleState>();
    run_scheduled_scan_engine(
        &state,
        &findings,
        &cve,
        rule_packs.as_deref(),
        &events,
        &emit_schedule_completed,
        ScheduledScanTarget {
            canonical_path,
            project_id,
            schedules: schedules.as_ref().and_then(|state| state.store().ok()),
        },
    )
    .await
}

/// The scheduled re-scan minus its Tauri wiring. The headless server runs
/// the same function from its own ticker, passing its own event sink and a
/// completion callback that publishes `schedule://completed` to the hub.
pub(crate) async fn run_scheduled_scan_engine(
    state: &AppState,
    findings: &FindingsState,
    cve: &CveState,
    rule_packs: Option<&crate::rulepack_store::RulePacksState>,
    events: &dyn ScanEventSink,
    publish_completed: &(dyn Fn(&Result<ScanRunDetail, CommandError>) + Send + Sync),
    target: ScheduledScanTarget<'_>,
) -> Result<ScanRunDetail, CommandError> {
    let saved = state.settings.lock().unwrap().scan.clone();
    let options = ScanOptions {
        path: target.canonical_path.to_owned(),
        include_git: saved.include_git,
        follow_symlinks: saved.follow_symlinks,
        max_file_size_kb: saved.max_file_size_kb.max(1),
        scan_secrets: saved.scan_secrets,
        scan_vulnerabilities: saved.scan_vulnerabilities,
        extra_ignored_dirs: saved.ignored_dirs,
        // A broken policy must surface through the scheduled scan, not be
        // quietly bypassed by an unattended run.
        ignore_invalid_policy: false,
        extra_rule_pack_files: Vec::new(),
    };

    let mut coverage_warnings = Vec::new();
    let packs = match rule_packs {
        Some(rule_packs) => match rule_packs.store().and_then(|store| store.resolve_enabled()) {
            Ok(resolved) => {
                for (id, reason) in &resolved.skipped {
                    tracing::warn!(pack = %id, reason = %reason, "enabled rule pack skipped");
                    coverage_warnings
                        .push(format!("Enabled rule pack {id} was not applied: {reason}"));
                }
                crate::scanners::rulepacks::AppliedRulePacks::from_compiled(resolved.packs)
            }
            Err(error) => {
                tracing::warn!(reason = %error, "rule packs not applied");
                coverage_warnings.push(format!("Installed rule packs could not be loaded; built-in rules were applied: {error}"));
                crate::scanners::rulepacks::AppliedRulePacks::empty()
            }
        },
        None => crate::scanners::rulepacks::AppliedRulePacks::empty(),
    };

    let mut work = state
        .scan_work
        .begin(
            crate::scan_work::WorkKind::Source,
            target.canonical_path,
            None,
            events,
        )
        .map_err(CommandError::data_operation_failed)?;
    let cancel = work.cancellation();
    let canonical_path = target.canonical_path;
    let events = ScheduledEvents {
        events: &work,
        target,
        started: AtomicBool::new(false),
        unrecorded_start: Mutex::new(None),
    };

    let result = if !options.scan_secrets && !options.scan_vulnerabilities {
        Err(CommandError::data_operation_failed(
            "Enable a source scan category in Settings before running a scheduled scan.",
        ))
    } else {
        match findings.service() {
            Ok(service) => {
                service
                    .scan_scoped_with_packs(
                        options,
                        Path::new(canonical_path),
                        cve,
                        &cancel,
                        &events,
                        &packs,
                        &coverage_warnings,
                    )
                    .await
            }
            Err(error) => Err(error),
        }
    };
    // Before the work guard is finished with: the cadence note belongs to the
    // result the completion publishes.
    let mut result = result;
    events.settle_cadence(&mut result);
    if let Ok(run) = &result {
        work.finish(
            if run.status == crate::findings::domain::RunStatus::Completed
                && run.persistence == crate::findings::domain::RunPersistence::Saved
            {
                "completed"
            } else {
                "incomplete"
            },
            Some(&run.run_id),
        );
    }
    publish_completed(&result);
    result
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn unsaved_scheduled_result_records_incomplete_work_and_preserves_retry() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("app.js"), "eval(input);\n").unwrap();
        let app = super::AppState::new();
        app.settings.lock().unwrap().scan.scan_secrets = false;
        let findings =
            crate::initialize_findings_state(&directory.path().join("data"), chrono::Utc::now());
        findings
            .service()
            .unwrap()
            .fail_next_completions_for_test(2);
        let cve = super::CveState::new(app.http.clone());
        *cve.kev.lock().unwrap() = Some((std::time::Instant::now(), Default::default()));
        let run = super::run_scheduled_scan_engine(
            &app,
            &findings,
            &cve,
            None,
            &NoEvents,
            &|_| {},
            super::ScheduledScanTarget {
                canonical_path: project.to_str().unwrap(),
                project_id: "fixture",
                schedules: None,
            },
        )
        .await
        .unwrap();
        let crate::findings::domain::RunPersistence::NotSaved { retry_token } = &run.persistence
        else {
            panic!("save fault must remain retryable");
        };
        assert_eq!(
            app.scan_work.snapshot().unwrap().recent[0].status,
            "incomplete"
        );
        assert_eq!(
            super::completion_payload("fixture", project.to_str().unwrap(), &Ok(run.clone()))["ok"],
            false
        );
        assert_eq!(
            findings
                .service()
                .unwrap()
                .retry_save(retry_token)
                .unwrap()
                .persistence,
            crate::findings::domain::RunPersistence::Saved
        );
    }
    use super::*;

    struct NoEvents;
    impl ScanEventSink for NoEvents {
        fn emit(&self, _event: &str, _payload: Value) -> Result<(), CommandError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn scheduled_scans_report_unreadable_installed_rule_packs() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("app.js"), "const safe = 1;\n").unwrap();
        let path = directory.path().join("packs.sqlite3");
        let store = crate::rulepack_store::RulePackStore::open(&path).unwrap();
        rusqlite::Connection::open(path)
            .unwrap()
            .execute_batch("DROP TABLE rule_packs")
            .unwrap();
        let packs = crate::rulepack_store::RulePacksState::available(store);
        let app = AppState::new();
        let findings =
            crate::initialize_findings_state(&directory.path().join("data"), chrono::Utc::now());
        let cve = CveState::new(app.http.clone());
        *cve.kev.lock().unwrap() = Some((std::time::Instant::now(), Default::default()));
        let result = run_scheduled_scan_engine(
            &app,
            &findings,
            &cve,
            Some(&packs),
            &NoEvents,
            &|_| {},
            ScheduledScanTarget {
                canonical_path: project.to_str().unwrap(),
                project_id: "p1",
                schedules: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(result.status, crate::findings::domain::RunStatus::Completed);
        assert!(result
            .summary
            .coverage_warnings
            .iter()
            .any(|warning| warning.contains("Installed rule packs could not be loaded")));
    }

    #[tokio::test]
    async fn scheduled_scans_honor_saved_ignored_directories() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir_all(project.join("excluded")).unwrap();
        std::fs::write(project.join("app.js"), "const safe = 1;\n").unwrap();
        std::fs::write(project.join("excluded/app.js"), "eval(input);\n").unwrap();
        let app = AppState::new();
        {
            let mut settings = app.settings.lock().unwrap();
            settings.scan.ignored_dirs = vec!["excluded".into()];
            settings.scan.scan_secrets = false;
        }
        let findings =
            crate::initialize_findings_state(&directory.path().join("data"), chrono::Utc::now());
        let cve = CveState::new(app.http.clone());
        *cve.kev.lock().unwrap() = Some((std::time::Instant::now(), Default::default()));
        let store =
            crate::schedule_store::ScheduleStore::open(&directory.path().join("schedules.sqlite3"))
                .unwrap();
        store
            .upsert("p1", project.to_str().unwrap(), "project", 24, true)
            .unwrap();
        let completed = Mutex::new(Value::Null);
        let result = run_scheduled_scan_engine(
            &app,
            &findings,
            &cve,
            None,
            &NoEvents,
            &|result| {
                *completed.lock().unwrap() =
                    completion_payload("p1", project.to_str().unwrap(), result)
            },
            ScheduledScanTarget {
                canonical_path: project.to_str().unwrap(),
                project_id: "p1",
                schedules: Some(&store),
            },
        )
        .await
        .unwrap();
        assert_eq!(result.summary.files_scanned, 1);
        assert!(result.findings.is_empty());
        let payload = completed.lock().unwrap();
        assert_eq!(payload["findings"], 0);
        assert_eq!(payload["runId"], result.run_id);
        assert!(
            store.list().unwrap()[0].last_started_at.is_some(),
            "real launches must advance the schedule, including Scan now"
        );
        let mut unsaved = result.clone();
        unsaved.persistence = crate::findings::domain::RunPersistence::NotSaved {
            retry_token: "retry".into(),
        };
        let payload = completion_payload("p1", project.to_str().unwrap(), &Ok(unsaved));
        assert_eq!(payload["ok"], false);
        assert!(payload["error"].as_str().unwrap().contains("not saved"));
    }

    #[tokio::test]
    async fn unavailable_findings_storage_still_publishes_schedule_failure() {
        let app = AppState::new();
        let findings = FindingsState::unavailable(CommandError::persistence_unavailable());
        let cve = CveState::new(app.http.clone());
        let completed = Mutex::new(Vec::new());
        let result = run_scheduled_scan_engine(
            &app,
            &findings,
            &cve,
            None,
            &NoEvents,
            &|result| completed.lock().unwrap().push(result.is_ok()),
            ScheduledScanTarget {
                canonical_path: "/unused",
                project_id: "p1",
                schedules: None,
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(*completed.lock().unwrap(), [false]);
    }

    #[test]
    fn failed_schedule_events_have_null_run_and_finding_fields() {
        let payload = completion_payload("p1", "/project", &Err(CommandError::invalid_target()));
        assert_eq!(payload["ok"], false);
        assert!(payload["runId"].is_null());
        assert!(payload["findings"].is_null());
        assert!(payload["error"].as_str().is_some());
    }

    #[tokio::test]
    async fn a_refused_schedule_launch_keeps_its_previous_start_time() {
        let directory = tempfile::tempdir().unwrap();
        let store =
            crate::schedule_store::ScheduleStore::open(&directory.path().join("schedules.sqlite3"))
                .unwrap();
        store.upsert("p1", "/missing", "project", 24, true).unwrap();
        store.mark_started("p1", "2026-10-01T00:00:00Z").unwrap();
        let app = AppState::new();
        let findings =
            crate::initialize_findings_state(&directory.path().join("data"), chrono::Utc::now());
        let cve = CveState::new(app.http.clone());
        assert!(run_scheduled_scan_engine(
            &app,
            &findings,
            &cve,
            None,
            &NoEvents,
            &|_| {},
            ScheduledScanTarget {
                canonical_path: directory.path().join("missing").to_str().unwrap(),
                project_id: "p1",
                schedules: Some(&store)
            }
        )
        .await
        .is_err());
        assert_eq!(
            store.list().unwrap()[0].last_started_at.as_deref(),
            Some("2026-10-01T00:00:00Z")
        );
    }

    /// A scheduled project with a scan to run, stamped once already.
    fn scheduled_project(
        directory: &tempfile::TempDir,
    ) -> (
        crate::schedule_store::ScheduleStore,
        std::path::PathBuf,
        AppState,
    ) {
        let path = directory.path().join("schedules.sqlite3");
        let store = crate::schedule_store::ScheduleStore::open(&path).unwrap();
        store
            .upsert(
                "p1",
                directory.path().to_str().unwrap(),
                "project",
                24,
                true,
            )
            .unwrap();
        store.mark_started("p1", "2026-10-01T00:00:00Z").unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("app.js"), "eval(input);\n").unwrap();
        let app = AppState::new();
        app.settings.lock().unwrap().scan.scan_secrets = false;
        (store, project, app)
    }

    /// Run the fixture project as the scheduler would and collect the
    /// `schedule://completed` payload it publishes.
    async fn scheduled_scan(
        directory: &tempfile::TempDir,
        app: &AppState,
        store: &crate::schedule_store::ScheduleStore,
        project: &std::path::Path,
        project_id: &str,
    ) -> (Result<ScanRunDetail, CommandError>, Vec<Value>) {
        let findings =
            crate::initialize_findings_state(&directory.path().join("data"), chrono::Utc::now());
        let cve = CveState::new(app.http.clone());
        *cve.kev.lock().unwrap() = Some((std::time::Instant::now(), Default::default()));
        let published = Mutex::new(Vec::new());
        let result = run_scheduled_scan_engine(
            app,
            &findings,
            &cve,
            None,
            &NoEvents,
            &|result| {
                published.lock().unwrap().push(completion_payload(
                    project_id,
                    project.to_str().unwrap(),
                    result,
                ))
            },
            ScheduledScanTarget {
                canonical_path: project.to_str().unwrap(),
                project_id,
                schedules: Some(store),
            },
        )
        .await;
        (result, published.into_inner().unwrap())
    }

    #[tokio::test]
    async fn a_start_the_launch_could_not_record_is_written_again_when_the_scan_finishes() {
        let directory = tempfile::tempdir().unwrap();
        let (store, project, app) = scheduled_project(&directory);
        // The first write of the stamp is refused; the one after it goes
        // through. RAISE(FAIL) keeps the trigger's own count of attempts.
        let fixture =
            rusqlite::Connection::open(directory.path().join("schedules.sqlite3")).unwrap();
        fixture
            .execute_batch(
                "CREATE TABLE stamp_attempts (n INTEGER);
                 CREATE TRIGGER refuse_first_stamp
                 BEFORE UPDATE OF last_started_at ON scan_schedules
                 WHEN (SELECT COUNT(*) FROM stamp_attempts) = 0
                 BEGIN
                     INSERT INTO stamp_attempts VALUES (1);
                     SELECT RAISE(FAIL, 'fixture');
                 END;",
            )
            .unwrap();

        let (result, published) = scheduled_scan(&directory, &app, &store, &project, "p1").await;

        let detail = result.expect("a cadence write never fails the scan");
        assert_eq!(detail.maintenance_warning, None);
        assert_eq!(published.len(), 1);
        assert_eq!(published[0]["ok"], true);
        assert_eq!(published[0]["warnings"], json!([]));
        // The stamp is the scan's own start: neither the old one nor lost.
        let stamped = store.list().unwrap()[0].last_started_at.clone();
        assert_ne!(stamped.as_deref(), Some("2026-10-01T00:00:00Z"));
        assert!(chrono::DateTime::parse_from_rfc3339(stamped.as_deref().unwrap()).is_ok());
        assert!(store
            .current_due("p1", chrono::Utc::now())
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn a_start_that_stays_unrecorded_is_reported_with_the_completed_scan() {
        let directory = tempfile::tempdir().unwrap();
        let (store, project, app) = scheduled_project(&directory);
        let fixture =
            rusqlite::Connection::open(directory.path().join("schedules.sqlite3")).unwrap();
        fixture
            .execute_batch(
                "CREATE TRIGGER refuse_every_stamp
                 BEFORE UPDATE OF last_started_at ON scan_schedules
                 BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
            )
            .unwrap();

        let (result, published) = scheduled_scan(&directory, &app, &store, &project, "p1").await;

        // The scan is not failed; the note rides on its completed result.
        let detail = result.expect("a cadence write never fails the scan");
        assert_eq!(detail.status, crate::findings::domain::RunStatus::Completed);
        assert_eq!(detail.maintenance_warning.as_deref(), Some(CADENCE_WARNING));
        assert_eq!(published.len(), 1);
        assert_eq!(published[0]["ok"], true);
        assert_eq!(published[0]["error"], Value::Null);
        assert_eq!(published[0]["warnings"], json!([CADENCE_WARNING]));
        // The stamp stays old, which is why the scan may run again.
        assert_eq!(
            store.list().unwrap()[0].last_started_at.as_deref(),
            Some("2026-10-01T00:00:00Z")
        );
        assert!(store
            .current_due("p1", chrono::Utc::now())
            .unwrap()
            .is_some());
    }

    #[tokio::test]
    async fn a_project_without_a_schedule_reports_no_cadence_problem() {
        let directory = tempfile::tempdir().unwrap();
        let (store, project, app) = scheduled_project(&directory);

        let (result, published) =
            scheduled_scan(&directory, &app, &store, &project, "unscheduled").await;

        assert_eq!(result.unwrap().maintenance_warning, None);
        assert_eq!(published[0]["warnings"], json!([]));
    }

    #[tokio::test]
    async fn disabled_scan_categories_cannot_produce_a_clean_scheduled_run() {
        let directory = tempfile::tempdir().unwrap();
        let project = directory.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::fs::write(project.join("app.js"), "eval(input);\n").unwrap();
        let app = AppState::new();
        {
            let mut settings = app.settings.lock().unwrap();
            settings.scan.scan_secrets = false;
            settings.scan.scan_vulnerabilities = false;
        }
        let findings =
            crate::initialize_findings_state(&directory.path().join("data"), chrono::Utc::now());
        let cve = CveState::new(app.http.clone());
        let completed = Mutex::new(Vec::new());
        let result = run_scheduled_scan_engine(
            &app,
            &findings,
            &cve,
            None,
            &NoEvents,
            &|result| completed.lock().unwrap().push(result.is_ok()),
            ScheduledScanTarget {
                canonical_path: project.to_str().unwrap(),
                project_id: "p1",
                schedules: None,
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(*completed.lock().unwrap(), [false]);
    }
}
