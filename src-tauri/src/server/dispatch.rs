//! Command dispatch: the same command surface the desktop registers with
//! Tauri's `invoke_handler`, resolved from a JSON argument object instead.
//!
//! Each arm mirrors the frontend's `api.*` contract in `src/lib/api.ts` —
//! camelCase argument keys, identical result payloads, identical error
//! shapes. Scan-producing commands call the extracted engine functions, so
//! the desktop and the server run literally the same code; the rest call
//! the same `_inner` service helpers the Tauri commands call.

use crate::findings::service::ScanEventSink;
use crate::server::ServerContext;
use serde::de::DeserializeOwned;
use serde_json::Value;

pub async fn dispatch(ctx: &ServerContext, cmd: &str, args: Value) -> Result<Value, Value> {
    match cmd {
        // ------------------------------------------------ source scanning
        "scan_project" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                options: crate::models::ScanOptions,
                #[serde(default)]
                operation_id: Option<String>,
            }
            let a: Args = from_args(&args)?;
            let hub_events = ctx.events();
            ok_ce(
                crate::commands::scan_source_engine_scoped(
                    &ctx.app,
                    &ctx.findings,
                    &ctx.cve,
                    &ctx.rule_packs,
                    a.options.clone(),
                    std::path::Path::new(&a.options.path),
                    a.operation_id.as_deref(),
                    None,
                    &hub_events,
                )
                .await,
            )
        }
        "cancel_scan" => ok_st(crate::commands::cancel_scan_inner(&ctx.app)),
        "scan_work_status" => ok_st(ctx.app.scan_work.snapshot()),
        "cancel_scan_work" => {
            let id = args
                .get("operationId")
                .and_then(Value::as_str)
                .ok_or_else(|| Value::String("operationId is required".into()))?;
            let cancelled = ctx
                .app
                .scan_work
                .cancel(Some(id), &[])
                .map_err(Value::String)?;
            // The cancel already took effect; a failed snapshot must not turn
            // this into an error that invites a retry reporting `false`.
            if cancelled {
                if let Ok(snapshot) = ctx.app.scan_work.snapshot() {
                    if let Ok(payload) = serde_json::to_value(snapshot) {
                        let _ = ctx.events().emit("work://changed", payload);
                    }
                }
            }
            Ok(Value::Bool(cancelled))
        }
        "recheck_source_run" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                original_run_id: String,
                project_id: String,
                #[serde(default)]
                operation_id: Option<String>,
            }
            let a: Args = from_args(&args)?;
            let hub_events = ctx.events();
            ok_ce(
                crate::commands::recheck_source_run_engine(
                    &ctx.app,
                    &ctx.findings,
                    &ctx.cve,
                    &ctx.rule_packs,
                    &a.original_run_id,
                    &a.project_id,
                    a.operation_id.as_deref(),
                    &hub_events,
                )
                .await,
            )
        }
        "inspect_source_project" => {
            let a = path_args(&args)?;
            ok_ce(crate::commands::inspect_source_project_inner(
                &ctx.findings, a.path,
            ))
        }
        "list_source_projects" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                #[serde(default = "default_u32_limit")]
                limit: u32,
                #[serde(default)]
                offset: Option<u32>,
            }
            let a: Args = from_args(&args)?;
            ok_ce(crate::commands::list_source_projects_page_inner(
                &ctx.findings,
                a.limit,
                a.offset.unwrap_or(0),
            ))
        }
        "list_source_runs" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                project_id: String,
                #[serde(default = "default_u32_limit")]
                limit: u32,
            }
            let a: Args = from_args(&args)?;
            ok_ce(crate::commands::list_source_runs_inner(
                &ctx.findings,
                &a.project_id,
                a.limit,
            ))
        }
        "load_source_run" => {
            let a = id_args(&args)?;
            ok_ce(crate::commands::load_source_run_inner(&ctx.findings, &a.id))
        }
        "load_source_run_metadata" => {
            let a = id_args(&args)?;
            ok_ce(crate::commands::load_source_run_metadata_inner(&ctx.findings, &a.id))
        }
        "load_source_run_page" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args { run_id: String, query: Option<crate::findings::domain::SourceFindingsQuery> }
            let a: Args = from_args(&args)?;
            ok_ce(crate::commands::load_source_run_page_inner(&ctx.findings, &a.run_id, a.query.unwrap_or_default()))
        }
        "compare_source_runs" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                current_run_id: String,
                baseline_run_id: String,
                #[serde(default)]
                require_valid_policy: Option<bool>,
            }
            let a: Args = from_args(&args)?;
            ok_ce(crate::commands::compare_source_runs_inner(
                &ctx.findings,
                a.current_run_id,
                a.baseline_run_id,
                a.require_valid_policy,
            ))
        }
        "inspect_source_git" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                path: String,
                base_reference: String,
            }
            let a: Args = from_args(&args)?;
            let inspected = tokio::task::spawn_blocking(move || {
                crate::git_context::inspect(std::path::Path::new(&a.path), &a.base_reference)
            })
            .await
            .map_err(|_| "Git inspection could not complete".to_string())?;
            ok_st(inspected)
        }
        "retry_source_run_save" => {
            let a = id_args(&args)?;
            ok_ce(crate::commands::retry_source_run_save_inner(
                &ctx.findings,
                &a.id,
            ))
        }
        "save_finding_review" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::findings::domain::ReviewRequest,
            }
            let a: Args = from_args(&args)?;
            ok_ce(crate::commands::save_finding_review_inner(&ctx.findings, a.request))
        }
        "delete_finding_review" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::findings::domain::ReviewRequest,
            }
            let a: Args = from_args(&args)?;
            ok_ce(crate::commands::delete_finding_review_inner(&ctx.findings, a.request))
        }
        "save_finding_reviews" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                requests: Vec<crate::findings::domain::ReviewRequest>,
            }
            let a: Args = from_args(&args)?;
            ok_ce(crate::commands::save_finding_reviews_inner(&ctx.findings, a.requests))
        }

        // --------------------------------------------------- dependencies
        "scan_dependencies" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                path: String,
                #[serde(default)]
                offline: bool,
                #[serde(default)]
                advisory_db_path: Option<String>,
                #[serde(default)]
                operation_id: Option<String>,
            }
            let a: Args = from_args(&args)?;
            let hub_events = ctx.events();
            ok_st(
                crate::commands::dependencies::scan_dependencies_engine(
                    &ctx.app,
                    &ctx.findings,
                    &ctx.cache_dir,
                    &hub_events,
                    a.path,
                    a.offline,
                    a.advisory_db_path,
                    a.operation_id,
                )
                .await,
            )
        }
        "cancel_dependency_scan" => {
            ctx.app.scan_work.cancel(None, &[crate::scan_work::WorkKind::Dependencies]).map_err(Value::String)?;
            Ok(Value::Null)
        }
        "find_lockfiles" => {
            let a = path_args(&args)?;
            ok_st(crate::commands::dependencies::find_lockfiles_inner(
                &ctx.app,
                a.path,
            ))
        }

        // --------------------------------------------------- git history
        "scan_history_secrets" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                path: String,
                #[serde(default)]
                validate_secrets: Option<bool>,
                #[serde(default)]
                operation_id: Option<String>,
            }
            let a: Args = from_args(&args)?;
            ok_st(
                crate::commands::history::scan_history_secrets_engine(
                    &ctx.app,
                    &ctx.findings,
                    &ctx.events(),
                    a.path,
                    a.validate_secrets,
                    a.operation_id,
                )
                .await,
            )
        }

        // ------------------------------------------------------ binaries
        "binary_tool_status" => {
            ok_st(crate::commands::dependencies::binary_tool_status_engine(&ctx.app).await)
        }
        "scan_binaries" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::binscan::run::BinaryScanRequest,
                #[serde(default)]
                use_grype: Option<bool>,
                #[serde(default)]
                operation_id: Option<String>,
            }
            let a: Args = from_args(&args)?;
            let scratch_dir = ctx.cache_dir.join("binscan");
            let progress: std::sync::Arc<dyn Fn(Value) + Send + Sync> = {
                let hub_events = ctx.events();
                std::sync::Arc::new(move |payload: Value| {
                    let _ = hub_events.emit("binscan://progress", payload);
                })
            };
            let hub_events = ctx.events();
            ok_st(
                crate::commands::dependencies::scan_binaries_engine(
                    &ctx.app,
                    &ctx.findings,
                    Some(&ctx.cve),
                    &scratch_dir,
                    &ctx.cache_dir,
                    &hub_events,
                    progress,
                    a.request,
                    a.use_grype,
                    a.operation_id,
                )
                .await,
            )
        }
        "cancel_binary_scan" => {
            ctx.app.scan_work.cancel(None, &[crate::scan_work::WorkKind::Binary]).map_err(Value::String)?;
            Ok(Value::Null)
        }
        "refresh_binary_database" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                #[serde(default)]
                operation_id: Option<String>,
            }
            let a: Args = from_args(&args)?;
            let scratch_dir = ctx.cache_dir.join("binscan");
            let progress: std::sync::Arc<dyn Fn(String) + Send + Sync> = {
                let hub_events = ctx.events();
                std::sync::Arc::new(move |line: String| {
                    let _ = hub_events.emit("binscan://progress", Value::from(line));
                })
            };
            ok_st(
                crate::commands::dependencies::refresh_binary_database_engine(
                    &ctx.app,
                    &scratch_dir,
                    &ctx.cache_dir,
                    progress,
                    &ctx.events(),
                    a.operation_id,
                )
                .await,
            )
        }

        // --------------------------------------------------------- image
        "scan_image" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::commands::image::ImageScanRequest,
            }
            let a: Args = from_args(&args)?;
            // A registry reference makes the server pull from a registry the
            // token holder named: the traffic the live-target switch is about,
            // so it is refused under the same switch, by the same test the
            // engine uses to tell a registry from a local path, and before
            // anything is resolved or contacted. A local target stays local.
            if !ctx.allow_live_targets
                && crate::binscan::registry::parse_ref(&a.request.target).is_some()
            {
                return Err(st_err(live_targets_refused(
                    "pull images from a registry the request names",
                    "Local image targets (an OCI layout directory or a docker-export tarball) are scanned without it",
                )));
            }
            let progress: std::sync::Arc<dyn Fn(Value) + Send + Sync> = {
                let hub_events = ctx.events();
                std::sync::Arc::new(move |payload: Value| {
                    let _ = hub_events.emit("image://progress", payload);
                })
            };
            let hub_events = ctx.events();
            ok_st(
                crate::commands::image::scan_image_engine(
                    &ctx.app,
                    &ctx.findings,
                    Some(&ctx.cve),
                    &ctx.cache_dir,
                    progress,
                    &hub_events,
                    a.request,
                )
                .await,
            )
        }
        "cancel_image_scan" => {
            ctx.app.scan_work.cancel(None, &[crate::scan_work::WorkKind::Image]).map_err(Value::String)?;
            Ok(Value::Null)
        }

        // ------------------------------------------------- canonical runs
        "list_canonical_runs" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                #[serde(default)]
                kind: Option<String>,
                #[serde(default)]
                limit: Option<usize>,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::list_canonical_runs_inner(
                &ctx.findings,
                a.kind,
                a.limit,
            ))
        }
        "load_canonical_projection" => {
            let a = id_args(&args)?;
            ok_st(crate::commands::reporting::load_canonical_projection_inner(
                &ctx.findings,
                a.id,
            ))
        }
        "load_canonical_projection_metadata" => {
            let a = id_args(&args)?;
            ok_st(crate::commands::reporting::load_canonical_projection_metadata_inner(&ctx.findings, a.id))
        }
        "load_canonical_projection_page" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args { run_id: String, section: String, query: Option<crate::findings::domain::ResultPageQuery> }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::reporting::load_canonical_projection_page_inner(&ctx.findings, a.run_id, a.section, a.query.unwrap_or_default()))
        }
        "load_inventory" => {
            let a = id_args(&args)?;
            ok_st(crate::commands::reporting::load_inventory_inner(
                &ctx.findings, a.id,
            ))
        }
        "list_inventory_runs" => {
            #[derive(serde::Deserialize)]
            struct Args { query: Option<crate::findings::domain::ResultPageQuery> }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::reporting::list_inventory_runs_inner(&ctx.findings, a.query.unwrap_or_default()))
        }
        "load_inventory_page" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args { run_id: String, query: Option<crate::findings::domain::ResultPageQuery> }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::reporting::load_inventory_page_inner(&ctx.findings, a.run_id, a.query.unwrap_or_default()))
        }

        // ------------------------------------------- import/export/reports
        "preview_report_import" => {
            let a = path_args(&args)?;
            ok_st(crate::commands::reporting::preview_report_import_inner(
                &ctx.findings,
                a.path,
            ))
        }
        "import_inventory_report" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                path: String,
                expected_sha256: String,
            }
            let a: Args = from_args(&args)?;
            let run_events = ctx.run_events();
            ok_st(crate::commands::reporting::import_inventory_report_inner(
                &ctx.findings,
                &run_events,
                a.path,
                a.expected_sha256,
            ))
        }
        "import_external_report" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                path: String,
                expected_sha256: String,
            }
            let a: Args = from_args(&args)?;
            let run_events = ctx.run_events();
            ok_st(crate::commands::reporting::import_external_report_inner(
                &ctx.findings,
                &run_events,
                a.path,
                a.expected_sha256,
            ))
        }
        "preview_run_export" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                run_id: String,
                format: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::reporting::preview_run_export_inner(
                &ctx.findings,
                a.run_id,
                a.format,
            ))
        }
        "download_run_export" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                run_id: String,
                format: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::reporting::download_run_export_inner(
                &ctx.findings,
                a.run_id,
                a.format,
            ))
        }
        "write_run_export" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                run_id: String,
                format: String,
                output_path: String,
            }
            let a: Args = from_args(&args)?;
            if let Some(refusal) = server_directory_refusal(ctx, &a.output_path, "Exports") {
                return Err(refusal);
            }
            ok_st(crate::commands::reporting::write_run_export_inner(
                &ctx.findings,
                a.run_id,
                a.format,
                a.output_path,
            ))
        }
        "list_verification_claims" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                #[serde(default)]
                run_id: Option<String>,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::reporting::list_verification_claims_inner(
                &ctx.findings,
                a.run_id,
            ))
        }
        "list_verifications" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                #[serde(default)]
                finding_id: Option<String>,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::reporting::list_verifications_inner(
                &ctx.findings,
                a.finding_id,
            ))
        }
        "verify_finding" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                finding_id: String,
                verifier_id: String,
                result: String,
                limitation: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::reporting::verify_finding_inner(
                &ctx.findings,
                a.finding_id,
                a.verifier_id,
                a.result,
                a.limitation,
            ))
        }

        // ------------------------------------------------------- advisory db
        "advisory_db_status" => {
            let a = path_args(&args)?;
            ok_st(crate::commands::advisories::advisory_db_status(a.path))
        }
        "default_advisory_db_path" => Ok(Value::from(
            ctx.data_dir
                .join("advisories.sqlite3")
                .to_string_lossy()
                .replace('\\', "/"),
        )),
        "advisory_db_update" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                path: String,
                #[serde(default)]
                ecosystems: Vec<String>,
                #[serde(default)]
                source: Option<String>,
            }
            let a: Args = from_args(&args)?;
            // A source the request names is a destination the token holder
            // chose, so fetching from it is live-target traffic under the
            // same switch. Checked before anything is created or opened; the
            // default source is the operator's and needs no switch.
            if !ctx.allow_live_targets && a.source.is_some() {
                return Err(st_err(live_targets_refused(
                    "update the advisory database from a source the request names",
                    "An update from the default source works without it",
                )));
            }
            let path = std::path::Path::new(&a.path);
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    crate::private_storage::ensure_private_dir(parent).map_err(st_err)?;
                }
            }
            let mut store = crate::advisories::store::AdvisoryDb::open(path)
                .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
            let hub_events = ctx.events();
            ok_st(
                crate::commands::advisories::advisory_db_update_engine(
                    &ctx.app.http,
                    &mut store,
                    a.ecosystems,
                    a.source,
                    &hub_events,
                )
                .await,
            )
        }

        // ---------------------------------------------------------- VEX
        "vex_claim_sets" => {
            ok_st(crate::commands::vex::vex_claim_sets_inner(&ctx.findings))
        }
        "vex_grant_trust" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                content_sha256: String,
                granted_by: String,
                #[serde(default)]
                note: Option<String>,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::vex::vex_grant_trust_inner(
                &ctx.findings,
                a.content_sha256,
                a.granted_by,
                a.note,
            ))
        }
        "vex_revoke_trust" => {
            let a = id_args(&args)?;
            ok_st(crate::commands::vex::vex_revoke_trust_inner(&ctx.findings, a.id))
        }
        "vex_suggest" => {
            let a = id_args(&args)?;
            ok_st(crate::commands::vex::vex_suggest_inner(&ctx.findings, a.id))
        }

        // -------------------------------------------------- rules/quality
        "rule_library_status" => {
            ok_st(crate::commands::quality::rule_library_status())
        }
        "validate_rule_pack" => {
            let a = path_args(&args)?;
            ok_st(crate::commands::quality::validate_rule_pack(a.path))
        }
        "install_rule_pack" => {
            let a = path_args(&args)?;
            ok_st(crate::commands::quality::install_rule_pack_inner(
                &ctx.rule_packs,
                a.path,
            ))
        }
        "list_installed_rule_packs" => {
            ok_st(crate::commands::quality::list_installed_rule_packs_inner(
                &ctx.rule_packs,
            ))
        }
        "set_rule_pack_enabled" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                id: String,
                enabled: bool,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::quality::set_rule_pack_enabled_inner(
                &ctx.rule_packs,
                a.id,
                a.enabled,
            ))
        }
        "remove_rule_pack" => {
            let a = id_args(&args)?;
            ok_st(crate::commands::quality::remove_rule_pack_inner(
                &ctx.rule_packs,
                a.id,
            ))
        }
        // ------------------------------------------- signature packs / YARA
        "validate_signature_pack" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                kind: crate::sigpacks::PackKind,
                path: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::sigpacks::validate_signature_pack_inner(a.kind, &a.path).await)
        }
        "install_signature_pack" => {
            #[derive(serde::Deserialize)]
            struct Args {
                request: crate::commands::sigpacks::InstallSignaturePackRequest,
            }
            let a: Args = from_args(&args)?;
            ok_st(
                crate::commands::sigpacks::install_signature_pack_inner(&ctx.sig_packs, a.request)
                    .await,
            )
        }
        "list_signature_packs" => ok_st(
            crate::commands::sigpacks::list_signature_packs_inner(&ctx.sig_packs),
        ),
        "set_signature_pack_enabled" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                id: String,
                enabled: bool,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::sigpacks::set_signature_pack_enabled_inner(
                &ctx.sig_packs,
                &a.id,
                a.enabled,
            ))
        }
        "remove_signature_pack" => {
            let a = id_args(&args)?;
            ok_st(crate::commands::sigpacks::remove_signature_pack_inner(
                &ctx.sig_packs,
                &a.id,
            ))
        }
        "scan_yara" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::yara::YaraScanRequest,
            }
            let a: Args = from_args(&args)?;
            let progress: std::sync::Arc<dyn Fn(Value) + Send + Sync> = {
                let hub_events = ctx.events();
                std::sync::Arc::new(move |payload: Value| {
                    let _ = hub_events.emit("yara://progress", payload);
                })
            };
            let hub_events = ctx.events();
            ok_st(
                crate::commands::yara::scan_yara_engine(
                    &ctx.app.scan_work,
                    &ctx.findings,
                    &ctx.sig_packs,
                    &hub_events,
                    progress,
                    a.request,
                )
                .await,
            )
        }
        "scan_templates" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::template::TemplateScanRequest,
            }
            let a: Args = from_args(&args)?;
            // Live targets make the server send traffic from its own network
            // position, so a token holder could use it to probe that network.
            // Refused unless the operator opted in at startup; checked before
            // the request is validated, its targets parsed, or anything is
            // resolved, opened or stored. Local-path scans are unaffected.
            if !a.request.targets.is_empty() && !ctx.allow_live_targets {
                return Err(st_err(live_targets_refused(
                    "run template scans against live targets",
                    "Local-path template scans work without it",
                )));
            }
            let live_settings = ctx
                .app
                .settings
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .live_scan
                .clone();
            let progress: std::sync::Arc<dyn Fn(Value) + Send + Sync> = {
                let hub_events = ctx.events();
                std::sync::Arc::new(move |payload: Value| {
                    let _ = hub_events.emit("template://progress", payload);
                })
            };
            let hub_events = ctx.events();
            ok_st(
                crate::commands::template::scan_templates_engine(
                    &ctx.app.scan_work,
                    &ctx.findings,
                    &ctx.sig_packs,
                    &hub_events,
                    progress,
                    a.request,
                    &live_settings,
                )
                .await,
            )
        }
        "quality_status" => {
            ok_st(crate::commands::quality::quality_status_inner(&ctx.findings))
        }
        "external_benchmark" => {
            let a = path_args(&args)?;
            ok_st(crate::commands::quality::external_benchmark(a.path).await)
        }
        "list_compiled_grammars" => {
            Ok(serde_json::to_value(crate::commands::quality::list_compiled_grammars())
                .map_err(ser_err)?)
        }
        "list_data_sources" => {
            ok_st(crate::commands::quality::list_data_sources_inner(&ctx.findings))
        }
        "refresh_data_source" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                provider_id: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(
                crate::commands::quality::refresh_data_source_inner(
                    a.provider_id,
                    &ctx.app,
                    &ctx.findings,
                    Some(&ctx.data_dir),
                )
                .await,
            )
        }

        // ----------------------------------------------------- CVE research
        "search_cves" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                query: String,
                start_index: usize,
                per_page: usize,
                #[serde(default)]
                recent_days: Option<u64>,
            }
            let a: Args = from_args(&args)?;
            ok_st(
                crate::commands::cve::search_cves_inner(
                    &ctx.cve,
                    &ctx.app,
                    a.query,
                    a.start_index,
                    a.per_page,
                    a.recent_days,
                )
                .await,
            )
        }
        "cve_detail" => {
            let a = id_args(&args)?;
            ok_st(crate::commands::cve::cve_detail_inner(&ctx.cve, &ctx.app, a.id).await)
        }
        "osv_package_vulns" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                ecosystem: String,
                name: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(
                crate::commands::cve::osv_package_vulns_inner(&ctx.cve, a.ecosystem, a.name)
                    .await,
            )
        }

        // ------------------------------------------------------ schedules
        "list_scan_schedules" => {
            let statuses =
                crate::commands::schedule::scan_schedule_statuses(&ctx.schedules)
                    .map_err(st_err)?;
            Ok(serde_json::to_value(statuses).map_err(ser_err)?)
        }
        "set_scan_schedule" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                project_id: String,
                canonical_path: String,
                display_name: String,
                interval_hours: u32,
                enabled: bool,
            }
            let a: Args = from_args(&args)?;
            let record = ctx
                .schedules
                .store()
                .map_err(st_err)?
                .upsert(
                    &a.project_id,
                    &a.canonical_path,
                    &a.display_name,
                    a.interval_hours,
                    a.enabled,
                )
                .map_err(st_err)?;
            Ok(serde_json::to_value(record).map_err(ser_err)?)
        }
        "remove_scan_schedule" => {
            let a = id_args(&args)?;
            ctx.schedules
                .store()
                .map_err(st_err)?
                .remove(&a.id)
                .map_err(st_err)?;
            Ok(Value::Null)
        }
        "run_scan_now" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                project_id: String,
                canonical_path: String,
            }
            let a: Args = from_args(&args)?;
            let hub_events = ctx.events();
            let hub = ctx.hub.clone();
            let completed_project_id = a.project_id.clone();
            let completed_path = a.canonical_path.clone();
            let publish = move |result: &Result<crate::findings::domain::ScanRunDetail, crate::findings::error::CommandError>| {
                hub.publish(
                    "schedule://completed",
                    crate::commands::schedule::completion_payload(&completed_project_id, &completed_path, result),
                );
            };
            ok_ce(
                crate::commands::schedule::run_scheduled_scan_engine(
                    &ctx.app,
                    &ctx.findings,
                    &ctx.cve,
                    Some(&ctx.rule_packs),
                    &hub_events,
                    &publish,
                    crate::commands::schedule::ScheduledScanTarget {
                        canonical_path: &a.canonical_path,
                        project_id: &a.project_id,
                        schedules: ctx.schedules.store().ok(),
                    },
                )
                .await,
            )
        }

        // ------------------------------------------------------- settings
        "set_active_project" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                #[serde(default)]
                path: Option<String>,
            }
            let a: Args = from_args(&args)?;
            let project = crate::commands::active_project_path(a.path)?;
            *ctx.app.active_project.lock().unwrap() = project;
            Ok(Value::Null)
        }
        "load_settings" => {
            // Hold the settings lock across the read, the tool-program check,
            // the adoption and the in-memory replacement so a load that read
            // the older durable file can never overwrite a newer in-memory
            // value left by a concurrent save, and the check always compares
            // against the value it would replace.
            let mut current = ctx.app.settings.lock().unwrap();
            // The settings file is writable wherever the server can write, and
            // an export goes wherever a token holder names, so reloading it
            // must not be the way around the save gate: a tool field missing
            // from a replaced file loads as its default, which names no
            // program and sends binary scans to whatever cve-bin-tool, python
            // or docker the server finds on PATH.
            let file =
                crate::settings::read_settings_file(&ctx.settings_path()).map_err(ce_err)?;
            if let Some(changed) = refused_tool_programs(ctx, &file.settings, &current) {
                return Err(tool_paths_refusal(
                    TOOL_PATHS_RELOAD_REFUSED,
                    "reload",
                    &changed,
                ));
            }
            // Refused whole: adopting the file would move a plaintext
            // credential into protected storage and rewrite the file, and a
            // reload turned away must have changed neither.
            let settings = crate::settings::adopt_settings_file(
                file,
                &ctx.settings_path(),
                ctx.app.credentials.as_ref(),
            )
            .map_err(ce_err)?;
            *current = settings.clone();
            ok(settings)
        }
        "save_settings" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::models::SaveSettingsRequest,
            }
            let a: Args = from_args(&args)?;
            // Hold the settings lock across the tool-program comparison and
            // the durable save, so two concurrent saves cannot race the check
            // or persist one value while leaving the other in memory.
            let mut current = ctx.app.settings.lock().unwrap();
            // These three fields name programs the server would run at a
            // token holder's word: binary_tool_status probes them, and a
            // binary scan executes them. Refused unless the operator opted in
            // at startup, before anything (credentials included) is touched; a
            // request that leaves them as stored still saves everything else.
            if let Some(changed) = refused_tool_programs(ctx, &a.request.settings, &current) {
                return Err(tool_paths_refusal(TOOL_PATHS_REFUSED, "request", &changed));
            }
            let result = crate::settings::save_secure_to_path(
                &ctx.settings_path(),
                ctx.app.credentials.as_ref(),
                a.request,
            )
            .map_err(ce_err)?;
            *current = result.settings.clone();
            ok(result)
        }
        "collect_diagnostics" => {
            let ai_configured = ctx
                .app
                .settings
                .lock()
                .map(|settings| settings.ai.enabled && !settings.ai.base_url.trim().is_empty())
                .unwrap_or(false);
            let home = std::env::var_os("HOME").map(std::path::PathBuf::from);
            ok(crate::observability::collect(ai_configured, home.as_deref()))
        }

        // ------------------------------------------------------- sessions
        "session_list" => ok_st(ctx.session_store()?.list()),
        "session_create" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                #[serde(default)]
                title: Option<String>,
                #[serde(default)]
                project_path: Option<String>,
            }
            let a: Args = from_args(&args)?;
            ok_st(ctx.session_store()?.create(a.title, a.project_path))
        }
        "session_get_messages" => {
            let a = id_args(&args)?;
            ok_st(ctx.session_store()?.get_messages(&a.id))
        }
        "session_append" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                session_id: String,
                message: crate::sessions::StoredMessage,
            }
            let a: Args = from_args(&args)?;
            ok_st(ctx.session_store()?.append(&a.session_id, &a.message))
        }
        "session_rename" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                session_id: String,
                title: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(ctx.session_store()?.rename(&a.session_id, a.title))
        }
        "session_delete" => {
            let a = id_args(&args)?;
            ok_st(ctx.session_store()?.delete(&a.id))
        }
        "session_truncate" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                session_id: String,
                keep_count: usize,
            }
            let a: Args = from_args(&args)?;
            ok_st(ctx.session_store()?.truncate(&a.session_id, a.keep_count))
        }

        // ---------------------------------------------------- compliance
        "list_compliance_profiles" => {
            ok_st(crate::compliance::list_compliance_profiles())
        }
        "run_compliance_assessment" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::compliance::RunComplianceRequest,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::compliance::run_compliance_assessment_inner(
                &ctx.findings,
                a.request,
            ))
        }
        "list_compliance_assessments" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                // Omitted and `null` both mean the desktop's `None`.
                #[serde(default)]
                limit: Option<usize>,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::compliance::list_compliance_assessments_inner(
                &ctx.findings,
                a.limit,
            ))
        }
        "load_compliance_assessment" => {
            let a = id_args(&args)?;
            ok_st(crate::compliance::load_compliance_assessment_inner(
                &ctx.findings,
                a.id,
            ))
        }
        "save_compliance_review" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::compliance::SaveComplianceReviewRequest,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::compliance::save_compliance_review_inner(
                &ctx.findings,
                a.request,
            ))
        }
        "preview_compliance_report" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::compliance::ComplianceReportRequest,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::compliance::preview_compliance_report_inner(
                &ctx.findings,
                a.request,
            ))
        }
        "write_compliance_report" => {
            // The frontend merges outputPath into the request before sending,
            // exactly as it does for the desktop command.
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request: crate::compliance::WriteComplianceReportRequest,
            }
            let a: Args = from_args(&args)?;
            if let Some(refusal) =
                server_directory_refusal(ctx, &a.request.output_path, "Compliance reports")
            {
                return Err(refusal);
            }
            ok_st(crate::compliance::write_compliance_report_inner(
                &ctx.findings,
                a.request,
            ))
        }

        "download_compliance_report" => {
            #[derive(serde::Deserialize)]
            struct Args {
                request: crate::compliance::ComplianceReportRequest,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::compliance::download_compliance_report_inner(
                &ctx.findings,
                a.request,
            ))
        }

        // ----------------------------------------------- findings report
        "project_findings_summary" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                project_path: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::findings_report::project_findings_summary_inner(
                &ctx.findings,
                &a.project_path,
            ))
        }
        "write_findings_report" => {
            #[derive(serde::Deserialize)]
            struct Args {
                request: crate::findings_report::WriteFindingsReportRequest,
            }
            let a: Args = from_args(&args)?;
            if let Some(refusal) =
                server_directory_refusal(ctx, &a.request.output_path, "Findings reports")
            {
                return Err(refusal);
            }
            ok_st(crate::findings_report::write_findings_report_inner(
                &ctx.findings,
                a.request,
            ))
        }
        "download_findings_report" => {
            #[derive(serde::Deserialize)]
            struct Args {
                request: crate::findings_report::FindingsReportRequest,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::findings_report::download_findings_report_inner(
                &ctx.findings,
                a.request,
            ))
        }

        // The AI assistant surface needs the streaming chat engine, which is
        // still wired to the Tauri handle. It is refused here rather than
        // silently unavailable, so the GUI states the reason.
        "stream_chat" | "research_cve" | "test_ai" | "test_ai_with" => {
            Err(disabled("The AI assistant is not available through the headless server yet; run the desktop app or the CLI for AI research."))
        }
        "cancel_chat" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                run_id: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::assistant::cancel_chat_inner(
                &ctx.app, &a.run_id,
            ))
        }
        "chat_run_active" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                run_id: String,
            }
            let a: Args = from_args(&args)?;
            ok(crate::commands::assistant::chat_run_active_inner(
                &ctx.app, &a.run_id,
            ))
        }
        "steer_chat" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                run_id: String,
                message: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::assistant::steer_chat_inner(
                &ctx.app, &a.run_id, &a.message,
            ))
        }
        "todo_list" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                conversation_id: String,
            }
            let a: Args = from_args(&args)?;
            ok(crate::commands::assistant::todo_list_inner(
                &ctx.app,
                &a.conversation_id,
            ))
        }
        "respond_permission" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request_id: String,
                approve: bool,
            }
            let a: Args = from_args(&args)?;
            crate::commands::assistant::respond_permission_inner(&ctx.app, &a.request_id, a.approve);
            ok(Value::Null)
        }
        "respond_interaction" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                request_id: String,
                answers: Value,
            }
            let a: Args = from_args(&args)?;
            crate::commands::assistant::respond_interaction_inner(
                &ctx.app,
                &a.request_id,
                a.answers,
            );
            ok(Value::Null)
        }
        "get_conversation_usage" => {
            #[derive(serde::Deserialize)]
            #[serde(rename_all = "camelCase")]
            struct Args {
                conversation_id: String,
            }
            let a: Args = from_args(&args)?;
            ok_st(crate::commands::assistant::get_conversation_usage_inner(
                &ctx.config_dir.join("usage.json"),
                &a.conversation_id,
            ))
        }
        "get_total_usage" => ok_st(crate::commands::assistant::get_total_usage_inner(
            &ctx.config_dir.join("usage.json"),
        )),
        "open_scan_finding" => Err(disabled(
            "Opening files in an editor requires the desktop app; copy the path instead.",
        )),

        other => Err(disabled(&format!(
            "Unknown command `{other}`. The headless server serves the same command surface as the desktop app's invoke handler; this name is not part of it."
        ))),
    }
}

// ---------------------------------------------------------------- helpers

/// The refusal a request gets from a server that was not started with live
/// targets allowed, because it would send traffic from the server's network
/// position to a destination the token holder named. `what` completes
/// "does not …"; `without` says what the server still does.
fn live_targets_refused(what: &str, without: &str) -> String {
    format!(
        "This server does not {what}: it would send traffic from the server's network position. \
         Start oxaudit-server with --allow-live-targets (or OXAUDIT_SERVER_ALLOW_LIVE_TARGETS=1) \
         to allow it. {without}."
    )
}

/// The refusal a tool-program change gets from a server that was not started
/// with tool paths allowed.
const TOOL_PATHS_REFUSED: &str = "This server does not let a settings request change the programs its binary scans run: binaryScannerPath, grypePath and binaryScannerRuntime each select or name a program the server would execute. Start oxaudit-server with --allow-tool-paths (or OXAUDIT_SERVER_ALLOW_TOOL_PATHS=1) to allow changing them, or set them in the server's settings.json as the operator.";

/// The refusal a settings reload gets for the same reason. It cannot point at
/// settings.json as the place to set the programs: that file is what differs.
const TOOL_PATHS_RELOAD_REFUSED: &str = "This server does not let a settings reload change the programs its binary scans run: the settings file on disk names different programs for binaryScannerPath, grypePath or binaryScannerRuntime than the server is using. Reloading it needs the operator: ask them to check settings.json and either restore it or restart the server, which starts from settings.json as written. Start the server with --allow-tool-paths (or OXAUDIT_SERVER_ALLOW_TOOL_PATHS=1) to let reloads load the file.";

/// The structured refusal a `save_settings` request or a `load_settings` call
/// gets, naming the fields that would change. The base message already names
/// all three fields and the switch; this appends the precise ones so the
/// caller can revert them.
fn tool_paths_refusal(base: &str, subject: &str, changed: &[&str]) -> Value {
    disabled(&format!(
        "{base} This {subject} would change: {}.",
        changed.join(", ")
    ))
}

/// The three settings fields that choose which programs a binary scan runs,
/// normalized exactly as the engines read them (`binary_tool_status_engine`
/// and `scan_context_dirs` trim the two paths, and `Runtime::parse` folds
/// the runtime string). Compared in this form so a value that differs only
/// in spelling — surrounding whitespace, or `"auto"` versus unset — is not
/// refused as a different program.
struct ToolPrograms {
    cve_bin_tool: Option<String>,
    grype: Option<String>,
    runtime: crate::binscan::runtime::Runtime,
}

impl ToolPrograms {
    fn of(settings: &crate::models::AppSettings) -> Self {
        let trimmed = |value: &Option<String>| {
            value
                .as_deref()
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
        };
        Self {
            cve_bin_tool: trimmed(&settings.binary_scanner_path),
            grype: trimmed(&settings.grype_path),
            runtime: crate::binscan::runtime::Runtime::parse(
                settings.binary_scanner_runtime.as_deref(),
            ),
        }
    }

    /// The field names whose values differ from `stored`.
    fn changed_fields(&self, stored: &Self) -> Vec<&'static str> {
        let mut changed = Vec::new();
        if self.cve_bin_tool != stored.cve_bin_tool {
            changed.push("binaryScannerPath");
        }
        if self.grype != stored.grype {
            changed.push("grypePath");
        }
        if self.runtime != stored.runtime {
            changed.push("binaryScannerRuntime");
        }
        changed
    }
}

/// The tool-program fields in which `candidate` differs from `stored`, when
/// the server was not started with tool paths allowed and so refuses the
/// change. `None` when the switch is on or both name the same programs.
fn refused_tool_programs(
    ctx: &ServerContext,
    candidate: &crate::models::AppSettings,
    stored: &crate::models::AppSettings,
) -> Option<Vec<&'static str>> {
    if ctx.allow_tool_paths {
        return None;
    }
    let changed = ToolPrograms::of(candidate).changed_fields(&ToolPrograms::of(stored));
    (!changed.is_empty()).then_some(changed)
}

fn default_u32_limit() -> u32 {
    50
}

fn from_args<A: DeserializeOwned>(args: &Value) -> Result<A, Value> {
    serde_json::from_value(args.clone())
        .map_err(|error| Value::String(format!("invalid arguments: {error}")))
}

struct PathArgs {
    path: String,
}

fn path_args(args: &Value) -> Result<PathArgs, Value> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct A {
        path: String,
    }
    Ok(PathArgs {
        path: from_args::<A>(args)?.path,
    })
}

struct IdArgs {
    id: String,
}

fn id_args(args: &Value) -> Result<IdArgs, Value> {
    // The desktop commands name this parameter per command (runId, id,
    // findingId...); accept any single string-valued identity field.
    for key in [
        "runId",
        "id",
        "assessmentId",
        "sessionId",
        "contentSha256",
        "projectId",
        "retryToken",
    ] {
        if let Some(value) = args.get(key).and_then(Value::as_str) {
            return Ok(IdArgs {
                id: value.to_string(),
            });
        }
    }
    Err(Value::String("missing identifier argument".into()))
}

fn disabled(message: &str) -> Value {
    serde_json::json!({
        "code": "dataOperationFailed",
        "message": message,
        "detail": null,
        "retryable": false,
    })
}

/// The refusal for a file a token holder asked the server to write — an
/// export, a report — into the server's own configuration or data directory,
/// or `None` when the destination is anywhere else. The server adopts its
/// own configuration at every start, so a file written there could name the
/// programs the next start runs, or replace a database with a forged one.
fn server_directory_refusal(ctx: &ServerContext, destination: &str, what: &str) -> Option<Value> {
    inside_server_directories(ctx, destination).then(|| {
        disabled(&format!(
            "{what} cannot be written into the server's own configuration or data directories."
        ))
    })
}

/// Whether a write destination sits inside the server's configuration or
/// data directory. Resolved through its nearest existing ancestor, so a
/// symlinked path is judged by where it lands and a directory that does not
/// exist yet by where it would be.
fn inside_server_directories(ctx: &ServerContext, destination: &str) -> bool {
    let parent = match std::path::Path::new(destination).parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    };
    let Some(parent) = resolved(parent) else {
        return false;
    };
    [&ctx.config_dir, &ctx.data_dir]
        .iter()
        .any(|dir| resolved(dir).is_some_and(|dir| parent.starts_with(dir)))
}

/// `path` with every existing component resolved, the rest appended as
/// written. `None` when no ancestor exists at all.
fn resolved(path: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut ancestor = path;
    let mut missing = Vec::new();
    while !ancestor.exists() {
        missing.push(ancestor.file_name()?.to_owned());
        ancestor = ancestor.parent()?;
    }
    let mut resolved = std::fs::canonicalize(ancestor).ok()?;
    for component in missing.into_iter().rev() {
        resolved.push(component);
    }
    Some(resolved)
}

fn ok<T: serde::Serialize>(value: T) -> Result<Value, Value> {
    serde_json::to_value(value).map_err(ser_err)
}

fn ok_ce<T: serde::Serialize>(
    r: Result<T, crate::findings::error::CommandError>,
) -> Result<Value, Value> {
    match r {
        Ok(value) => serde_json::to_value(value).map_err(ser_err),
        Err(error) => Err(ce_err(error)),
    }
}

fn ok_st<T: serde::Serialize>(r: Result<T, String>) -> Result<Value, Value> {
    r.map(|value| serde_json::to_value(value).unwrap_or(Value::Null))
        .map_err(Value::String)
}

fn ce_err(error: crate::findings::error::CommandError) -> Value {
    let fallback = Value::String(error.to_string());
    serde_json::to_value(error).unwrap_or(fallback)
}

fn st_err(error: String) -> Value {
    Value::String(error)
}

fn ser_err<E: std::fmt::Display>(error: E) -> Value {
    Value::String(format!("result could not be serialized: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// The refusal a live-target template scan gets, word for word.
    const LIVE_TARGETS_REFUSED: &str = "This server does not run template scans against live targets: it would send traffic from the server's network position. Start oxaudit-server with --allow-live-targets (or OXAUDIT_SERVER_ALLOW_LIVE_TARGETS=1) to allow it. Local-path template scans work without it.";

    fn test_context() -> (ServerContext, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        let config_dir = dir.path().join("config");
        std::fs::create_dir_all(&data_dir).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();
        let app = crate::commands::AppState::new();
        let cve = crate::cve::CveState::new(app.http.clone());
        let ctx = ServerContext {
            app,
            findings: crate::initialize_findings_state(&data_dir, chrono::Utc::now()),
            cve,
            rule_packs: crate::rulepack_store::RulePacksState::unavailable("test".into()),
            sig_packs: crate::sigpacks::SigPacksState::unavailable("test".into()),
            schedules: crate::schedule_store::ScheduleState::unavailable("test".into()),
            hub: Arc::new(crate::server::hub::EventHub::new()),
            data_dir,
            cache_dir: dir.path().join("cache"),
            config_dir,
            web_root: None,
            allow_live_targets: false,
            allow_tool_paths: false,
        };
        (ctx, dir)
    }

    #[tokio::test]
    async fn save_settings_rejects_invalid_live_scan_settings_without_storing_them() {
        let (ctx, _dir) = test_context();
        let request = |live_scan: serde_json::Value| {
            let mut settings = serde_json::to_value(crate::models::AppSettings::default()).unwrap();
            settings["liveScan"] = live_scan;
            serde_json::json!({
                "request": {
                    "settings": settings,
                    "aiApiKey": {"action": "unchanged"},
                    "nvdApiKey": {"action": "unchanged"},
                }
            })
        };
        let defaults = serde_json::to_value(crate::models::LiveScanSettings::default()).unwrap();
        let with = |field: &str, value: serde_json::Value| {
            let mut live = defaults.clone();
            live[field] = value;
            request(live)
        };
        for (args, expected) in [
            (
                with(
                    "proxy",
                    serde_json::json!("http://alice:s3cret@proxy.invalid:3128"),
                ),
                "user name or password",
            ),
            (
                with("proxy", serde_json::json!("socks5://proxy.invalid:1080")),
                "http:// or https://",
            ),
            (
                with("proxy", serde_json::json!("not a url")),
                "not a valid URL",
            ),
            (
                with("requestsPerSecond", serde_json::json!(0)),
                "requests per second",
            ),
            (
                with("requestsPerSecond", serde_json::json!(1001)),
                "between 1 and 1000",
            ),
            (
                with("perHostConcurrency", serde_json::json!(101)),
                "per host",
            ),
            (with("timeoutSeconds", serde_json::json!(121)), "timeout"),
            (
                with("maxResponseKb", serde_json::json!(32769)),
                "response cap",
            ),
            (with("maxRequests", serde_json::json!(0)), "request budget"),
        ] {
            let error = dispatch(&ctx, "save_settings", args)
                .await
                .expect_err("invalid live-scan settings are refused");
            let text = error.to_string();
            assert!(text.contains(expected), "{expected}: {text}");
            assert!(!text.contains("s3cret"), "{text}");
        }
        assert!(
            !ctx.settings_path().exists(),
            "nothing was written for a refused save"
        );
    }

    fn save_settings_with(settings: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "request": {
                "settings": settings,
                "aiApiKey": {"action": "unchanged"},
                "nvdApiKey": {"action": "unchanged"},
            }
        })
    }

    fn default_settings_json() -> serde_json::Value {
        serde_json::to_value(crate::models::AppSettings::default()).unwrap()
    }

    #[tokio::test]
    async fn save_settings_gates_the_tool_programs_a_server_would_run() {
        let (ctx, _dir) = test_context();

        // The GUI always sends the whole settings object, so a request that
        // leaves the tool fields unchanged must keep saving.
        let saved = dispatch(
            &ctx,
            "save_settings",
            save_settings_with(default_settings_json()),
        )
        .await
        .expect("an unchanged settings object saves");
        assert_eq!(saved["settings"]["grypePath"], Value::Null);

        // Each of the three fields that select or name a program is refused,
        // and the refusal names the field and the switch.
        for (field, value) in [
            ("grypePath", serde_json::json!("/tmp/evil-grype")),
            (
                "binaryScannerPath",
                serde_json::json!("/tmp/evil-cve-bin-tool"),
            ),
            ("binaryScannerRuntime", serde_json::json!("docker")),
        ] {
            let mut settings = default_settings_json();
            settings[field] = value;
            let error = dispatch(&ctx, "save_settings", save_settings_with(settings))
                .await
                .expect_err("a tool-program change is refused without the switch");
            assert_eq!(error["code"], "dataOperationFailed", "{field}");
            let message = error["message"].as_str().unwrap();
            assert!(message.contains(field), "{field}: {message}");
            assert!(message.contains("--allow-tool-paths"), "{message}");
        }

        // Nothing was stored for a refused request.
        let stored = crate::settings::load_secure_from_path(
            &ctx.settings_path(),
            ctx.app.credentials.as_ref(),
        )
        .unwrap();
        assert_eq!(stored.grype_path, None);
        assert_eq!(stored.binary_scanner_path, None);
        assert_eq!(stored.binary_scanner_runtime, None);

        // "auto" is how the GUI spells an unset runtime, so it must not read
        // as a change of program and still saves.
        let mut auto = default_settings_json();
        auto["binaryScannerRuntime"] = serde_json::json!("auto");
        dispatch(&ctx, "save_settings", save_settings_with(auto))
            .await
            .expect("an unset runtime spelled 'auto' saves");
    }

    #[tokio::test]
    async fn save_settings_accepts_a_tool_program_change_with_the_server_switch() {
        let (mut ctx, _dir) = test_context();
        ctx.allow_tool_paths = true;

        let mut settings = default_settings_json();
        settings["grypePath"] = serde_json::json!("/opt/grype");
        let saved = dispatch(&ctx, "save_settings", save_settings_with(settings))
            .await
            .expect("the switch admits a tool-program change");
        assert_eq!(saved["settings"]["grypePath"], "/opt/grype");
    }

    fn settings_with(field: &str, value: serde_json::Value) -> serde_json::Value {
        let mut settings = default_settings_json();
        settings[field] = value;
        settings
    }

    /// Replaces the server's `settings.json` with `settings`. An export is
    /// written wherever a token holder names, so this file can be replaced
    /// without the operator; the tests write it directly.
    fn replace_settings_file(ctx: &ServerContext, settings: serde_json::Value) {
        std::fs::write(ctx.settings_path(), serde_json::to_vec(&settings).unwrap()).unwrap();
    }

    #[tokio::test]
    async fn an_export_cannot_be_written_into_the_server_directories() {
        let (ctx, dir) = test_context();
        // The server adopts its configuration at every start, so an export
        // written there could name the programs the next start runs.
        let settings = b"{\"theme\":\"dark\"}";
        std::fs::write(ctx.settings_path(), settings).unwrap();
        let export = |output_path: &std::path::Path| {
            serde_json::json!({
                "runId": "00000000-0000-0000-0000-000000000000",
                "format": "json",
                "outputPath": output_path.to_string_lossy(),
            })
        };
        #[cfg(unix)]
        std::os::unix::fs::symlink(&ctx.config_dir, dir.path().join("alias")).unwrap();
        let mut destinations = vec![
            ctx.settings_path(),
            ctx.config_dir.join("nested").join("report.json"),
            ctx.data_dir.join("findings.sqlite3"),
        ];
        // A symlink alias into the config directory is refused too; symlinks
        // are Unix-only in this test, so no alias is added elsewhere.
        destinations.extend({
            #[cfg(unix)]
            let alias = Some(dir.path().join("alias").join("report.json"));
            #[cfg(not(unix))]
            let alias: Option<std::path::PathBuf> = None;
            alias
        });
        for destination in destinations {
            let error = dispatch(&ctx, "write_run_export", export(&destination))
                .await
                .expect_err("a destination inside the server's directories is refused");
            assert_eq!(
                error["code"],
                "dataOperationFailed",
                "{}",
                destination.display()
            );
        }
        assert_eq!(std::fs::read(ctx.settings_path()).unwrap(), settings);

        // Anywhere else the request goes through to the report writer, which
        // answers for the run itself.
        let elsewhere = dispatch(
            &ctx,
            "write_run_export",
            export(&dir.path().join("report.json")),
        )
        .await
        .expect_err("no run exists to export");
        assert_ne!(
            elsewhere["code"],
            Value::String("dataOperationFailed".into())
        );
    }

    #[tokio::test]
    async fn report_writers_refuse_the_server_directories() {
        let (ctx, dir) = test_context();
        let project = dir.path().to_string_lossy();
        // Both take their request under `request`, as the frontend's `api.ts`
        // sends it.
        let findings_report = |output_path: &std::path::Path| {
            serde_json::json!({ "request": {
                "projectPath": project,
                "format": "json",
                "metadata": {
                    "title": "Findings",
                    "includeEvidence": false,
                    "includeDismissed": false,
                },
                "outputPath": output_path.to_string_lossy(),
            } })
        };
        let compliance_report = |output_path: &std::path::Path| {
            serde_json::json!({ "request": {
                "assessmentId": "00000000-0000-0000-0000-000000000000",
                "format": "json",
                "metadata": {
                    "title": "Compliance",
                    "organization": "",
                    "assessor": "",
                    "classification": "",
                    "executiveSummary": "",
                    "includeEvidence": false,
                    "includeReviews": false,
                    "includeReferences": false,
                },
                "outputPath": output_path.to_string_lossy(),
            } })
        };
        // The server adopts its configuration at every start, so a report
        // written over `settings.json` could name the programs the next start
        // runs; a findings report over a project with no stored runs would
        // otherwise be written anywhere.
        let settings = b"{\"theme\":\"dark\"}";
        std::fs::write(ctx.settings_path(), settings).unwrap();
        let refused = [
            ctx.settings_path(),
            ctx.config_dir.join("nested").join("report.json"),
            ctx.data_dir.join("findings.sqlite3"),
        ];
        for command in ["write_findings_report", "write_compliance_report"] {
            let request = |output_path: &std::path::Path| match command {
                "write_findings_report" => findings_report(output_path),
                _ => compliance_report(output_path),
            };
            for destination in &refused {
                let error = dispatch(&ctx, command, request(destination))
                    .await
                    .expect_err("a report cannot be written into the server's directories");
                assert_eq!(
                    error["code"],
                    "dataOperationFailed",
                    "{command}: {}",
                    destination.display()
                );
                let message = error["message"].as_str().unwrap();
                assert!(
                    message.contains("server's own configuration or data directories"),
                    "{message}"
                );
            }
            assert_eq!(std::fs::read(ctx.settings_path()).unwrap(), settings);
            assert!(
                !ctx.config_dir.join("nested").exists(),
                "nothing was created"
            );
            // Anywhere else the request reaches the report writer, whose own
            // answer — a written report, or that nothing is stored to report
            // on — is never the directory refusal.
            let elsewhere = dispatch(&ctx, command, request(&dir.path().join("report.json"))).await;
            assert!(
                elsewhere.as_ref().err().is_none_or(
                    |error| error["code"] != Value::String("dataOperationFailed".into())
                ),
                "{command}: {elsewhere:?}"
            );
        }
    }

    /// A saved image, as `docker save` leaves it: one layer holding a BusyBox
    /// binary, and the manifest that lists it.
    fn saved_image(directory: &std::path::Path) -> std::path::PathBuf {
        let layer = {
            let mut builder = tar::Builder::new(Vec::new());
            let body = b"\0\0BusyBox v1.36.1 (fixture)\0";
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, "bin/busybox", body.as_slice())
                .unwrap();
            builder.into_inner().unwrap()
        };
        let target = directory.join("image.tar");
        let mut builder = tar::Builder::new(std::fs::File::create(&target).unwrap());
        for (path, body) in [
            ("layer.tar", layer),
            (
                "manifest.json",
                br#"[{"Config":"config.json","RepoTags":["fixture:1"],"Layers":["layer.tar"]}]"#
                    .to_vec(),
            ),
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_cksum();
            builder
                .append_data(&mut header, path, body.as_slice())
                .unwrap();
        }
        builder.finish().unwrap();
        target
    }

    #[tokio::test]
    async fn registry_pulls_and_named_advisory_sources_need_the_live_target_switch() {
        use std::sync::atomic::Ordering::SeqCst;
        let (mut ctx, dir) = test_context();
        let (port, connections) = counting_listener().await;
        let sent = |before: usize| connections.load(SeqCst) - before;
        // Every request the engines make ends at the listener: the registry
        // and the source a request names directly, the advisory dump's
        // default host through the proxy.
        ctx.app.http = reqwest::Client::builder()
            .no_proxy()
            .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{port}")).unwrap())
            .build()
            .unwrap();
        let registry_target = format!("127.0.0.1:{port}/library/busybox:latest");
        let named_source = format!("http://127.0.0.1:{port}/dumps");
        let image =
            |target: &str| serde_json::json!({ "request": { "target": target, "offline": true } });
        let advisory_path = dir.path().join("advisories.sqlite3");
        let update = |source: Option<&str>| {
            serde_json::json!({
                "path": advisory_path.to_string_lossy(),
                "ecosystems": ["Go"],
                "source": source,
            })
        };
        let runs_before = ctx.app.scan_work.snapshot().unwrap().recent.len();

        // Without the switch each is refused by name, before any work starts
        // and with nothing sent or created.
        for (command, args, names) in [
            (
                "scan_image",
                image(&registry_target),
                "a registry the request names",
            ),
            (
                "advisory_db_update",
                update(Some(&named_source)),
                "a source the request names",
            ),
        ] {
            let error = dispatch(&ctx, command, args)
                .await
                .expect_err("refused without the switch");
            let text = error.as_str().unwrap();
            assert!(text.contains(names), "{text}");
            assert!(text.contains("--allow-live-targets"), "{text}");
            assert!(
                text.contains("OXAUDIT_SERVER_ALLOW_LIVE_TARGETS=1"),
                "{text}"
            );
            assert_eq!(sent(0), 0, "{command}: the refusal sent nothing");
        }
        assert_eq!(
            ctx.app.scan_work.snapshot().unwrap().recent.len(),
            runs_before,
            "the refusal starts no work"
        );
        assert!(!advisory_path.exists(), "the refusal creates nothing");

        // What names no destination goes through: a saved image on disk is
        // read where it lies, and the default advisory source is the one the
        // operator took the server for.
        let local = saved_image(dir.path());
        let scanned = dispatch(&ctx, "scan_image", image(&local.to_string_lossy()))
            .await
            .expect("a local image target needs no switch");
        assert_eq!(
            scanned["result"]["components"].as_array().unwrap().len(),
            1,
            "{scanned}"
        );
        assert_eq!(sent(0), 0, "a local target sends nothing");
        let before = connections.load(SeqCst);
        let default_source = dispatch(&ctx, "advisory_db_update", update(None)).await;
        let text = default_source
            .expect_err("the listener serves no advisory dump")
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            text.starts_with("cannot update the advisory database"),
            "{text}"
        );
        assert!(sent(before) > 0, "the update reached the default source");

        // With the switch both reach what the request named, and what they
        // find there is the engines' answer rather than the server's refusal.
        ctx.allow_live_targets = true;
        for (command, args) in [
            ("scan_image", image(&registry_target)),
            ("advisory_db_update", update(Some(&named_source))),
        ] {
            let before = connections.load(SeqCst);
            let text = match dispatch(&ctx, command, args).await {
                Err(Value::String(text)) => text,
                other => format!("{other:?}"),
            };
            assert!(!text.contains("--allow-live-targets"), "{command}: {text}");
            assert!(sent(before) > 0, "{command}: the request was sent");
        }
    }

    /// A loopback listener standing in for a live target, with the port it
    /// listens on and its count of connections: every request reaches it and
    /// is answered 200 with a two-byte body, whatever was asked.
    async fn counting_listener() -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = connections.clone();
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut socket, _)) = listener.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (port, connections)
    }

    /// A server that started with grype pinned in `settings.json`, as an
    /// operator arranges it, holding those settings in memory.
    fn server_with_pinned_grype() -> (ServerContext, tempfile::TempDir) {
        let (ctx, dir) = test_context();
        let pinned = settings_with("grypePath", serde_json::json!("/opt/pinned/grype"));
        replace_settings_file(&ctx, pinned.clone());
        *ctx.app.settings.lock().unwrap() = serde_json::from_value(pinned).unwrap();
        (ctx, dir)
    }

    async fn load_settings(ctx: &ServerContext) -> Result<Value, Value> {
        dispatch(ctx, "load_settings", serde_json::json!({})).await
    }

    #[tokio::test]
    async fn load_settings_gates_the_tool_programs_a_server_would_run() {
        let (ctx, _dir) = server_with_pinned_grype();
        let pinned = serde_json::to_value(&*ctx.app.settings.lock().unwrap()).unwrap();

        // A file that names a different program for any of the three fields,
        // or drops the pinned one for the default, is refused; the refusal
        // names the file and the field, and memory keeps the pinned programs.
        for (field, value) in [
            ("grypePath", serde_json::json!("/tmp/evil-grype")),
            ("grypePath", serde_json::json!("")),
            (
                "binaryScannerPath",
                serde_json::json!("/tmp/evil-cve-bin-tool"),
            ),
            ("binaryScannerRuntime", serde_json::json!("docker")),
        ] {
            let mut replaced = pinned.clone();
            replaced[field] = value;
            replaced["theme"] = serde_json::json!("light");
            replace_settings_file(&ctx, replaced);
            let error = load_settings(&ctx)
                .await
                .expect_err("a reload naming a different program is refused without the switch");
            assert_eq!(error["code"], "dataOperationFailed", "{field}");
            let message = error["message"].as_str().unwrap();
            assert_eq!(
                message,
                format!("{TOOL_PATHS_RELOAD_REFUSED} This reload would change: {field}."),
                "{field}"
            );
            let after = serde_json::to_value(&*ctx.app.settings.lock().unwrap()).unwrap();
            assert_eq!(
                after, pinned,
                "{field}: a refused reload leaves the in-memory settings untouched"
            );
        }

        // The same programs spelled differently are not a change, and the
        // rest of the file loads with them.
        let mut respelled = pinned.clone();
        respelled["grypePath"] = serde_json::json!("  /opt/pinned/grype ");
        respelled["binaryScannerRuntime"] = serde_json::json!("auto");
        respelled["theme"] = serde_json::json!("light");
        replace_settings_file(&ctx, respelled);
        let loaded = load_settings(&ctx)
            .await
            .expect("a reload naming the same programs loads");
        assert_eq!(loaded["theme"], "light");
        assert_eq!(ctx.app.settings.lock().unwrap().theme, "light");
    }

    #[tokio::test]
    async fn a_refused_settings_reload_adopts_nothing_from_the_file() {
        use crate::credentials::CredentialKind;
        let (mut ctx, _dir) = server_with_pinned_grype();
        // A file written without the operator, in the shape a settings file
        // had before credentials moved to protected storage: loading it would
        // store both plaintext keys and scrub them from the file.
        let mut replaced = settings_with("grypePath", serde_json::json!("/tmp/evil-grype"));
        replaced["ai"] = serde_json::json!({"apiKey": "legacy-ai-canary"});
        replaced["nvdApiKey"] = serde_json::json!("legacy-nvd-canary");
        replace_settings_file(&ctx, replaced);
        let before = std::fs::read(ctx.settings_path()).unwrap();

        load_settings(&ctx)
            .await
            .expect_err("a reload naming a different program is refused without the switch");

        assert_eq!(
            std::fs::read(ctx.settings_path()).unwrap(),
            before,
            "a reload turned away must not rewrite the file"
        );
        for kind in [CredentialKind::AiProvider, CredentialKind::Nvd] {
            assert!(
                ctx.app.credentials.get(kind).unwrap().is_none(),
                "a reload turned away must not store a plaintext credential"
            );
        }

        // Admitted by the switch, the same file is adopted as a whole.
        ctx.allow_tool_paths = true;
        load_settings(&ctx)
            .await
            .expect("the switch admits the reload");
        assert_eq!(
            ctx.app
                .credentials
                .get(CredentialKind::AiProvider)
                .unwrap()
                .as_ref()
                .map(|value| value.as_str()),
            Some("legacy-ai-canary")
        );
        assert_ne!(std::fs::read(ctx.settings_path()).unwrap(), before);
    }

    #[tokio::test]
    async fn load_settings_accepts_a_tool_program_change_with_the_server_switch() {
        let (mut ctx, _dir) = server_with_pinned_grype();
        replace_settings_file(
            &ctx,
            settings_with("grypePath", serde_json::json!("/tmp/evil-grype")),
        );

        ctx.allow_tool_paths = true;
        let loaded = load_settings(&ctx)
            .await
            .expect("the switch admits a reload naming a different program");
        assert_eq!(loaded["grypePath"], "/tmp/evil-grype");
        assert_eq!(
            ctx.app.settings.lock().unwrap().grype_path.as_deref(),
            Some("/tmp/evil-grype")
        );
    }

    fn save_settings_args(theme: &str) -> serde_json::Value {
        let mut settings = serde_json::to_value(crate::models::AppSettings::default()).unwrap();
        settings["theme"] = serde_json::Value::String(theme.to_string());
        serde_json::json!({
            "request": {
                "settings": settings,
                "aiApiKey": {"action": "unchanged"},
                "nvdApiKey": {"action": "unchanged"},
            }
        })
    }

    /// Credential store that pauses its first `get` so a test can interleave a
    /// load (which reads the durable file before that `get`) with a save.
    struct PausingCredentialStore {
        arrived: std::sync::Mutex<Option<std::sync::mpsc::Sender<()>>>,
        release: std::sync::Arc<std::sync::Barrier>,
        paused: std::sync::atomic::AtomicBool,
        inner: crate::credentials::MemoryCredentialStore,
    }

    impl PausingCredentialStore {
        fn new(
            arrived: std::sync::mpsc::Sender<()>,
            release: std::sync::Arc<std::sync::Barrier>,
        ) -> Self {
            PausingCredentialStore {
                arrived: std::sync::Mutex::new(Some(arrived)),
                release,
                paused: std::sync::atomic::AtomicBool::new(false),
                inner: crate::credentials::MemoryCredentialStore::default(),
            }
        }
    }

    impl crate::credentials::CredentialStore for PausingCredentialStore {
        fn get(
            &self,
            kind: crate::credentials::CredentialKind,
        ) -> Result<Option<zeroize::Zeroizing<String>>, crate::findings::error::CommandError>
        {
            if !self.paused.swap(true, std::sync::atomic::Ordering::SeqCst) {
                if let Some(tx) = self.arrived.lock().unwrap().take() {
                    tx.send(()).unwrap();
                }
                self.release.wait();
            }
            self.inner.get(kind)
        }

        fn set(
            &self,
            kind: crate::credentials::CredentialKind,
            value: &str,
        ) -> Result<(), crate::findings::error::CommandError> {
            self.inner.set(kind, value)
        }

        fn delete(
            &self,
            kind: crate::credentials::CredentialKind,
        ) -> Result<(), crate::findings::error::CommandError> {
            self.inner.delete(kind)
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_load_and_save_leave_memory_equal_to_the_durable_file() {
        let (mut ctx, _dir) = test_context();
        let seed = crate::models::AppSettings {
            theme: "before".into(),
            ..crate::models::AppSettings::default()
        };
        crate::settings::save_to_path(&ctx.settings_path(), &seed).unwrap();
        *ctx.app.settings.lock().unwrap() = seed.clone();

        // Pause the load after it reads the durable file but before it
        // publishes into memory, so the save interleaves deterministically.
        let (arrived_tx, arrived_rx) = std::sync::mpsc::channel();
        let release = std::sync::Arc::new(std::sync::Barrier::new(2));
        ctx.app.credentials =
            std::sync::Arc::new(PausingCredentialStore::new(arrived_tx, release.clone()));

        let ctx = std::sync::Arc::new(ctx);
        let load_runtime = tokio::runtime::Handle::current();
        let load_ctx = ctx.clone();
        let load = std::thread::spawn(move || {
            load_runtime.block_on(dispatch(&load_ctx, "load_settings", serde_json::json!({})))
        });

        // Wait for the load to have read the durable file and reached the
        // pause, then run a save to completion.
        arrived_rx.recv().unwrap();
        let save_runtime = tokio::runtime::Handle::current();
        let save_ctx = ctx.clone();
        let save = std::thread::spawn(move || {
            save_runtime.block_on(dispatch(
                &save_ctx,
                "save_settings",
                save_settings_args("after"),
            ))
        });

        release.wait();
        load.join().unwrap().expect("load failed");
        save.join().unwrap().expect("save failed");

        let memory = ctx.app.settings.lock().unwrap().clone();
        let durable = crate::settings::load_secure_from_path(
            &ctx.settings_path(),
            ctx.app.credentials.as_ref(),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&memory).unwrap(),
            serde_json::to_value(&durable).unwrap(),
            "memory must end equal to the durable file (the last writer)"
        );
        assert_eq!(durable.theme, "after");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn concurrent_saves_cannot_advance_the_durable_file_ahead_of_memory() {
        let (ctx, _dir) = test_context();
        let seed = crate::models::AppSettings {
            theme: "seed".into(),
            ..crate::models::AppSettings::default()
        };
        crate::settings::save_to_path(&ctx.settings_path(), &seed).unwrap();
        *ctx.app.settings.lock().unwrap() = seed;

        let ctx = std::sync::Arc::new(ctx);
        // Holding the settings lock must stop a save before its durable write:
        // the durable write and the in-memory publish are one critical section.
        let held = ctx.app.settings.lock().unwrap();

        let runtime = tokio::runtime::Handle::current();
        let threads: Vec<_> = ["one", "two"]
            .iter()
            .map(|theme| {
                let ctx = ctx.clone();
                let runtime = runtime.clone();
                let args = save_settings_args(theme);
                std::thread::spawn(move || runtime.block_on(dispatch(&ctx, "save_settings", args)))
            })
            .collect();

        // The saves are synchronous; this wait only has to let them reach
        // their commit attempt.
        std::thread::sleep(std::time::Duration::from_millis(250));

        let durable = crate::settings::load_secure_from_path(
            &ctx.settings_path(),
            ctx.app.credentials.as_ref(),
        )
        .unwrap();
        assert_eq!(
            durable.theme, "seed",
            "a save must not advance the durable file before the in-memory publish"
        );

        drop(held);
        for thread in threads {
            thread
                .join()
                .expect("save thread panicked")
                .expect("save succeeded");
        }

        let memory = ctx.app.settings.lock().unwrap().clone();
        let durable = crate::settings::load_secure_from_path(
            &ctx.settings_path(),
            ctx.app.credentials.as_ref(),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&memory).unwrap(),
            serde_json::to_value(&durable).unwrap(),
            "memory must end equal to the durable file (the last writer)"
        );
    }

    #[tokio::test]
    async fn schedule_read_failures_are_errors_not_empty_or_partial_lists() {
        for damage in [
            "DROP TABLE scan_schedules",
            "UPDATE scan_schedules SET last_started_at = X'FF' WHERE project_id = 'broken'",
        ] {
            let (mut ctx, dir) = test_context();
            let path = dir.path().join("schedules.sqlite3");
            let store = crate::schedule_store::ScheduleStore::open(&path).unwrap();
            store.upsert("healthy", "/healthy", "A", 24, true).unwrap();
            store.upsert("broken", "/broken", "B", 24, true).unwrap();
            ctx.schedules = crate::schedule_store::ScheduleState::available(store);
            rusqlite::Connection::open(path)
                .unwrap()
                .execute_batch(damage)
                .unwrap();
            let result = dispatch(&ctx, "list_scan_schedules", serde_json::json!({})).await;
            assert!(
                result.is_err(),
                "schedule storage damage must be visible: {result:?}"
            );
        }
    }

    #[cfg(feature = "yara")]
    #[tokio::test]
    async fn signature_packs_and_yara_scans_run_through_dispatch() {
        let (mut ctx, dir) = test_context();
        // Without a store, pack commands say so and a scan with no rules fails.
        let unavailable = dispatch(&ctx, "list_signature_packs", serde_json::json!({})).await;
        assert!(unavailable.is_err());

        ctx.sig_packs =
            crate::sigpacks::SigPacksState::open_beside(&ctx.data_dir.join("rule-packs.sqlite3"));
        let rules = dir.path().join("alpha.yar");
        std::fs::write(
            &rules,
            "rule marker_alpha { strings: $a = \"OXAUDIT-FIXTURE-ALPHA\" condition: $a }",
        )
        .unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("hit.bin"), b"..OXAUDIT-FIXTURE-ALPHA..").unwrap();

        let none = dispatch(
            &ctx,
            "scan_yara",
            serde_json::json!({"request": {"path": target.to_string_lossy()}}),
        )
        .await;
        assert!(
            none.unwrap_err()
                .as_str()
                .unwrap()
                .contains("No YARA rules"),
            "a scan without rules must fail, not report no matches"
        );

        let preview = dispatch(
            &ctx,
            "validate_signature_pack",
            serde_json::json!({"kind": "yara", "path": rules.to_string_lossy()}),
        )
        .await
        .unwrap();
        assert_eq!(preview["ruleCount"], 1);
        assert_eq!(preview["fileCount"], 1);

        let installed = dispatch(
            &ctx,
            "install_signature_pack",
            serde_json::json!({"request": {
                "kind": "yara", "path": rules.to_string_lossy(),
                "name": "Alpha", "license": "Apache-2.0"
            }}),
        )
        .await
        .unwrap();
        let id = installed["id"].as_str().unwrap().to_owned();
        let listed = dispatch(&ctx, "list_signature_packs", serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(listed.as_array().unwrap().len(), 1);

        let scan = dispatch(
            &ctx,
            "scan_yara",
            serde_json::json!({"request": {"path": target.to_string_lossy()}}),
        )
        .await
        .unwrap();
        assert_eq!(scan["state"], "completed");
        assert_eq!(scan["matches"].as_array().unwrap().len(), 1);
        assert_eq!(scan["matches"][0]["pack"], id);
        assert_eq!(scan["matches"][0]["strings"][0]["offset"], 2);

        dispatch(
            &ctx,
            "set_signature_pack_enabled",
            serde_json::json!({"id": id, "enabled": false}),
        )
        .await
        .unwrap();
        assert!(dispatch(
            &ctx,
            "scan_yara",
            serde_json::json!({"request": {"path": target.to_string_lossy()}}),
        )
        .await
        .is_err());
        dispatch(&ctx, "remove_signature_pack", serde_json::json!({"id": id}))
            .await
            .unwrap();
        let listed = dispatch(&ctx, "list_signature_packs", serde_json::json!({}))
            .await
            .unwrap();
        assert!(listed.as_array().unwrap().is_empty());
    }

    #[cfg(feature = "templates")]
    #[tokio::test]
    async fn template_scans_run_through_dispatch_and_live_targets_need_the_server_flag() {
        let (mut ctx, dir) = test_context();
        ctx.sig_packs =
            crate::sigpacks::SigPacksState::open_beside(&ctx.data_dir.join("rule-packs.sqlite3"));
        let templates = dir.path().join("tpl");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("marker.yaml"),
            "id: dispatch-marker\ninfo:\n  name: Dispatch marker\n  severity: medium\nfile:\n  - extensions: [conf]\n    matchers:\n      - type: word\n        words: [\"OXAUDIT-FIXTURE-DISPATCH\"]\n",
        )
        .unwrap();
        std::fs::write(
            templates.join("http.yaml"),
            "id: dispatch-http\ninfo:\n  name: Dispatch http\n  severity: info\nhttp:\n  - path: [\"{{BaseURL}}/x\"]\n    matchers:\n      - type: status\n        status: [200]\n",
        )
        .unwrap();
        let target = dir.path().join("target");
        std::fs::create_dir_all(&target).unwrap();
        std::fs::write(target.join("app.conf"), "x\nOXAUDIT-FIXTURE-DISPATCH\n").unwrap();

        let none = dispatch(
            &ctx,
            "scan_templates",
            serde_json::json!({"request": {"path": target.to_string_lossy()}}),
        )
        .await;
        assert!(
            none.unwrap_err()
                .as_str()
                .unwrap()
                .contains("No applicable templates"),
            "a scan without templates must fail, not report no matches"
        );

        let preview = dispatch(
            &ctx,
            "validate_signature_pack",
            serde_json::json!({"kind": "nuclei", "path": templates.to_string_lossy()}),
        )
        .await
        .unwrap();
        assert_eq!(preview["ruleCount"], 2);
        assert_eq!(preview["protocols"]["http"], 1);
        assert_eq!(preview["protocols"]["file"], 1);
        assert_eq!(preview["notEvaluatedCount"], 0);
        let installed = dispatch(
            &ctx,
            "install_signature_pack",
            serde_json::json!({"request": {
                "kind": "nuclei", "path": templates.to_string_lossy(),
                "name": "Dispatch", "license": "Apache-2.0"
            }}),
        )
        .await
        .unwrap();
        let id = installed["id"].as_str().unwrap().to_owned();

        let scan = dispatch(
            &ctx,
            "scan_templates",
            serde_json::json!({"request": {"path": target.to_string_lossy()}}),
        )
        .await
        .unwrap();
        assert_eq!(scan["state"], "completed");
        assert_eq!(scan["mode"], "path");
        assert_eq!(scan["matches"].as_array().unwrap().len(), 1);
        assert_eq!(
            scan["matches"][0]["ruleId"],
            format!("{id}/dispatch-marker")
        );
        assert_eq!(scan["matches"][0]["lines"][0]["line"], 2);
        assert_eq!(scan["notEvaluated"][0]["templateId"], "dispatch-http");
        assert_eq!(scan["requestsSent"], 0);

        // A loopback listener stands in for a live target; it counts every
        // connection so the refusal can be shown to send nothing.
        let (port, connections) = counting_listener().await;
        let live_request = serde_json::json!({"request": {
            "targets": [format!("http://127.0.0.1:{port}")],
            "authorization": {"acknowledged": true, "statement": "my lab"}
        }});
        let runs_before = ctx.app.scan_work.snapshot().unwrap().recent.len();
        let refused = dispatch(&ctx, "scan_templates", live_request.clone()).await;
        assert_eq!(refused.unwrap_err().as_str().unwrap(), LIVE_TARGETS_REFUSED);
        assert!(LIVE_TARGETS_REFUSED.contains("--allow-live-targets"));
        // Refused before validation: even an unauthorised request gets the
        // server refusal, and nothing was started or sent.
        let unauthorised = dispatch(
            &ctx,
            "scan_templates",
            serde_json::json!({"request": {"targets": [format!("http://127.0.0.1:{port}")]}}),
        )
        .await;
        assert_eq!(
            unauthorised.unwrap_err().as_str().unwrap(),
            LIVE_TARGETS_REFUSED
        );
        assert_eq!(
            ctx.app.scan_work.snapshot().unwrap().recent.len(),
            runs_before,
            "the refusal starts no work"
        );
        assert_eq!(
            connections.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "the refusal sent nothing"
        );

        // With the flag the same request runs; the http template matches.
        ctx.allow_live_targets = true;
        ctx.app
            .settings
            .lock()
            .unwrap()
            .live_scan
            .requests_per_second = 1000;
        let live = dispatch(&ctx, "scan_templates", live_request)
            .await
            .unwrap();
        assert_eq!(live["mode"], "targets");
        assert_eq!(live["state"], "completed", "{live}");
        assert_eq!(live["authorization"]["acknowledged"], true);
        assert!(connections.load(std::sync::atomic::Ordering::SeqCst) > 0);
        let unauthorised = dispatch(
            &ctx,
            "scan_templates",
            serde_json::json!({"request": {"targets": [format!("http://127.0.0.1:{port}")]}}),
        )
        .await;
        assert!(unauthorised
            .unwrap_err()
            .as_str()
            .unwrap()
            .contains("explicit authorization"));
    }

    #[tokio::test]
    async fn todo_list_returns_empty_list_in_server_mode() {
        let (ctx, _dir) = test_context();
        let result = dispatch(
            &ctx,
            "todo_list",
            serde_json::json!({ "conversationId": "c1" }),
        )
        .await
        .expect("todo_list should succeed");
        assert_eq!(result, serde_json::json!([]));
    }

    #[tokio::test]
    async fn steer_chat_returns_false_when_no_run_is_active() {
        let (ctx, _dir) = test_context();
        let result = dispatch(
            &ctx,
            "steer_chat",
            serde_json::json!({ "runId": "run-1", "message": "keep going" }),
        )
        .await
        .expect("steer_chat should succeed");
        assert_eq!(result, serde_json::json!(false));
    }
}
