//! Decide, from a full OSV record, whether an installed version is affected.
//!
//! This is the matching OSV's server performs for online queries, restated
//! locally so an advisory database can answer without the network. The
//! evaluation follows the OSV schema's documented semantics: ranges are unions
//! of `introduced`/`fixed`/`last_affected` intervals walked in sorted version
//! order and capped by any `limit`, records marked `withdrawn` never match,
//! explicit `versions` lists add exact matches, and `GIT` ranges —
//! which name commits, not releases — are skipped, so a GIT-only advisory
//! matches only through its explicit versions.
//!
//! Two behaviours are deliberate and must not change silently:
//!
//! - **Undetermined keeps the advisory.** When a comparator refuses to order
//!   the installed version against an event boundary, the decision is made in
//!   the reporting direction — the same trade the dataflow analysis makes —
//!   and the refusal is counted so a run can say how often it happened.
//! - **Evidence is parsed by the shared OSV path.** Records that match go
//!   through `parse_vulns` unchanged, so a finding from the database and a
//!   finding from the network carry the same shape and the same evidence.

use serde_json::Value;
use std::cmp::Ordering;

use super::versioning;
use crate::deps::osv;
use crate::models::Dependency;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Affected,
    NotAffected,
    /// A boundary the local comparator refused to order. Callers treat this
    /// as affected and count it.
    Undetermined,
}

#[derive(Debug, Default)]
pub struct MatchNotes {
    /// Advisory comparisons decided conservatively because a comparator
    /// refused to order the versions.
    pub undetermined: usize,
    pub undetermined_examples: Vec<String>,
    /// Ranges skipped because they name commits instead of releases.
    pub git_ranges_skipped: usize,
    /// Records ignored because OSV marks them withdrawn.
    pub withdrawn_skipped: usize,
}

impl MatchNotes {
    fn note_undetermined(&mut self, ecosystem: &str, id: &str) {
        self.undetermined += 1;
        if self.undetermined_examples.len() < 5 {
            self.undetermined_examples.push(format!("{ecosystem}/{id}"));
        }
    }

    /// Render the notes as user-facing warnings; empty when nothing needs
    /// saying.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if self.undetermined > 0 {
            let examples = self.undetermined_examples.join(", ");
            warnings.push(format!(
                "{} advisory match(es) could not be decided locally because a version comparison was undetermined; they are kept as findings (e.g. {examples})",
                self.undetermined
            ));
        }
        if self.withdrawn_skipped > 0 {
            warnings.push(format!(
                "{} withdrawn advisory record(s) were ignored",
                self.withdrawn_skipped
            ));
        }
        if self.git_ranges_skipped > 0 {
            warnings.push(format!(
                "{} GIT range(s) were skipped; those advisories match only through explicit affected versions",
                self.git_ranges_skipped
            ));
        }
        warnings
    }
}

fn cmp(family: versioning::VersionFamily, version: &str, boundary: &str) -> Option<Ordering> {
    versioning::compare(family, version, boundary)
}

fn event_boundary<'a>(event: &'a Value, key: &str) -> Option<&'a str> {
    event.get(key).and_then(Value::as_str)
}

fn range_affects(events: &[Value], family: versioning::VersionFamily, version: &str) -> Verdict {
    // Follows the same sorted evaluation as `affectedBy` in
    // src/features/dependencies/decisions.ts (which additionally refuses a
    // few malformed range shapes outright): OSV evaluates a range over its
    // events *sorted* by version (the schema only
    // recommends that dumps store them sorted), with `limit` as a separate
    // upper gate rather than a transition.
    let mut transitions: Vec<(&str, &str)> = Vec::new();
    let mut limits: Vec<&str> = Vec::new();
    for event in events {
        if let Some(limit) = event_boundary(event, "limit") {
            limits.push(limit);
        }
        for kind in ["introduced", "fixed", "last_affected"] {
            if let Some(boundary) = event_boundary(event, kind) {
                transitions.push((kind, boundary));
            }
        }
    }
    let is_zero = |(kind, boundary): &(&str, &str)| *kind == "introduced" && *boundary == "0";
    // Every pairwise order is decided before sorting: a boundary the
    // comparator refuses makes the range undetermined, and the sort itself
    // only ever reads settled answers. The standard sort may panic on a
    // comparator that is not a total order, so this one is a plain insertion
    // sort over the table (ranges hold a handful of events).
    let count = transitions.len();
    let mut order = vec![Ordering::Equal; count * count];
    for i in 0..count {
        for j in 0..count {
            order[i * count + j] = match (is_zero(&transitions[i]), is_zero(&transitions[j])) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => match cmp(family, transitions[i].1, transitions[j].1) {
                    Some(ordering) => ordering,
                    None => return Verdict::Undetermined,
                },
            };
        }
    }
    let mut sorted: Vec<usize> = Vec::with_capacity(count);
    for index in 0..count {
        let at = sorted
            .iter()
            .position(|&placed| order[index * count + placed] == Ordering::Less)
            .unwrap_or(sorted.len());
        sorted.insert(at, index);
    }
    // Two transitions at the same version are ambiguous EXCEPT an inclusive
    // single-version range (`introduced` + `last_affected` at the same version),
    // which unambiguously means that single version is affected: `introduced`
    // takes effect at `version == X` and `last_affected` ends affectation for
    // `version > X`.
    for i in 0..sorted.len().saturating_sub(1) {
        let a = sorted[i];
        let b = sorted[i + 1];
        if order[a * count + b] == Ordering::Equal {
            match (transitions[a].0, transitions[b].0) {
                ("introduced", "last_affected") => {}
                ("last_affected", "introduced") => sorted.swap(i, i + 1),
                _ => return Verdict::Undetermined,
            }
        }
    }
    // Three or more transitions at the exact same version remain ambiguous.
    if sorted.windows(3).any(|triple| {
        order[triple[0] * count + triple[1]] == Ordering::Equal
            && order[triple[1] * count + triple[2]] == Ordering::Equal
    }) {
        return Verdict::Undetermined;
    }
    let transitions: Vec<(&str, &str)> =
        sorted.into_iter().map(|index| transitions[index]).collect();

    let mut affected = false;
    for transition in &transitions {
        let order = if is_zero(transition) {
            Ordering::Greater
        } else {
            match cmp(family, version, transition.1) {
                Some(order) => order,
                None => return Verdict::Undetermined,
            }
        };
        match transition.0 {
            "introduced" if order != Ordering::Less => affected = true,
            "fixed" if order != Ordering::Less => affected = false,
            "last_affected" if order == Ordering::Greater => affected = false,
            _ => {}
        }
    }
    if !affected {
        return Verdict::NotAffected;
    }
    if limits.is_empty() {
        return Verdict::Affected;
    }
    let mut below_a_limit = false;
    for limit in limits {
        if limit == "*" {
            below_a_limit = true;
            continue;
        }
        match cmp(family, version, limit) {
            Some(Ordering::Less) => below_a_limit = true,
            Some(_) => {}
            None => return Verdict::Undetermined,
        }
    }
    if below_a_limit {
        Verdict::Affected
    } else {
        Verdict::NotAffected
    }
}

/// Whether one full OSV record affects `ecosystem`/`name` at `version`.
/// `notes` accumulates the refusals and skips that shaped the decision.
pub fn record_affects(
    record: &Value,
    ecosystem: &str,
    name: &str,
    version: &str,
    notes: &mut MatchNotes,
) -> Verdict {
    if record
        .get("withdrawn")
        .and_then(Value::as_str)
        .is_some_and(|stamp| !stamp.trim().is_empty())
    {
        notes.withdrawn_skipped += 1;
        return Verdict::NotAffected;
    }
    let mut any_undetermined = false;
    let normalized = versioning::normalize_package(ecosystem, name);
    for affected in record
        .get("affected")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let entry_ecosystem = affected
            .pointer("/package/ecosystem")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let entry_name = affected
            .pointer("/package/name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if !versioning::ecosystem_within(ecosystem, entry_ecosystem)
            || versioning::normalize_package(ecosystem, entry_name) != normalized
        {
            continue;
        }
        if let Some(versions) = affected.get("versions").and_then(Value::as_array) {
            let version_family = versioning::family_for("ECOSYSTEM", ecosystem)
                .or_else(|| versioning::family_for("SEMVER", ecosystem));
            if versions.iter().any(|listed| {
                listed.as_str().is_some_and(|listed_str| {
                    listed_str == version
                        || version_family.is_some_and(|family| {
                            versioning::compare(family, listed_str, version)
                                == Some(std::cmp::Ordering::Equal)
                        })
                })
            }) {
                return Verdict::Affected;
            }
        }
        for range in affected
            .get("ranges")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let range_type = range.get("type").and_then(Value::as_str).unwrap_or("");
            if range_type == "GIT" {
                notes.git_ranges_skipped += 1;
                continue;
            }
            let events = range
                .get("events")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            match versioning::family_for(range_type, ecosystem) {
                Some(family) => match range_affects(&events, family, version) {
                    Verdict::Affected => return Verdict::Affected,
                    Verdict::NotAffected => {}
                    Verdict::Undetermined => any_undetermined = true,
                },
                None => any_undetermined = true,
            }
        }
    }
    if any_undetermined {
        let id = record.get("id").and_then(Value::as_str).unwrap_or("?");
        notes.note_undetermined(ecosystem, id);
        Verdict::Undetermined
    } else {
        Verdict::NotAffected
    }
}

pub struct LocalQueryOutcome {
    pub results: crate::deps::service::AdvisoryResults,
    pub notes: MatchNotes,
}

/// Answer every queryable dependency from the local database.
///
/// Fails with an incomplete-coverage error when the database was not built
/// for one of the queried ecosystems — a package an advisory source cannot be
/// asked about must never be reported as clean.
pub fn query_local(
    db: &super::store::AdvisoryDb,
    deps: &[Dependency],
) -> Result<LocalQueryOutcome, String> {
    let queryable: Vec<&Dependency> = osv::queryable_dependencies(deps).collect();
    let mut missing: Vec<String> = Vec::new();
    let available = db.ecosystems()?;
    for dep in &queryable {
        if !available
            .iter()
            .any(|e| versioning::ecosystem_within(e, &dep.ecosystem))
            && !missing.contains(&dep.ecosystem)
        {
            missing.push(dep.ecosystem.clone());
        }
    }
    if !missing.is_empty() {
        return Err(format!(
            "incomplete advisory coverage: the advisory database does not include the ecosystem(s) {}; update it with: oxaudit-cli advisory-db update --ecosystem {}",
            missing.join(", "),
            missing.join(" --ecosystem ")
        ));
    }

    let mut notes = MatchNotes::default();
    let mut results = std::collections::HashMap::new();
    for dep in &queryable {
        let stored_rows = db.records_for(&dep.ecosystem, &dep.name)?;
        let mut matches = Vec::new();
        let mut matched_ids = std::collections::HashSet::new();
        // The records of the advisory being decided, each once. Rows come
        // ordered by advisory and then release, and a dump writes one record
        // under each release it names, so an older dump's copy can sit beside
        // a newer one's with another release's row between them.
        let mut decided_id = "";
        let mut decided_records = std::collections::HashSet::new();
        for stored in &stored_rows {
            if decided_id != stored.id {
                decided_id = &stored.id;
                decided_records.clear();
            }
            if !decided_records.insert(&stored.record) {
                continue;
            }
            if let Verdict::Affected | Verdict::Undetermined = record_affects(
                &stored.record,
                &dep.ecosystem,
                &stored.package,
                &dep.version,
                &mut notes,
            ) {
                // The rows of one advisory can disagree, so every one is
                // decided; a match on any of them reports the advisory, once.
                if matched_ids.insert(stored.id.as_str()) {
                    matches.push(stored.record.clone());
                }
            }
        }
        if matches.is_empty() {
            continue;
        }
        // Parse with the name the record itself carries so affected-evidence
        // filtering sees the upstream spelling, then present the finding
        // under the lockfile's spelling so baselines compare like online runs.
        let stored_name = stored_rows
            .first()
            .map(|row| row.package.clone())
            .unwrap_or_else(|| dep.name.clone());
        let mut vulns = osv::parse_vulns(matches, &dep.ecosystem, &stored_name, &dep.version);
        for vuln in &mut vulns {
            vuln.package_name = dep.name.clone();
        }
        results.insert(osv::dependency_query_key(dep), vulns);
    }
    Ok(LocalQueryOutcome { results, notes })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(json: Value) -> Value {
        json
    }

    fn affects(json: Value, ecosystem: &str, name: &str, version: &str) -> Verdict {
        let mut notes = MatchNotes::default();
        let verdict = record_affects(&record(json), ecosystem, name, version, &mut notes);
        // The refusals and skips that shaped a verdict are part of the
        // contract, so hold the accounting honest alongside every decision.
        if matches!(verdict, Verdict::Undetermined) {
            assert!(notes.undetermined >= 1, "undetermined without a note");
        }
        if notes.git_ranges_skipped > 0 {
            assert!(!notes.warnings().is_empty());
        }
        verdict
    }

    fn npm_range(events: &[(&str, &str)]) -> Value {
        let events: Vec<Value> = events
            .iter()
            .map(|(kind, version)| serde_json::json!({ *kind: version }))
            .collect();
        serde_json::json!({
            "id": "GHSA-test",
            "affected": [{
                "package": { "ecosystem": "npm", "name": "lodash" },
                "ranges": [{ "type": "SEMVER", "events": events }]
            }]
        })
    }

    #[test]
    fn introduced_fixed_intervals_union() {
        let advisory = npm_range(&[
            ("introduced", "0"),
            ("fixed", "1.0.1"),
            ("introduced", "2.0.0"),
            ("fixed", "2.0.5"),
        ]);
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "1.0.0"),
            Verdict::Affected
        );
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "1.0.1"),
            Verdict::NotAffected
        );
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "1.5.0"),
            Verdict::NotAffected
        );
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "2.0.0"),
            Verdict::Affected
        );
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "2.0.5"),
            Verdict::NotAffected
        );
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "3.0.0"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn withdrawn_records_never_affect() {
        let mut advisory = npm_range(&[("introduced", "0")]);
        advisory["withdrawn"] = serde_json::json!("2024-01-01T00:00:00Z");
        let mut notes = MatchNotes::default();
        let verdict = record_affects(&advisory, "npm", "lodash", "1.0.0", &mut notes);
        assert_eq!(verdict, Verdict::NotAffected);
        assert_eq!(notes.withdrawn_skipped, 1);
        assert!(notes
            .warnings()
            .iter()
            .any(|warning| warning.contains("withdrawn")));
    }

    #[test]
    fn unsorted_events_are_sorted_before_walking() {
        let advisory = npm_range(&[
            ("introduced", "2.0.0"),
            ("fixed", "2.5.0"),
            ("introduced", "0"),
            ("fixed", "1.0.0"),
        ]);
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "2.2.0"),
            Verdict::Affected
        );
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "1.5.0"),
            Verdict::NotAffected
        );
        assert_eq!(
            affects(advisory, "npm", "lodash", "0.5.0"),
            Verdict::Affected
        );
    }

    #[test]
    fn limit_is_an_upper_gate_not_an_event() {
        // A limit listed before the introduction still caps the range.
        let advisory = npm_range(&[("limit", "2.0.0"), ("introduced", "0")]);
        assert_eq!(
            affects(advisory.clone(), "npm", "lodash", "1.0.0"),
            Verdict::Affected
        );
        assert_eq!(
            affects(advisory, "npm", "lodash", "2.0.0"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn unorderable_boundaries_are_undetermined() {
        let advisory = npm_range(&[
            ("introduced", "0"),
            ("fixed", "not-a-version"),
            ("introduced", "3.0.0"),
        ]);
        assert_eq!(
            affects(advisory, "npm", "lodash", "1.0.0"),
            Verdict::Undetermined
        );
    }

    #[test]
    fn an_unorderable_boundary_among_many_events_is_undetermined_not_a_panic() {
        // Twenty-one events reach the standard library's non-insertion sort,
        // which may panic on a comparator that is not a total order.
        let boundaries = [
            "9.0.0",
            "2.0.0",
            "10.0.0",
            "7.0.0",
            "20.0.0",
            "15.0.0",
            "16.0.0",
            "14.0.0",
            "3.0.0",
            "13.0.0",
            "not-a-version",
            "11.0.0",
            "19.0.0",
            "1.0.0",
            "5.0.0",
            "4.0.0",
            "17.0.0",
            "6.0.0",
            "21.0.0",
            "12.0.0",
            "18.0.0",
        ];
        let events: Vec<(&str, &str)> = boundaries
            .iter()
            .enumerate()
            .map(|(index, boundary)| {
                (
                    if index % 2 == 0 {
                        "introduced"
                    } else {
                        "fixed"
                    },
                    *boundary,
                )
            })
            .collect();
        assert_eq!(
            affects(npm_range(&events), "npm", "lodash", "8.5.0"),
            Verdict::Undetermined
        );
    }

    #[test]
    fn simultaneous_transitions_are_undetermined() {
        let advisory = npm_range(&[("introduced", "1.0.0"), ("fixed", "1.0.0")]);
        assert_eq!(
            affects(advisory, "npm", "lodash", "1.0.0"),
            Verdict::Undetermined
        );
    }

    #[test]
    fn last_affected_is_inclusive_and_limit_is_exclusive() {
        let last = npm_range(&[("introduced", "0"), ("last_affected", "1.2.9")]);
        assert_eq!(
            affects(last.clone(), "npm", "lodash", "1.2.9"),
            Verdict::Affected
        );
        assert_eq!(
            affects(last, "npm", "lodash", "1.3.0"),
            Verdict::NotAffected
        );

        let limited = npm_range(&[("introduced", "0"), ("limit", "2.0.0")]);
        assert_eq!(
            affects(limited.clone(), "npm", "lodash", "1.9.9"),
            Verdict::Affected
        );
        assert_eq!(
            affects(limited, "npm", "lodash", "2.0.0"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn explicit_versions_match_exactly() {
        let advisory = serde_json::json!({
            "id": "CVE-2020-1",
            "affected": [{
                "package": { "ecosystem": "Maven", "name": "org.example:lib" },
                "versions": ["1.0.0", "1.0.1"],
                "ranges": [{ "type": "GIT", "events": [{"introduced": "0"}] }]
            }]
        });
        assert_eq!(
            affects(advisory.clone(), "Maven", "org.example:lib", "1.0.1"),
            Verdict::Affected
        );
        // GIT ranges are skipped, so a version outside the explicit list is
        // not affected even though the GIT range says "everything".
        assert_eq!(
            affects(advisory.clone(), "Maven", "org.example:lib", "1.0.2"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn affected_entries_for_other_packages_are_ignored() {
        let advisory = serde_json::json!({
            "id": "GHSA-two",
            "affected": [
                { "package": { "ecosystem": "npm", "name": "other" },
                  "ranges": [{ "type": "SEMVER", "events": [{"introduced": "0"}] }] },
                { "package": { "ecosystem": "PyPI", "name": "lodash" },
                  "ranges": [{ "type": "ECOSYSTEM", "events": [{"introduced": "0"}] }] }
            ]
        });
        assert_eq!(
            affects(advisory, "npm", "lodash", "1.0.0"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn pypi_names_normalize_and_pep440_ranges_evaluate() {
        let advisory = serde_json::json!({
            "id": "PYSEC-1",
            "affected": [{
                "package": { "ecosystem": "PyPI", "name": "django" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [
                    {"introduced": "1.11.0"}, {"fixed": "1.11.18"}
                ]}]
            }]
        });
        assert_eq!(
            affects(advisory.clone(), "PyPI", "Django", "1.11.15"),
            Verdict::Affected
        );
        assert_eq!(
            affects(advisory, "PyPI", "Django", "1.11.18"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn a_comparator_refusal_is_undetermined_not_clean() {
        let advisory = npm_range(&[("introduced", "not-a-version")]);
        let mut notes = MatchNotes::default();
        let verdict = record_affects(&advisory, "npm", "lodash", "1.0.0", &mut notes);
        assert_eq!(verdict, Verdict::Undetermined);
        assert_eq!(notes.undetermined, 1);
        assert_eq!(notes.undetermined_examples, vec!["npm/GHSA-test"]);
        assert!(!notes.warnings().is_empty());
    }

    #[test]
    fn an_unknown_ecosystem_family_is_undetermined() {
        let advisory = serde_json::json!({
            "id": "OSV-1",
            "affected": [{
                "package": { "ecosystem": "Linux", "name": "Kernel" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{"introduced": "0"}] }]
            }]
        });
        assert_eq!(
            affects(advisory, "Linux", "Kernel", "1.0.0"),
            Verdict::Undetermined
        );
    }

    fn ecosystem_range(ecosystem: &str, name: &str, events: Value) -> Value {
        serde_json::json!({
            "id": "OSV-eco",
            "affected": [{
                "package": { "ecosystem": ecosystem, "name": name },
                "ranges": [{ "type": "ECOSYSTEM", "events": events }]
            }]
        })
    }

    #[test]
    fn hex_and_pub_ranges_evaluate_instead_of_matching_everything() {
        for (ecosystem, name) in [("Hex", "plug"), ("Pub", "http")] {
            let advisory = ecosystem_range(
                ecosystem,
                name,
                serde_json::json!([{"introduced": "1.0.0"}, {"fixed": "1.3.5"}]),
            );
            for (version, expected) in [
                ("0.9.0", Verdict::NotAffected),
                ("1.0.0", Verdict::Affected),
                ("1.3.5-rc.1", Verdict::Affected),
                ("1.3.4", Verdict::Affected),
                ("1.3.5", Verdict::NotAffected),
                ("2.0.0", Verdict::NotAffected),
            ] {
                assert_eq!(
                    affects(advisory.clone(), ecosystem, name, version),
                    expected,
                    "{ecosystem} {version}"
                );
            }
        }
    }

    #[test]
    fn apk_distributions_without_a_release_evaluate_ranges() {
        for ecosystem in ["Wolfi", "Chainguard"] {
            let advisory = ecosystem_range(
                ecosystem,
                "zlib",
                serde_json::json!([{"introduced": "0"}, {"fixed": "1.3.1-r0"}]),
            );
            assert_eq!(
                affects(advisory.clone(), ecosystem, "zlib", "1.3-r4"),
                Verdict::Affected,
                "{ecosystem}"
            );
            assert_eq!(
                affects(advisory, ecosystem, "zlib", "1.3.1-r0"),
                Verdict::NotAffected,
                "{ecosystem}"
            );
        }
    }

    #[test]
    fn apk_pre_releases_sit_below_the_release_that_fixes_them() {
        // apk orders `_rc1` below the release, so a release candidate of the
        // fixed version is still affected; `_p`/`_git` snapshots sort above.
        let advisory = ecosystem_range(
            "Alpine:v3.20",
            "busybox",
            serde_json::json!([{"introduced": "0"}, {"fixed": "2.40.1-r0"}]),
        );
        for (version, expected) in [
            ("2.40.0-r9", Verdict::Affected),
            ("2.40.1_rc1-r0", Verdict::Affected),
            ("2.40.1-r0", Verdict::NotAffected),
            ("2.40.1_p20230101-r1", Verdict::NotAffected),
            ("2.40.1_git20231101-r0", Verdict::NotAffected),
        ] {
            assert_eq!(
                affects(advisory.clone(), "Alpine:v3.20", "busybox", version),
                expected,
                "{version}"
            );
        }
    }

    #[test]
    fn rpm_distributions_evaluate_epoch_version_release_ranges() {
        // Rocky Linux and Red Hat fixes carry an explicit `0:` epoch;
        // AlmaLinux, SUSE and Mageia fixes carry none.
        for (ecosystem, fixed) in [
            ("Rocky Linux:9", "0:4.15-11.el9_8"),
            ("Red Hat:enterprise_linux:9::appstream", "0:4.15-11.el9_8"),
            ("AlmaLinux:9", "4.15-11.el9_8"),
            ("SUSE:Linux Enterprise Server 15 SP5", "4.15-11.el9_8"),
        ] {
            let advisory = ecosystem_range(
                ecosystem,
                "libreswan",
                serde_json::json!([{"introduced": "0"}, {"fixed": fixed}]),
            );
            for (version, expected) in [
                ("4.15-10.el9_8", Verdict::Affected),
                ("4.15-11.el9_7", Verdict::Affected),
                ("4.9-1.el9", Verdict::Affected),
                ("4.15-11.el9_8", Verdict::NotAffected),
                ("0:4.15-11.el9_8", Verdict::NotAffected),
                ("4.15-12.el9", Verdict::NotAffected),
                ("4.16~rc1-1.el9", Verdict::NotAffected),
                ("4.15~rc1-20.el9", Verdict::Affected),
                // A higher epoch outranks any version.
                ("1:1.0-1", Verdict::NotAffected),
                // A version without a release sorts below every release.
                ("4.15", Verdict::Affected),
                ("not a version", Verdict::Undetermined),
            ] {
                assert_eq!(
                    affects(advisory.clone(), ecosystem, "libreswan", version),
                    expected,
                    "{ecosystem} {version}"
                );
            }
        }
    }

    fn distro_db() -> crate::advisories::store::AdvisoryDb {
        let db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
        let record = serde_json::json!({
            "id": "DEBIAN-CVE-2024-0001",
            "affected": [{
                "package": { "ecosystem": "Debian:12", "name": "openssl" },
                "ranges": [{ "type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "3.0.13-1~deb12u1"}] }]
            }]
        });
        db.insert_record(
            "DEBIAN-CVE-2024-0001",
            None,
            &record,
            &[("Debian:12".into(), "openssl".into())],
        )
        .unwrap();
        // `advisory-db update --ecosystem Debian` downloads every release.
        db.finish_update(&["Debian".into()], 1, 1).unwrap();
        db
    }

    fn distro_dependency(ecosystem: &str, version: &str) -> Dependency {
        Dependency {
            occurrence: Default::default(),
            ecosystem: ecosystem.into(),
            name: "openssl".into(),
            version: version.into(),
            lockfile: "image".into(),
            license: None,
        }
    }

    #[test]
    fn a_bare_distribution_query_matches_release_qualified_records() {
        // ELF package notes name the distribution but not the release.
        let db = distro_db();
        let vulnerable = distro_dependency("Debian", "3.0.11-1~deb12u2");
        let fixed = distro_dependency("Debian", "3.0.13-1~deb12u1");
        let outcome = query_local(&db, &[vulnerable.clone(), fixed.clone()]).unwrap();
        assert_eq!(
            outcome.results[&osv::dependency_query_key(&vulnerable)].len(),
            1,
            "a release-qualified advisory must not vanish behind a bare name"
        );
        assert!(!outcome
            .results
            .contains_key(&osv::dependency_query_key(&fixed)));
    }

    fn release_record(id: &str, ecosystem: &str, fixed: &str) -> Value {
        serde_json::json!({
            "id": id,
            "affected": [{
                "package": { "ecosystem": ecosystem, "name": "openssl" },
                "ranges": [{ "type": "ECOSYSTEM",
                    "events": [{"introduced": "0"}, {"fixed": fixed}] }]
            }]
        })
    }

    #[test]
    fn a_matching_release_row_is_not_shadowed_by_a_bare_one() {
        // The two rows disagree: the bare one says fixed in 1.0, the release
        // one not until 2.0. Ordered bare first, the bare row used to be the
        // only one evaluated, and 1.5 read as fixed for Debian 12.
        let db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
        db.insert_record(
            "DEBIAN-CVE-2024-0002",
            None,
            &release_record("DEBIAN-CVE-2024-0002", "Debian", "1.0"),
            &[("Debian".into(), "openssl".into())],
        )
        .unwrap();
        db.insert_record(
            "DEBIAN-CVE-2024-0002",
            None,
            &release_record("DEBIAN-CVE-2024-0002", "Debian:12", "2.0"),
            &[("Debian:12".into(), "openssl".into())],
        )
        .unwrap();
        db.finish_update(&["Debian".into()], 1, 1).unwrap();

        let outcome = query_local(&db, &[distro_dependency("Debian", "1.5")]).unwrap();
        let vulns = outcome
            .results
            .values()
            .flat_map(|vulns| vulns.iter().map(|vuln| vuln.id.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(vulns, vec!["DEBIAN-CVE-2024-0002"]);
        assert!(query_local(&db, &[distro_dependency("Debian", "2.0")])
            .unwrap()
            .results
            .is_empty());
    }

    #[test]
    fn an_advisory_is_reported_once_however_many_release_rows_match() {
        let db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
        // The same record under the bare name and a release; its GIT range is
        // passed over before the range that matches.
        let record = serde_json::json!({
            "id": "DEBIAN-CVE-2024-0003",
            "affected": [
                { "package": { "ecosystem": "Debian:12", "name": "openssl" },
                  "ranges": [{ "type": "GIT", "events": [{"introduced": "0"}] }] },
                { "package": { "ecosystem": "Debian", "name": "openssl" },
                  "ranges": [{ "type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0"}] }] }
            ]
        });
        db.insert_record(
            "DEBIAN-CVE-2024-0003",
            None,
            &record,
            &[
                ("Debian".into(), "openssl".into()),
                ("Debian:12".into(), "openssl".into()),
            ],
        )
        .unwrap();
        // A differing copy that matches as well: reported once with the other.
        let mut restated = release_record("DEBIAN-CVE-2024-0004", "Debian:12", "2.0");
        restated["summary"] = serde_json::json!("as a later dump has it");
        db.insert_record(
            "DEBIAN-CVE-2024-0004",
            None,
            &release_record("DEBIAN-CVE-2024-0004", "Debian", "2.0"),
            &[("Debian".into(), "openssl".into())],
        )
        .unwrap();
        db.insert_record(
            "DEBIAN-CVE-2024-0004",
            None,
            &restated,
            &[("Debian:12".into(), "openssl".into())],
        )
        .unwrap();
        db.finish_update(&["Debian".into()], 1, 1).unwrap();

        let outcome = query_local(&db, &[distro_dependency("Debian", "1.5")]).unwrap();
        let mut ids: Vec<&str> = outcome
            .results
            .values()
            .flat_map(|vulns| vulns.iter().map(|vuln| vuln.id.as_str()))
            .collect();
        ids.sort();
        assert_eq!(ids, vec!["DEBIAN-CVE-2024-0003", "DEBIAN-CVE-2024-0004"]);
        // One decision per advisory: the repeated record's GIT range was
        // skipped once, not once per row.
        assert_eq!(outcome.notes.git_ranges_skipped, 1);
    }

    #[test]
    fn a_repeated_record_is_decided_once_wherever_its_copy_sits() {
        let db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
        // One advisory, filed under the bare name and under Debian 12, with
        // Debian 11's differing row between the two copies.
        let repeated = serde_json::json!({
            "id": "DEBIAN-CVE-2024-0005",
            "affected": [
                { "package": { "ecosystem": "Debian", "name": "openssl" },
                  "ranges": [{ "type": "GIT", "events": [{"introduced": "0"}] }] }
            ]
        });
        for ecosystem in ["Debian", "Debian:11", "Debian:12"] {
            let record = if ecosystem == "Debian:11" {
                release_record("DEBIAN-CVE-2024-0005", ecosystem, "2.0")
            } else {
                repeated.clone()
            };
            db.insert_record(
                "DEBIAN-CVE-2024-0005",
                None,
                &record,
                &[(ecosystem.into(), "openssl".into())],
            )
            .unwrap();
        }
        db.finish_update(&["Debian".into()], 1, 1).unwrap();

        let outcome = query_local(&db, &[distro_dependency("Debian", "1.5")]).unwrap();
        let mut ids: Vec<&str> = outcome
            .results
            .values()
            .flat_map(|vulns| vulns.iter().map(|vuln| vuln.id.as_str()))
            .collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids, vec!["DEBIAN-CVE-2024-0005"]);
        // One decision per record: the GIT range was skipped once, not once
        // per copy.
        assert_eq!(outcome.notes.git_ranges_skipped, 1);
    }

    #[test]
    fn a_bare_distribution_dump_covers_release_qualified_queries() {
        let db = distro_db();
        let vulnerable = distro_dependency("Debian:12", "3.0.11-1~deb12u2");
        let outcome = query_local(&db, std::slice::from_ref(&vulnerable)).unwrap();
        assert_eq!(
            outcome.results[&osv::dependency_query_key(&vulnerable)].len(),
            1
        );

        // A single release's dump never covers a bare (any-release) query.
        let db = crate::advisories::store::AdvisoryDb::open_in_memory().unwrap();
        db.finish_update(&["Debian:12".into()], 1, 1).unwrap();
        let error = query_local(&db, &[distro_dependency("Debian", "1.0")])
            .err()
            .expect("bare query against one release is incomplete");
        assert!(error.contains("incomplete advisory coverage"), "{error}");
    }

    #[test]
    fn maven_flavour_qualifiers_evaluate_against_guava_ranges() {
        // GHSA-7g45-4rm6-3mm3: guava before 32.0.0-android.
        let advisory = ecosystem_range(
            "Maven",
            "com.google.guava:guava",
            serde_json::json!([{"introduced": "1.0"}, {"fixed": "32.0.0-android"}]),
        );
        for (version, expected) in [
            ("31.1-jre", Verdict::Affected),
            ("31.1-android", Verdict::Affected),
            ("32.0.0-jre", Verdict::NotAffected),
            ("32.1.3-jre", Verdict::NotAffected),
        ] {
            assert_eq!(
                affects(advisory.clone(), "Maven", "com.google.guava:guava", version),
                expected,
                "{version}"
            );
        }
    }

    #[test]
    fn multiple_intervals_union_across_affected_entries() {
        let first = npm_range(&[("introduced", "0"), ("fixed", "1.0.0")]);
        let second = npm_range(&[("introduced", "5.0.0"), ("fixed", "5.0.1")]);
        let combined = serde_json::json!({
            "id": "GHSA-union",
            "affected": first["affected"]
                .as_array()
                .unwrap()
                .iter()
                .chain(second["affected"].as_array().unwrap().iter())
                .cloned()
                .collect::<Vec<_>>()
        });
        assert_eq!(
            affects(combined.clone(), "npm", "lodash", "5.0.0"),
            Verdict::Affected
        );
        assert_eq!(
            affects(combined, "npm", "lodash", "2.0.0"),
            Verdict::NotAffected
        );
    }

    #[test]
    fn single_version_introduced_and_last_affected_range_only_flags_that_version() {
        let single = npm_range(&[("introduced", "1.2.3"), ("last_affected", "1.2.3")]);
        assert_eq!(
            affects(single.clone(), "npm", "lodash", "1.2.2"),
            Verdict::NotAffected
        );
        assert_eq!(
            affects(single.clone(), "npm", "lodash", "1.2.3"),
            Verdict::Affected
        );
        assert_eq!(
            affects(single, "npm", "lodash", "1.2.4"),
            Verdict::NotAffected
        );
    }
}
