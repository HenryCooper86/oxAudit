use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::models::Finding;

pub use crate::findings::domain::FINGERPRINT_VERSION;

/// A complete previous occurrence map: every finding identity from an earlier
/// complete run, mapped to its stored line. Completeness (reviewed *and*
/// unreviewed) is what lets assignment preserve identities without trusting a
/// single review anchor.
pub type PreviousOccurrences = BTreeMap<(u16, String), usize>;

/// Active review anchors: finding identities that carry an active review,
/// mapped to the stored observation line recorded with that review. `None` is
/// a legacy review written before anchors existed.
pub type ReviewAnchors = BTreeMap<(u16, String), Option<usize>>;

/// Strip a twin occurrence ordinal (`base:1` -> `base`) so a stored identity
/// can be grouped with the current finding base it descends from. A 64-char
/// hex base never contains `:`, so only a trailing all-digit suffix is one.
fn base_of(fingerprint: &str) -> &str {
    match fingerprint.rfind(':') {
        Some(pos)
            if fingerprint[pos + 1..]
                .bytes()
                .all(|byte| byte.is_ascii_digit()) =>
        {
            &fingerprint[..pos]
        }
        _ => fingerprint,
    }
}

fn ordinal_of(fingerprint: &str) -> usize {
    match fingerprint.rfind(':') {
        Some(pos)
            if fingerprint[pos + 1..]
                .bytes()
                .all(|byte| byte.is_ascii_digit()) =>
        {
            fingerprint[pos + 1..].parse().unwrap_or(0)
        }
        _ => 0,
    }
}

fn canonical_context(value: &str) -> String {
    value
        .replace("\r\n", "\n")
        .lines()
        .map(|line| {
            line.split_once(" │ ")
                .filter(|(gutter, _)| {
                    !gutter.trim().is_empty()
                        && gutter
                            .chars()
                            .all(|character| character == ' ' || character.is_ascii_digit())
                })
                .map_or(line, |(_, source)| source)
                .trim()
        })
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_owned()
}

pub fn fingerprint_base(finding: &Finding) -> String {
    let fields = [
        FINGERPRINT_VERSION.to_string(),
        finding.category.clone(),
        finding.rule_id.clone(),
        finding.file_path.replace('\\', "/"),
        canonical_context(&finding.context),
    ];
    let mut hasher = Sha256::new();
    for field in fields {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hex::encode(hasher.finalize())
}

pub fn assign_fingerprints(findings: &mut [Finding]) {
    assign_fingerprints_with_prior(findings, None, &BTreeMap::new());
}

/// Build a complete previous occurrence map from a previous run's findings:
/// every identity to its stored line, reviewed and unreviewed alike.
pub fn previous_occurrences(findings: &[Finding]) -> PreviousOccurrences {
    findings
        .iter()
        .map(|finding| {
            (
                (finding.fingerprint_version, finding.fingerprint.clone()),
                finding.line,
            )
        })
        .collect()
}

/// Assign fingerprints with a complete previous occurrence map and the set of
/// active review anchors, so twin occurrence ordinals stay stable across
/// rescans instead of depending on scan completion order.
///
/// Findings arrive in legacy scan (collection) order. The no-prior/no-anchor
/// branch preserves that order exactly; the prior-aware branches match
/// occurrences by line, with the original scan index as the final
/// same-line/same-column tie-breaker. Finding `id`s (random UUIDs) never
/// influence identity.
pub fn assign_fingerprints_with_prior(
    findings: &mut [Finding],
    previous: Option<&PreviousOccurrences>,
    anchors: &ReviewAnchors,
) {
    // Group current findings by base, preserving scan order within a group.
    let mut groups: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, finding) in findings.iter().enumerate() {
        groups
            .entry(fingerprint_base(finding))
            .or_default()
            .push(index);
    }

    // Partition the previous map and anchors by their base, once, so each
    // group reads only its own history.
    let mut previous_by_base: BTreeMap<String, BTreeMap<usize, usize>> = BTreeMap::new();
    if let Some(previous) = previous {
        for ((version, fingerprint), line) in previous {
            if *version != FINGERPRINT_VERSION {
                continue;
            }
            previous_by_base
                .entry(base_of(fingerprint).to_owned())
                .or_default()
                .insert(ordinal_of(fingerprint), *line);
        }
    }
    let mut anchors_by_base: BTreeMap<String, BTreeMap<usize, Option<usize>>> = BTreeMap::new();
    for ((version, fingerprint), line) in anchors {
        if *version != FINGERPRINT_VERSION {
            continue;
        }
        anchors_by_base
            .entry(base_of(fingerprint).to_owned())
            .or_default()
            .insert(ordinal_of(fingerprint), *line);
    }

    for (base, indices) in &groups {
        let previous_group: Vec<(usize, usize)> = previous_by_base
            .get(base)
            .map(|map| {
                map.iter()
                    .map(|(&ordinal, &line)| (ordinal, line))
                    .collect()
            })
            .unwrap_or_default();
        let anchors_group: Vec<(usize, Option<usize>)> = anchors_by_base
            .get(base)
            .map(|map| {
                map.iter()
                    .map(|(&ordinal, &line)| (ordinal, line))
                    .collect()
            })
            .unwrap_or_default();
        let current: Vec<(usize, usize)> = indices
            .iter()
            .map(|&index| (findings[index].line, findings[index].column))
            .collect();

        let ordinals = assign_group(&current, &previous_group, &anchors_group);

        for (&index, &ordinal) in indices.iter().zip(ordinals.iter()) {
            let finding = &mut findings[index];
            finding.fingerprint_version = FINGERPRINT_VERSION;
            finding.fingerprint = if ordinal == 0 {
                base.clone()
            } else {
                format!("{base}:{ordinal}")
            };
        }
    }
}

/// Compute the occurrence ordinal (0 => `base`, else `base:N`) for each current
/// finding in a single fingerprint-base group. `current` is `(line, column)`
/// per finding in collection order; `previous` is the group's previous
/// occurrences (ordinal, line) and `anchors` its active review anchors
/// (ordinal, anchor line), each sorted by ordinal.
fn assign_group(
    current: &[(usize, usize)],
    previous: &[(usize, usize)],
    anchors: &[(usize, Option<usize>)],
) -> Vec<usize> {
    let count = current.len();

    if previous.is_empty() {
        if anchors.is_empty() || anchors.iter().any(|(_, line)| line.is_none()) {
            // No history, or only legacy unanchored reviews: keep the legacy
            // collection-order assignment so an unchanged pre-upgrade policy
            // still matches the same finding (never flip to the other twin).
            return (0..count).collect();
        }
        // Policy-only CI: no complete previous run, but anchored reviews
        // exist. Nearest-line matching is a compatibility heuristic that
        // cannot give the twin add/remove guarantee.
        let order = sorted_by_line(current);
        let sorted_lines: Vec<usize> = order.iter().map(|&pos| current[pos].0).collect();
        let mut anchored: Vec<(usize, usize)> = anchors
            .iter()
            .map(|&(ordinal, line)| (ordinal, line.unwrap()))
            .collect();
        anchored.sort_by_key(|&(ordinal, line)| (line, ordinal));
        let anchor_lines: Vec<usize> = anchored.iter().map(|&(_, line)| line).collect();
        let matched = match_by_line(&anchor_lines, &sorted_lines);
        let mut ordinals = vec![SENTINEL; count];
        let mut used: BTreeSet<usize> = anchors.iter().map(|(ordinal, _)| *ordinal).collect();
        for (source, target) in matched.iter().enumerate() {
            if let Some(target) = target {
                ordinals[order[*target]] = anchored[source].0;
            }
        }
        fill_unused(&mut ordinals, &mut used);
        return ordinals;
    }

    // Prior-aware: match previous occurrences to current findings by line. An
    // unchanged twin count preserves identities (including reviewed ones); a
    // changed count reserves every reviewed identity so a suppression is never
    // silently moved to a different twin. A surviving reviewed occurrence then
    // reopens, and a reviewed identity absent from the previous group stays
    // reserved rather than being reintroduced from a stale anchor.
    //
    // With an unchanged count that preservation is by order and line alone:
    // one twin removed where another was added is nothing lines can tell from
    // two that moved, so reserving it would take a content-aware identity.
    let reserved: BTreeSet<usize> = if previous.len() == count {
        BTreeSet::new()
    } else {
        anchors.iter().map(|(ordinal, _)| *ordinal).collect()
    };
    let order = sorted_by_line(current);
    let sorted_lines: Vec<usize> = order.iter().map(|&pos| current[pos].0).collect();
    let mut matchable: Vec<(usize, usize)> = previous
        .iter()
        .filter(|(ordinal, _)| !reserved.contains(ordinal))
        .copied()
        .collect();
    matchable.sort_by_key(|&(ordinal, line)| (line, ordinal));
    let matchable_lines: Vec<usize> = matchable.iter().map(|&(_, line)| line).collect();
    let matched = match_by_line(&matchable_lines, &sorted_lines);
    let mut ordinals = vec![SENTINEL; count];
    let mut used: BTreeSet<usize> = reserved.clone();
    for (source, target) in matched.iter().enumerate() {
        if let Some(target) = target {
            ordinals[order[*target]] = matchable[source].0;
            used.insert(matchable[source].0);
        }
    }
    fill_unused(&mut ordinals, &mut used);
    ordinals
}

/// Indices into `current`, ordered by line, then column, then the original
/// collection position. The collection position is the final same-line/
/// same-column tie-breaker, so the order is deterministic for a given input
/// slice and finding `id`s never participate.
fn sorted_by_line(current: &[(usize, usize)]) -> Vec<usize> {
    let mut order: Vec<usize> = (0..current.len()).collect();
    order.sort_by_key(|&pos| (current[pos].0, current[pos].1, pos));
    order
}

/// Sentinel for an as-yet unassigned current finding.
const SENTINEL: usize = usize::MAX;

/// Assign the lowest ordinals not already `used` to the unassigned slots, in
/// scan order. `used` starts as the reserved set plus matched ordinals, so a
/// reserved identity is never re-emitted.
fn fill_unused(ordinals: &mut [usize], used: &mut BTreeSet<usize>) {
    let mut next = 0usize;
    for ordinal in ordinals {
        if *ordinal == SENTINEL {
            while used.contains(&next) {
                next += 1;
            }
            *ordinal = next;
            next += 1;
        }
    }
}

/// Match source items to target items, both given as lines in ascending
/// order, into a maximum-cardinality order-preserving matching that minimizes
/// total absolute line distance. Returns, per source, the matched target index
/// (or `None`). Equal-cost matchings prefer skipping the highest source and
/// then the highest target, i.e. the lexicographically lowest matched ordinal
/// sequence followed by scan order.
fn match_by_line(source_lines: &[usize], target_lines: &[usize]) -> Vec<Option<usize>> {
    if source_lines.is_empty() {
        return Vec::new();
    }
    if source_lines.len() == target_lines.len() {
        // Two ascending sequences of equal length have exactly one
        // order-preserving matching, so it is also the cheapest: no table.
        return (0..source_lines.len()).map(Some).collect();
    }
    if source_lines.len().saturating_mul(target_lines.len()) > MAX_MATCH_CELLS {
        return match_at_equal_lines(source_lines, target_lines);
    }
    if source_lines.len() < target_lines.len() {
        match_all_sources(source_lines, target_lines)
    } else {
        match_all_targets(source_lines, target_lines)
    }
}

/// Largest table the matcher builds for one group. An untrusted repository
/// can hold tens of thousands of identical findings in one file, and a rescan
/// of it must not turn quadratic in their number.
const MAX_MATCH_CELLS: usize = 1 << 22;

/// Match each source only to a target at exactly its own line, in order. An
/// identity is never moved to a different line, so a reviewed occurrence
/// either keeps its own line or is left for its callers to reserve.
fn match_at_equal_lines(source_lines: &[usize], target_lines: &[usize]) -> Vec<Option<usize>> {
    let mut result = vec![None; source_lines.len()];
    let (mut source, mut target) = (0, 0);
    while source < source_lines.len() && target < target_lines.len() {
        match source_lines[source].cmp(&target_lines[target]) {
            Ordering::Less => source += 1,
            Ordering::Greater => target += 1,
            Ordering::Equal => {
                result[source] = Some(target);
                source += 1;
                target += 1;
            }
        }
    }
    result
}

/// `sources <= targets`: match every source to a distinct target, minimizing
/// total distance while preserving order. Reconstruction skips the highest
/// targets first so the matched target sequence is lexicographically lowest.
#[allow(clippy::needless_range_loop)] // DP recurrence reads dp[i-1][j-1] while writing dp[i][j].
fn match_all_sources(source_lines: &[usize], target_lines: &[usize]) -> Vec<Option<usize>> {
    let p = source_lines.len();
    let q = target_lines.len();
    let mut dp = vec![vec![usize::MAX; q + 1]; p + 1];
    for j in 0..=q {
        dp[0][j] = 0;
    }
    for i in 1..=p {
        for j in i..=q {
            let skip = dp[i][j - 1];
            let take =
                dp[i - 1][j - 1].saturating_add(source_lines[i - 1].abs_diff(target_lines[j - 1]));
            dp[i][j] = skip.min(take);
        }
    }
    let mut result = vec![None; p];
    let (mut i, mut j) = (p, q);
    while i > 0 {
        if j > i && dp[i][j] == dp[i][j - 1] {
            j -= 1;
        } else {
            result[i - 1] = Some(j - 1);
            i -= 1;
            j -= 1;
        }
    }
    result
}

/// `sources > targets`: match every target to a distinct source, minimizing
/// total distance while preserving order. Reconstruction skips the highest
/// sources first so the matched source (ordinal) sequence is lexicographically
/// lowest.
#[allow(clippy::needless_range_loop)] // DP recurrence reads dp[i-1][j-1] while writing dp[i][j].
fn match_all_targets(source_lines: &[usize], target_lines: &[usize]) -> Vec<Option<usize>> {
    let p = source_lines.len();
    let q = target_lines.len();
    let mut dp = vec![vec![usize::MAX; q + 1]; p + 1];
    for i in 0..=p {
        dp[i][0] = 0;
    }
    for j in 1..=q {
        for i in j..=p {
            let skip = dp[i - 1][j];
            let take =
                dp[i - 1][j - 1].saturating_add(source_lines[i - 1].abs_diff(target_lines[j - 1]));
            dp[i][j] = skip.min(take);
        }
    }
    let mut result = vec![None; p];
    let (mut i, mut j) = (p, q);
    while j > 0 {
        if i > j && dp[i][j] == dp[i - 1][j] {
            i -= 1;
        } else {
            result[i - 1] = Some(j - 1);
            i -= 1;
            j -= 1;
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::{
        assign_fingerprints, assign_fingerprints_with_prior, fingerprint_base,
        previous_occurrences, PreviousOccurrences, ReviewAnchors, FINGERPRINT_VERSION,
    };
    use crate::models::Finding;
    use std::collections::BTreeMap;

    const CANARY: &str = "oxaudit-secret-canary-7D4zP9q2";

    fn finding(path: &str, line: usize, context: &str) -> Finding {
        Finding {
            id: format!("finding-{line}"),
            category: "secret".into(),
            rule_id: "generic-api-key".into(),
            rule_name: "Generic API Key / Secret".into(),
            severity: "high".into(),
            title: "Generic API Key / Secret".into(),
            description: "A credential was found.".into(),
            file_path: path.into(),
            line,
            column: 1,
            match_text: "token = [REDACTED]".into(),
            context: context.into(),
            language: "javascript".into(),
            cwe: None,
            cwe_exploited: false,
            cwe_exploited_count: 0,
            recommendation: "Rotate it.".into(),
            entropy: Some(4.2),
            verified: None,
            analysis: Default::default(),
            analysis_gates: Vec::new(),
            observation_run_id: String::new(),
            resolved_by_run_id: None,
            fingerprint_version: 0,
            fingerprint: String::new(),
            in_test_region: false,
            scope: None,
            scope_reason: None,
            review: None,
            review_history: Vec::new(),
            diff_status: None,
        }
    }

    #[test]
    fn fingerprint_survives_line_insertion_and_never_contains_secret_material() {
        let first = finding("src/auth.ts", 4, "const token = \"[REDACTED]\";");
        let shifted = finding("src/auth.ts", 40, "  const token = \"[REDACTED]\"; ");

        assert_eq!(fingerprint_base(&first), fingerprint_base(&shifted));
        assert!(!fingerprint_base(&first).contains(CANARY));
    }

    #[test]
    fn fingerprint_normalizes_path_separators_and_crlf() {
        let unix = finding(
            "src/auth.ts",
            4,
            "const token = \"[REDACTED]\";\nuse(token);",
        );
        let windows = finding(
            "src\\auth.ts",
            4,
            "  const token = \"[REDACTED]\";  \r\n use(token); ",
        );

        assert_eq!(fingerprint_base(&unix), fingerprint_base(&windows));
    }

    #[test]
    fn fingerprint_preserves_meaningful_internal_whitespace() {
        let first = finding("src/auth.ts", 4, "const token = \"[REDACTED]\";");
        let changed = finding("src/auth.ts", 4, "const  token = \"[REDACTED]\";");

        assert_ne!(fingerprint_base(&first), fingerprint_base(&changed));
    }

    #[test]
    fn fingerprint_changes_for_a_different_rule_or_path() {
        let original = finding("src/auth.ts", 4, "token = [REDACTED]");
        let mut different_rule = original.clone();
        different_rule.rule_id = "github-token".into();
        let different_path = finding("src/other.ts", 4, "token = [REDACTED]");

        assert_ne!(
            fingerprint_base(&original),
            fingerprint_base(&different_rule)
        );
        assert_ne!(
            fingerprint_base(&original),
            fingerprint_base(&different_path)
        );
    }

    #[test]
    fn duplicate_occurrences_receive_deterministic_suffixes() {
        let mut findings = vec![
            finding("src/auth.ts", 4, "token = [REDACTED]"),
            finding("src/auth.ts", 8, "token = [REDACTED]"),
            finding("src/auth.ts", 12, "token = [REDACTED]"),
        ];
        let base = fingerprint_base(&findings[0]);

        assign_fingerprints(&mut findings);

        assert_eq!(findings[0].fingerprint, base);
        assert_eq!(findings[1].fingerprint, format!("{base}:1"));
        assert_eq!(findings[2].fingerprint, format!("{base}:2"));
        assert!(findings
            .iter()
            .all(|finding| finding.fingerprint_version == FINGERPRINT_VERSION));
    }

    fn scanned_eval_finding(source: &str) -> Finding {
        let directory = tempfile::tempdir().expect("temporary source directory");
        let source_path = directory.path().join("auth.js");
        std::fs::write(&source_path, source).expect("javascript fixture");
        crate::scanners::scan_file_with_relative_path(&source_path, "src/auth.js", 64, false, true)
            .findings
            .into_iter()
            .find(|finding| finding.rule_id == "js-eval")
            .expect("js-eval finding")
    }

    #[test]
    fn scanner_context_fingerprint_survives_line_insertion_and_indentation() {
        let first = scanned_eval_finding(
            "header();\nbeforeOne();\nbeforeTwo();\neval(input);\nafterOne();\nafterTwo();\n",
        );
        let shifted = scanned_eval_finding(
            "inserted();\ninsertedAgain();\n  header();\n  beforeOne();\n  beforeTwo();\n  eval(input);\n  afterOne();\n  afterTwo();\n",
        );

        assert_ne!(first.context, shifted.context);
        assert_eq!(fingerprint_base(&first), fingerprint_base(&shifted));
    }

    #[test]
    fn scanner_context_fingerprint_preserves_internal_source_whitespace() {
        // The sink takes an identifier rather than a literal: a constant
        // argument is no longer a finding, and this test is about fingerprint
        // stability rather than about what eval detects. The whitespace that
        // must change the fingerprint sits on an adjacent line, inside the
        // context the fingerprint covers.
        let first = scanned_eval_finding(
            "beforeOne();\nconst label = \"alpha beta\";\neval(userInput);\nafterOne();\nafterTwo();\n",
        );
        let changed = scanned_eval_finding(
            "beforeOne();\nconst label = \"alpha  beta\";\neval(userInput);\nafterOne();\nafterTwo();\n",
        );

        assert_ne!(fingerprint_base(&first), fingerprint_base(&changed));
    }

    #[test]
    fn unchanged_rescan_keeps_fingerprints_with_and_without_previous() {
        let build = || {
            vec![
                finding("src/auth.ts", 4, "token = [REDACTED]"),
                finding("src/auth.ts", 8, "token = [REDACTED]"),
                finding("src/auth.ts", 12, "token = [REDACTED]"),
            ]
        };
        // First upgraded scan: no previous run, no reviews.
        let mut first = build();
        assign_fingerprints_with_prior(&mut first, None, &BTreeMap::new());
        let first_fps: Vec<String> = first.iter().map(|f| f.fingerprint.clone()).collect();

        // Second scan with the previous run's map: identical fingerprints.
        let previous = previous_occurrences(&first);
        let mut second = build();
        assign_fingerprints_with_prior(&mut second, Some(&previous), &BTreeMap::new());
        let second_fps: Vec<String> = second.iter().map(|f| f.fingerprint.clone()).collect();
        assert_eq!(first_fps, second_fps);
    }

    #[test]
    fn previous_map_matching_is_independent_of_collection_order() {
        let base = fingerprint_base(&finding("src/auth.ts", 10, "token = [REDACTED]"));
        let previous: PreviousOccurrences = BTreeMap::from([
            ((FINGERPRINT_VERSION, base.clone()), 20),
            ((FINGERPRINT_VERSION, format!("{base}:1")), 10),
        ]);

        let mut forward = vec![
            finding("src/auth.ts", 10, "token = [REDACTED]"),
            finding("src/auth.ts", 20, "token = [REDACTED]"),
        ];
        let mut reverse = vec![
            finding("src/auth.ts", 20, "token = [REDACTED]"),
            finding("src/auth.ts", 10, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut forward, Some(&previous), &BTreeMap::new());
        assign_fingerprints_with_prior(&mut reverse, Some(&previous), &BTreeMap::new());

        // The physical twin at line 20 always gets `base`, the one at line 10
        // always `base:1`, regardless of collection order.
        for scanned in [&forward, &reverse] {
            let line20 = scanned.iter().find(|f| f.line == 20).unwrap();
            let line10 = scanned.iter().find(|f| f.line == 10).unwrap();
            assert_eq!(line20.fingerprint, base);
            assert_eq!(line10.fingerprint, format!("{base}:1"));
        }
    }

    #[test]
    fn plain_line_insertion_keeps_reviewed_fingerprint() {
        let base = fingerprint_base(&finding("src/auth.ts", 10, "token = [REDACTED]"));
        let previous: PreviousOccurrences = BTreeMap::from([
            ((FINGERPRINT_VERSION, base.clone()), 10),
            ((FINGERPRINT_VERSION, format!("{base}:1")), 20),
        ]);
        let anchors: ReviewAnchors =
            BTreeMap::from([((FINGERPRINT_VERSION, format!("{base}:1")), Some(20))]);

        // A line inserted above shifts both twins down; the twin count is
        // unchanged, so the reviewed identity is preserved on the same twin.
        let mut current = vec![
            finding("src/auth.ts", 40, "token = [REDACTED]"),
            finding("src/auth.ts", 50, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut current, Some(&previous), &anchors);

        assert_eq!(current[0].fingerprint, base);
        assert_eq!(current[1].fingerprint, format!("{base}:1"));
    }

    #[test]
    fn added_twin_does_not_steal_reviewed_identity() {
        let base = fingerprint_base(&finding("src/auth.ts", 12, "token = [REDACTED]"));
        // Previous run: two twins, the far one (base:1) dismissed at line 102.
        let previous: PreviousOccurrences = BTreeMap::from([
            ((FINGERPRINT_VERSION, base.clone()), 12),
            ((FINGERPRINT_VERSION, format!("{base}:1")), 102),
        ]);
        let anchors: ReviewAnchors =
            BTreeMap::from([((FINGERPRINT_VERSION, format!("{base}:1")), Some(102))]);

        // A third twin is added above, shifting the originals slightly.
        let mut current = vec![
            finding("src/auth.ts", 5, "token = [REDACTED]"),
            finding("src/auth.ts", 12, "token = [REDACTED]"),
            finding("src/auth.ts", 102, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut current, Some(&previous), &anchors);

        let fps: Vec<String> = current.iter().map(|f| f.fingerprint.clone()).collect();
        // The dismissed identity `base:1` is reserved and never re-emitted.
        assert!(!fps.contains(&format!("{base}:1")));
        // The unreviewed twin keeps `base`.
        assert_eq!(current[1].fingerprint, base);
        // The previously-reviewed twin reopens on a fresh identity.
        assert_eq!(current[2].fingerprint, format!("{base}:3"));
        // The newly added twin gets the next free ordinal.
        assert_eq!(current[0].fingerprint, format!("{base}:2"));
    }

    #[test]
    fn added_twin_without_reviews_matches_by_line() {
        let base = fingerprint_base(&finding("src/auth.ts", 10, "token = [REDACTED]"));
        let previous: PreviousOccurrences = BTreeMap::from([
            ((FINGERPRINT_VERSION, base.clone()), 10),
            ((FINGERPRINT_VERSION, format!("{base}:1")), 100),
        ]);

        let mut current = vec![
            finding("src/auth.ts", 5, "token = [REDACTED]"),
            finding("src/auth.ts", 12, "token = [REDACTED]"),
            finding("src/auth.ts", 102, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut current, Some(&previous), &BTreeMap::new());

        assert_eq!(current[0].fingerprint, format!("{base}:2")); // new twin
        assert_eq!(current[1].fingerprint, base); // old base
        assert_eq!(current[2].fingerprint, format!("{base}:1")); // old base:1
    }

    #[test]
    fn stale_review_anchor_stays_reserved_not_reintroduced() {
        let base = fingerprint_base(&finding("src/auth.ts", 10, "token = [REDACTED]"));
        // Previous run has only one twin (`base`), but a stale active review
        // references `base:1` from an even earlier run.
        let previous: PreviousOccurrences =
            BTreeMap::from([((FINGERPRINT_VERSION, base.clone()), 10)]);
        let anchors: ReviewAnchors =
            BTreeMap::from([((FINGERPRINT_VERSION, format!("{base}:1")), Some(20))]);

        let mut current = vec![
            finding("src/auth.ts", 10, "token = [REDACTED]"),
            finding("src/auth.ts", 40, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut current, Some(&previous), &anchors);

        // `base:1` is reserved rather than reintroduced from the stale anchor.
        let fps: Vec<String> = current.iter().map(|f| f.fingerprint.clone()).collect();
        assert!(!fps.contains(&format!("{base}:1")));
        assert_eq!(current[0].fingerprint, base);
        assert_eq!(current[1].fingerprint, format!("{base}:2"));
    }

    #[test]
    fn legacy_unanchored_policy_matches_same_finding_on_unchanged_project() {
        let base = fingerprint_base(&finding("src/auth.ts", 4, "token = [REDACTED]"));
        // A pre-upgrade policy dismissed `base:1` with no anchor line.
        let anchors: ReviewAnchors =
            BTreeMap::from([((FINGERPRINT_VERSION, format!("{base}:1")), None)]);

        // No previous map (policy-only): the legacy unanchored review keeps the
        // legacy collection-order assignment, so it matches the same twin.
        let mut current = vec![
            finding("src/auth.ts", 4, "token = [REDACTED]"),
            finding("src/auth.ts", 8, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut current, None, &anchors);
        assert_eq!(current[0].fingerprint, base);
        assert_eq!(current[1].fingerprint, format!("{base}:1"));
    }

    #[test]
    fn non_sorted_collection_order_keeps_legacy_suppression_identity() {
        // Pre-upgrade twins arrive in NON-sorted collection order (higher line
        // first), with an existing legacy (unanchored) suppression on the twin
        // the legacy scan order named `base:1`. A first upgraded scan with no
        // prior map must not flip the suppression to the other twin.
        let base = fingerprint_base(&finding("src/auth.ts", 40, "token = [REDACTED]"));
        let suppressed = format!("{base}:1");
        let anchors: ReviewAnchors =
            BTreeMap::from([((FINGERPRINT_VERSION, suppressed.clone()), None)]);

        let mut current = vec![
            finding("src/auth.ts", 40, "token = [REDACTED]"),
            finding("src/auth.ts", 10, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut current, None, &anchors);
        assert_eq!(current[0].fingerprint, base); // line 40 collected first -> base
        assert_eq!(current[1].fingerprint, suppressed); // line 10 collected second -> base:1

        // An unchanged re-scan with the same legacy suppression must not flip.
        let mut again = vec![
            finding("src/auth.ts", 40, "token = [REDACTED]"),
            finding("src/auth.ts", 10, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut again, None, &anchors);
        assert_eq!(again[0].fingerprint, base);
        assert_eq!(again[1].fingerprint, suppressed);
    }

    #[test]
    fn anchored_policy_only_nearest_line_keeps_reviewed_twin() {
        // Policy-only CI: no previous run, but an anchored review pins the
        // dismissed twin's line. Nearest-line matching keeps the review on the
        // nearest twin (a compatibility heuristic, no add/remove guarantee).
        let base = fingerprint_base(&finding("src/auth.ts", 10, "token = [REDACTED]"));
        let anchors: ReviewAnchors =
            BTreeMap::from([((FINGERPRINT_VERSION, format!("{base}:1")), Some(20))]);

        let mut current = vec![
            finding("src/auth.ts", 10, "token = [REDACTED]"),
            finding("src/auth.ts", 20, "token = [REDACTED]"),
        ];
        assign_fingerprints_with_prior(&mut current, None, &anchors);
        assert_eq!(current[0].fingerprint, base);
        assert_eq!(current[1].fingerprint, format!("{base}:1"));
    }

    /// How an occurrence is written: the first is the bare base.
    fn identity(base: &str, ordinal: usize) -> String {
        if ordinal == 0 {
            base.to_owned()
        } else {
            format!("{base}:{ordinal}")
        }
    }

    #[test]
    fn an_oversized_group_with_an_unchanged_count_keeps_identities_by_rank() {
        // 3,000 occurrences all shifted by one line is past any table the
        // matcher builds; an equal count has one order-preserving matching,
        // so each keeps the identity of its rank. Previous identities run
        // opposite to line order, so a collection-order assignment shows.
        let base = fingerprint_base(&finding("src/twins.ts", 1, "eval(input);"));
        let lines: Vec<usize> = (1..=3000).map(|k| 10 * k).collect();
        let previous: PreviousOccurrences = lines
            .iter()
            .enumerate()
            .map(|(k, &line)| ((FINGERPRINT_VERSION, format!("{base}:{}", 2999 - k)), line))
            .collect();
        let mut current: Vec<Finding> = lines
            .iter()
            .map(|&line| finding("src/twins.ts", line + 1, "eval(input);"))
            .collect();
        assign_fingerprints_with_prior(&mut current, Some(&previous), &BTreeMap::new());
        for (k, finding) in current.iter().enumerate() {
            assert_eq!(
                finding.fingerprint,
                identity(&base, 2999 - k),
                "line {}",
                finding.line
            );
        }
    }

    #[test]
    fn an_oversized_changed_group_keeps_identities_at_recorded_lines() {
        // 3,000 previous occurrences against 2,999 current ones is past the
        // table limit. Each occurrence keeps the identity recorded at exactly
        // its line, and the identity whose line is gone is not emitted.
        let base = fingerprint_base(&finding("src/twins.ts", 1, "eval(input);"));
        let lines: Vec<usize> = (1..=3000).map(|k| 10 * k).collect();
        let previous: PreviousOccurrences = lines
            .iter()
            .enumerate()
            .map(|(k, &line)| ((FINGERPRINT_VERSION, format!("{base}:{}", 2999 - k)), line))
            .collect();
        let mut current: Vec<Finding> = lines
            .iter()
            .filter(|&&line| line != 15000)
            .map(|&line| finding("src/twins.ts", line, "eval(input);"))
            .collect();
        assign_fingerprints_with_prior(&mut current, Some(&previous), &BTreeMap::new());
        assert!(current
            .iter()
            .all(|finding| finding.fingerprint != format!("{base}:1500")));
        for finding in &current {
            assert_eq!(
                finding.fingerprint,
                identity(&base, 3000 - finding.line / 10)
            );
        }
    }

    #[test]
    fn an_oversized_reviewed_group_keeps_a_review_only_on_its_own_line() {
        // 2,049 anchored reviews against 2,050 twins is past the table
        // limit, so a review attaches only to a finding at exactly its
        // recorded line. One whose line is gone stays reserved: the findings
        // nearest to it reopen rather than inherit the dismissal.
        let base = fingerprint_base(&finding("src/twins.ts", 1, "eval(input);"));
        let mut anchors: ReviewAnchors = BTreeMap::new();
        for k in 0..2049usize {
            let line = if k % 2 == 0 {
                10 * (k + 1)
            } else {
                10 * (k + 1) + 5
            };
            anchors.insert((FINGERPRINT_VERSION, format!("{base}:{k}")), Some(line));
        }
        let mut current: Vec<Finding> = (1..=2050usize)
            .map(|k| finding("src/twins.ts", 10 * k, "eval(input);"))
            .collect();
        assign_fingerprints_with_prior(&mut current, None, &anchors);
        for finding in &current {
            let ordinal = finding
                .fingerprint
                .rsplit_once(':')
                .map_or(0, |(_, suffix)| suffix.parse().unwrap());
            let position = finding.line / 10 - 1;
            if position % 2 == 0 && position < 2049 {
                assert_eq!(ordinal, position);
            } else {
                assert!(
                    ordinal >= 2049,
                    "{} at line {}",
                    finding.fingerprint,
                    finding.line
                );
            }
        }
    }
}
