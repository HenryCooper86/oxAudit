//! The silent-drop guard for batch triage.
//!
//! VulnHunter's rule, worth quoting because it is the whole idea: *"A candidate
//! that was never listed in the table was never evaluated — that is a
//! verification failure, not an implicit rejection."*
//!
//! Their version is a discipline the model is asked to follow — list every
//! candidate, count them, and produce a verdict table with exactly that many
//! rows. A prompt cannot enforce it. Here it is an invariant: the identifiers
//! read back from persistence are held against the candidates, and a gap is
//! an error rather than a shorter list.
//!
//! This matters more for a security tool than almost anything else it does. A
//! finding that vanishes between "scanned" and "reported" is indistinguishable
//! from one that was never there, and the user has no way to notice.

use std::collections::BTreeSet;

/// The candidates that entered triage.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    ids: Vec<String>,
}

#[derive(Debug, PartialEq)]
pub enum ManifestError {
    /// The same finding was listed twice, so counts cannot be trusted.
    DuplicateCandidates(Vec<String>),
    /// Candidates that came back with no verdict — the silent drop.
    Unevaluated(Vec<String>),
    /// Verdicts for findings that were never candidates.
    Unsolicited(Vec<String>),
    /// Two verdicts for one candidate.
    ConflictingVerdicts(Vec<String>),
}

impl std::fmt::Display for ManifestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn join(ids: &[String]) -> String {
            ids.join(", ")
        }
        match self {
            ManifestError::DuplicateCandidates(ids) => {
                write!(f, "the same finding was listed twice: {}", join(ids))
            }
            ManifestError::Unevaluated(ids) => write!(
                f,
                "{} candidate(s) came back with no verdict and would have been dropped silently: {}",
                ids.len(),
                join(ids)
            ),
            ManifestError::Unsolicited(ids) => write!(
                f,
                "verdicts for findings that were never candidates: {}",
                join(ids)
            ),
            ManifestError::ConflictingVerdicts(ids) => {
                write!(f, "more than one verdict for: {}", join(ids))
            }
        }
    }
}

impl Manifest {
    /// Record the candidates. Duplicates are rejected here rather than
    /// deduplicated, because a duplicated id means the caller's own accounting
    /// is wrong and every count downstream would inherit it.
    pub fn new<I, S>(ids: I) -> Result<Self, ManifestError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let ids: Vec<String> = ids.into_iter().map(Into::into).collect();
        let mut seen = BTreeSet::new();
        let mut duplicates = BTreeSet::new();
        for id in &ids {
            if !seen.insert(id.clone()) {
                duplicates.insert(id.clone());
            }
        }
        if !duplicates.is_empty() {
            return Err(ManifestError::DuplicateCandidates(
                duplicates.into_iter().collect(),
            ));
        }
        Ok(Self { ids })
    }

    /// Verify that every candidate was persisted exactly once.
    ///
    /// Applied to the identifiers read back from persistence before a run is
    /// completed: a candidate with no stored row was dropped silently, and an
    /// identifier that is not a candidate was invented.
    pub fn reconcile_ids<I, S>(&self, observed: I) -> Result<(), ManifestError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let candidates: BTreeSet<&str> = self.ids.iter().map(String::as_str).collect();
        let mut seen = BTreeSet::new();
        let mut unsolicited = BTreeSet::new();
        let mut conflicting = BTreeSet::new();

        for id in observed.into_iter().map(Into::into) {
            if !candidates.contains(id.as_str()) {
                unsolicited.insert(id);
            } else if !seen.insert(id.clone()) {
                conflicting.insert(id);
            }
        }

        if !unsolicited.is_empty() {
            return Err(ManifestError::Unsolicited(
                unsolicited.into_iter().collect(),
            ));
        }
        if !conflicting.is_empty() {
            return Err(ManifestError::ConflictingVerdicts(
                conflicting.into_iter().collect(),
            ));
        }

        let unevaluated: Vec<String> = self
            .ids
            .iter()
            .filter(|id| !seen.contains(*id))
            .cloned()
            .collect();
        if !unevaluated.is_empty() {
            return Err(ManifestError::Unevaluated(unevaluated));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_duplicated_candidate_is_caught_when_the_manifest_is_built() {
        // Catching it later would mean every count in the report is already
        // wrong by the time anyone notices.
        let error = Manifest::new(["F-1", "F-2", "F-1"]).expect_err("must reject");
        assert_eq!(
            error,
            ManifestError::DuplicateCandidates(vec!["F-1".into()])
        );
    }

    #[test]
    fn observed_ids_must_account_for_every_candidate_exactly_once() {
        let manifest = Manifest::new(["F-1", "F-2"]).expect("builds");

        assert!(manifest.reconcile_ids(["F-2", "F-1"]).is_ok());
        assert_eq!(
            manifest
                .reconcile_ids(["F-1", "F-99"])
                .expect_err("must reject unsolicited ids"),
            ManifestError::Unsolicited(vec!["F-99".into()])
        );
        assert_eq!(
            manifest
                .reconcile_ids(["F-1", "F-1", "F-2"])
                .expect_err("must reject duplicate ids"),
            ManifestError::ConflictingVerdicts(vec!["F-1".into()])
        );
        assert_eq!(
            manifest
                .reconcile_ids(["F-1"])
                .expect_err("must reject missing ids"),
            ManifestError::Unevaluated(vec!["F-2".into()])
        );
    }
}
