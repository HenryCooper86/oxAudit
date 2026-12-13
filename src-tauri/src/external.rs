//! Scoring oxAudit against ground truth nobody here wrote.
//!
//! The committed corpus in `benchmarks/corpus/` is written by the same people
//! who write the rules, so it answers "does it still do what we meant?" and
//! cannot answer "is it any good?". That is not a flaw in the corpus — it is
//! what a regression suite is for — but it does mean 100% on it proves less
//! than the number suggests.
//!
//! The [OWASP Benchmark](https://owasp.org/www-project-benchmark/) is the
//! counterweight: generated test cases, each labelled vulnerable or safe by
//! the project that generated them. Two of its suites are scored (see
//! [`SUITES`]): 2,740 Java servlets across eleven weakness classes and 1,230
//! Python Flask handlers across fourteen. Both are fetched rather than
//! vendored — they are GPL licensed — so this module reads whatever
//! `tools/fetch-external-benchmark.mjs` put on disk, and recognises the suite
//! from the ground-truth file the checkout carries.
//!
//! Two things about the result are worth stating before the number is:
//!
//! * **Coverage is derived from the shipped Java rules.** Categories with no
//!   matching rule are counted separately: scoring them as detection misses
//!   would blend absent rules with inaccurate ones. Rule coverage alone does
//!   not establish complete analysis of a category.
//! * **The Benchmark is built for interprocedural taint analysis.** Its test
//!   cases route a value from a request through helper methods and back. Every
//!   README caveat about this analysis being intraprocedural is exactly what
//!   this score measures the cost of.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Serialize;

/// One OWASP Benchmark suite: where its ground truth and cases live, and
/// which oxAudit language answers it.
#[derive(Debug)]
pub struct Suite {
    /// Stable identifier, as `tools/fetch-external-benchmark.mjs --suite` names it.
    pub id: &'static str,
    /// Recorded in every report; a baseline only compares with the same suite.
    pub name: &'static str,
    /// The language name the rule table uses.
    pub language: &'static str,
    /// Shown to people: "Java", "Python".
    pub display_language: &'static str,
    /// The ground-truth CSV, relative to the checkout.
    pub expectations: &'static str,
    /// The directory holding one file per case, relative to the checkout.
    pub cases: &'static str,
    /// The case files' extension.
    pub extension: &'static str,
    /// What a scan of the whole application would index for project context,
    /// as (directory relative to the checkout, extensions) pairs.
    pub index: &'static [(&'static str, &'static [&'static str])],
}

/// Every suite this module can score. A checkout is recognised by the first
/// suite whose ground-truth file it carries.
pub const SUITES: &[Suite] = &[
    Suite {
        id: "java",
        name: "OWASP Benchmark 1.2",
        language: "java",
        display_language: "Java",
        expectations: "expectedresults-1.2.csv",
        cases: "src/main/java/org/owasp/benchmark/testcode",
        extension: "java",
        // The servlets read algorithm names out of
        // `src/main/resources/benchmark.properties`, and a servlet that calls
        // `helpers/SeparateClassRequest.getTheValue` is scored with that
        // helper readable, as it would be in a scan of the whole application.
        index: &[
            ("src/main/resources", &["properties"]),
            ("src/main/java", &["java"]),
        ],
    },
    Suite {
        id: "python",
        name: "OWASP Benchmark for Python 0.1",
        language: "python",
        display_language: "Python",
        expectations: "expectedresults-0.1.csv",
        cases: "testcode",
        extension: "py",
        // The handlers import `helpers/`, and `app.py` wires them up.
        index: &[("", &["py", "properties"])],
    },
];

/// Which suite the checkout at `root` holds.
pub fn detect(root: &Path) -> Result<&'static Suite, ExternalError> {
    SUITES
        .iter()
        .find(|suite| root.join(suite.expectations).is_file())
        .ok_or_else(|| ExternalError::Missing(root.to_path_buf()))
}

/// One labelled test case.
#[derive(Debug, Clone)]
pub struct ExpectedCase {
    pub name: String,
    pub category: String,
    /// True when the generator planted a real vulnerability here.
    pub vulnerable: bool,
    pub cwe: u32,
}

#[derive(Debug)]
pub enum ExternalError {
    Missing(PathBuf),
    Unreadable(String),
    Malformed(String),
}

impl fmt::Display for ExternalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ExternalError::Missing(path) => write!(
                f,
                "no OWASP Benchmark at {}\n\nFetch it with:\n  node tools/fetch-external-benchmark.mjs [--suite java|python]",
                path.display()
            ),
            ExternalError::Unreadable(message) => write!(f, "{message}"),
            ExternalError::Malformed(message) => write!(f, "{message}"),
        }
    }
}

/// Which oxAudit CWE answers a Benchmark category.
///
/// Not an identity mapping, because the two vocabularies disagree in places
/// that are real rather than clerical: the Benchmark files weak hashes under
/// CWE-328 (reversible one-way hash) where oxAudit reports the broader
/// CWE-327 (broken crypto algorithm), and files predictable randomness under
/// CWE-330 (insufficiently random values) where oxAudit reports the narrower
/// CWE-338 (cryptographically weak PRNG). The Python suite files code
/// injection under CWE-94 where oxAudit's `eval`/`exec` rules report its
/// child CWE-95 (eval injection). Treating a near-miss as a miss would
/// understate accuracy for a naming difference.
const CWE_EQUIVALENTS: &[(u32, &[&str])] = &[
    (22, &["CWE-22"]),
    (78, &["CWE-78"]),
    (79, &["CWE-79"]),
    (89, &["CWE-89"]),
    (90, &["CWE-90"]),
    (94, &["CWE-94", "CWE-95"]),
    (327, &["CWE-327"]),
    (328, &["CWE-328", "CWE-327"]),
    (330, &["CWE-330", "CWE-338"]),
    (501, &["CWE-501"]),
    (502, &["CWE-502"]),
    (601, &["CWE-601"]),
    (611, &["CWE-611"]),
    (614, &["CWE-614"]),
    (643, &["CWE-643"]),
];

fn accepts(benchmark_cwe: u32, reported: &str) -> bool {
    CWE_EQUIVALENTS
        .iter()
        .find(|(cwe, _)| *cwe == benchmark_cwe)
        .is_some_and(|(_, accepted)| accepted.contains(&reported))
}

/// Does oxAudit carry any `language` rule that could answer this category?
///
/// Asked of the rule table rather than hard-coded, so adding a Java LDAP rule
/// moves a category from "not covered" to "covered" without editing this file
/// — and so the coverage line can never drift from what actually ships.
fn covered(language: &str, benchmark_cwe: u32) -> bool {
    crate::scanners::patterns::SOURCE_RULES.iter().any(|rule| {
        rule.languages.contains(&language)
            && !rule.cwe.is_empty()
            && accepts(benchmark_cwe, rule.cwe)
    })
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Counts {
    pub true_positives: u32,
    pub false_positives: u32,
    pub true_negatives: u32,
    pub false_negatives: u32,
}

impl Counts {
    fn record(&mut self, vulnerable: bool, flagged: bool) {
        match (vulnerable, flagged) {
            (true, true) => self.true_positives += 1,
            (true, false) => self.false_negatives += 1,
            (false, true) => self.false_positives += 1,
            (false, false) => self.true_negatives += 1,
        }
    }

    pub fn cases(&self) -> u32 {
        self.true_positives + self.false_positives + self.true_negatives + self.false_negatives
    }

    /// Of everything reported here, how much was real?
    pub fn precision(&self) -> Option<f64> {
        let flagged = self.true_positives + self.false_positives;
        (flagged > 0).then(|| f64::from(self.true_positives) / f64::from(flagged))
    }

    /// True positive rate — of everything real, how much was reported?
    pub fn recall(&self) -> Option<f64> {
        let real = self.true_positives + self.false_negatives;
        (real > 0).then(|| f64::from(self.true_positives) / f64::from(real))
    }

    /// False positive rate — of everything safe, how much was reported anyway?
    pub fn false_positive_rate(&self) -> Option<f64> {
        let safe = self.false_positives + self.true_negatives;
        (safe > 0).then(|| f64::from(self.false_positives) / f64::from(safe))
    }

    /// The Benchmark's own score: recall minus false positive rate.
    ///
    /// Zero is what guessing achieves — a tool that flags everything scores the
    /// same as one that flags nothing. That is the point of the metric, and it
    /// is why recall alone is not a result.
    pub fn youden_index(&self) -> Option<f64> {
        Some(self.recall()? - self.false_positive_rate()?)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryScore {
    pub category: String,
    pub cwe: u32,
    /// False when oxAudit has no rule in the suite's language for this
    /// weakness class at all.
    pub covered: bool,
    #[serde(flatten)]
    pub counts: Counts,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExternalReport {
    pub suite: String,
    /// The language whose rules answer the suite, as shown to people.
    pub language: String,
    pub cases: u32,
    /// Totals over the categories oxAudit has rules for.
    pub covered_totals: Counts,
    /// Totals over the categories it does not, kept separate so an average
    /// cannot quietly blend "wrong" with "absent".
    pub uncovered_totals: Counts,
    pub categories: Vec<CategoryScore>,
    pub runtime_ms: u64,
}

/// Read the ground-truth CSV of the suite at `root`.
pub fn load_expectations(root: &Path) -> Result<Vec<ExpectedCase>, ExternalError> {
    let csv = root.join(detect(root)?.expectations);
    let text = std::fs::read_to_string(&csv).map_err(|error| {
        ExternalError::Unreadable(format!("cannot read {}: {error}", csv.display()))
    })?;

    let mut cases = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        // The first line is a header carrying the suite version as a comment.
        // Its field count differs between suites, which is why it is skipped
        // before the fields are counted.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split(',').map(str::trim).collect();
        if fields.len() < 4 {
            return Err(ExternalError::Malformed(format!(
                "{}:{}: expected 4 fields, found {}",
                csv.display(),
                index + 1,
                fields.len()
            )));
        }
        let cwe = fields[3].parse::<u32>().map_err(|_| {
            ExternalError::Malformed(format!(
                "{}:{}: {:?} is not a CWE number",
                csv.display(),
                index + 1,
                fields[3]
            ))
        })?;
        let vulnerable = match fields[2].to_ascii_lowercase().as_str() {
            "true" => true,
            "false" => false,
            other => {
                return Err(ExternalError::Malformed(format!(
                    "{}:{}: {other:?} is not a true/false label",
                    csv.display(),
                    index + 1
                )))
            }
        };
        cases.push(ExpectedCase {
            name: fields[0].to_string(),
            category: fields[1].to_string(),
            vulnerable,
            cwe,
        });
    }

    if cases.is_empty() {
        return Err(ExternalError::Malformed(format!(
            "{} contained no test cases",
            csv.display()
        )));
    }
    Ok(cases)
}

/// Every file under `directory` with one of `extensions`, sorted. Symbolic
/// links are not followed, so the walk stays inside the benchmark checkout,
/// and `.git` is skipped.
fn files_under(directory: &Path, extensions: &[&str]) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(current) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if kind.is_dir() {
                if entry.file_name() != ".git" {
                    pending.push(path);
                }
            } else if kind.is_file()
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| extensions.contains(&ext))
            {
                found.push(path);
            }
        }
    }
    found.sort();
    found
}

/// Score every labelled case by running the real scanner over its source.
pub fn score(root: &Path, cases: &[ExpectedCase]) -> Result<ExternalReport, ExternalError> {
    let started = std::time::Instant::now();
    let suite = detect(root)?;
    let sources = root.join(suite.cases);
    if !sources.is_dir() {
        return Err(ExternalError::Missing(root.to_path_buf()));
    }

    // The cases are part of an application, and a real scan indexes the whole
    // application for project context: configuration values and the helpers
    // the cases call. This indexes the same thing for the same reason.
    let indexed: Vec<PathBuf> = suite
        .index
        .iter()
        .flat_map(|(directory, extensions)| files_under(&root.join(directory), extensions))
        .collect();
    let config = crate::scanners::config_values::ProjectConfig::from_paths(
        indexed.iter().map(PathBuf::as_path),
    );

    let mut per_category: BTreeMap<String, CategoryScore> = BTreeMap::new();

    for case in cases {
        let file = format!("{}.{}", case.name, suite.extension);
        let path = sources.join(&file);
        if !path.exists() {
            return Err(ExternalError::Missing(path));
        }
        let outcome = crate::scanners::scan_file_in_project(
            &path, &file, // The generated cases are a few kilobytes; this is headroom.
            1024, false, true, &config,
        );
        let flagged = outcome.findings.iter().any(|finding| {
            finding
                .cwe
                .as_deref()
                .is_some_and(|cwe| accepts(case.cwe, cwe))
        });

        let entry = per_category
            .entry(case.category.clone())
            .or_insert_with(|| CategoryScore {
                category: case.category.clone(),
                cwe: case.cwe,
                covered: covered(suite.language, case.cwe),
                counts: Counts::default(),
            });
        entry.counts.record(case.vulnerable, flagged);
    }

    let mut covered_totals = Counts::default();
    let mut uncovered_totals = Counts::default();
    for score in per_category.values() {
        let totals = if score.covered {
            &mut covered_totals
        } else {
            &mut uncovered_totals
        };
        totals.true_positives += score.counts.true_positives;
        totals.false_positives += score.counts.false_positives;
        totals.true_negatives += score.counts.true_negatives;
        totals.false_negatives += score.counts.false_negatives;
    }

    Ok(ExternalReport {
        suite: suite.name.to_string(),
        language: suite.display_language.to_string(),
        cases: cases.len() as u32,
        covered_totals,
        uncovered_totals,
        categories: per_category.into_values().collect(),
        runtime_ms: started.elapsed().as_millis() as u64,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a miniature corpus shaped like the real one.
    ///
    /// The real Benchmark is 239MB and fetched on demand, so it cannot be a
    /// test dependency. What these tests cover is the scoring arithmetic and
    /// the CSV contract, which is where a silent mistake would misreport a
    /// published number.
    fn corpus(cases: &[(&str, &str, bool, u32, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("temporary corpus");
        let sources = dir
            .path()
            .join("src/main/java/org/owasp/benchmark/testcode");
        std::fs::create_dir_all(&sources).expect("source tree");
        let mut csv = String::from("# test name, category, real vulnerability, cwe\n");
        for (name, category, vulnerable, cwe, body) in cases {
            csv.push_str(&format!("{name},{category},{vulnerable},{cwe}\n"));
            std::fs::write(sources.join(format!("{name}.java")), body).expect("case source");
        }
        std::fs::write(dir.path().join("expectedresults-1.2.csv"), csv).expect("csv");
        dir
    }

    const VULNERABLE_EXEC: &str =
        "class T { void f(javax.servlet.http.HttpServletRequest request) throws Exception {\n\
         String cmd = request.getParameter(\"c\");\n\
         Runtime.getRuntime().exec(cmd);\n} }\n";
    const SAFE_EXEC: &str =
        "class T { void f() throws Exception {\n Runtime.getRuntime().exec(\"ls -la\");\n} }\n";

    #[test]
    fn a_reported_vulnerability_counts_as_a_true_positive() {
        let dir = corpus(&[("BenchmarkTest00001", "cmdi", true, 78, VULNERABLE_EXEC)]);
        let cases = load_expectations(dir.path()).expect("expectations");
        let report = score(dir.path(), &cases).expect("score");
        assert_eq!(report.covered_totals.true_positives, 1);
        assert_eq!(report.covered_totals.false_negatives, 0);
    }

    #[test]
    fn a_safe_case_left_alone_counts_as_a_true_negative() {
        let dir = corpus(&[("BenchmarkTest00002", "cmdi", false, 78, SAFE_EXEC)]);
        let cases = load_expectations(dir.path()).expect("expectations");
        let report = score(dir.path(), &cases).expect("score");
        assert_eq!(report.covered_totals.true_negatives, 1);
        assert_eq!(report.covered_totals.false_positives, 0);
    }

    #[test]
    fn categories_without_a_rule_are_counted_apart() {
        // An absent rule is a coverage fact, not an accuracy one. Folding
        // XPath injection into the headline would report oxAudit as inaccurate
        // about something it never claimed to detect.
        let dir = corpus(&[
            ("BenchmarkTest00001", "cmdi", true, 78, VULNERABLE_EXEC),
            // CWE-1004 is not a category the Benchmark scores and oxAudit
            // has no rule for it, so it stands in for "no rule" now that every
            // category the Benchmark does score has one.
            ("BenchmarkTest00003", "httponly", true, 1004, "class T {}\n"),
        ]);
        let cases = load_expectations(dir.path()).expect("expectations");
        let report = score(dir.path(), &cases).expect("score");
        assert_eq!(report.covered_totals.cases(), 1);
        assert_eq!(report.uncovered_totals.cases(), 1);
        assert_eq!(report.uncovered_totals.false_negatives, 1);
        let uncovered = report
            .categories
            .iter()
            .find(|score| score.category == "httponly")
            .expect("httponly scored");
        assert!(!uncovered.covered);
    }

    #[test]
    fn the_youden_index_is_zero_for_a_tool_that_cannot_discriminate() {
        // Flagging everything and flagging nothing both score zero. This is
        // why recall alone is not reported as the result.
        let flag_all = Counts {
            true_positives: 10,
            false_positives: 10,
            true_negatives: 0,
            false_negatives: 0,
        };
        assert_eq!(flag_all.youden_index(), Some(0.0));
        let flag_none = Counts {
            true_positives: 0,
            false_positives: 0,
            true_negatives: 10,
            false_negatives: 10,
        };
        assert_eq!(flag_none.youden_index(), Some(0.0));
    }

    #[test]
    fn a_near_miss_cwe_is_accepted_rather_than_scored_as_wrong() {
        // The Benchmark files weak hashes under CWE-328 and oxAudit reports
        // CWE-327; predictable randomness is CWE-330 there and CWE-338 here.
        // Both are naming differences, not disagreements about the finding.
        assert!(accepts(328, "CWE-327"));
        assert!(accepts(330, "CWE-338"));
        assert!(accepts(94, "CWE-95"));
        assert!(!accepts(89, "CWE-78"));
    }

    #[test]
    fn coverage_is_read_from_the_rule_table_not_hard_coded() {
        // So that adding a Java LDAP rule moves the category without anyone
        // remembering to edit this file.
        // Every category the Benchmark scores now has a rule, and each of
        // these moved from uncovered to covered without this file being
        // edited — which is the point of reading the rule table.
        for cwe in [22, 78, 79, 89, 90, 327, 328, 330, 501, 614, 643] {
            assert!(covered("java", cwe), "CWE-{cwe} should have a Java rule");
        }
        // A weakness oxAudit carries no rule for still reads as uncovered, so
        // the lookup is discriminating rather than answering yes to anything.
        assert!(!covered("java", 1004), "oxAudit has no HttpOnly rule");
        // Coverage is per language: a Java rule does not cover a Python case.
        assert!(covered("java", 501));
        assert!(
            !covered("python", 501),
            "oxAudit has no Python trust-boundary rule"
        );
        // Python now covers LDAP (CWE-90), XPath (CWE-643), and insecure cookie (CWE-614).
        for cwe in [90, 614, 643] {
            assert!(
                covered("python", cwe),
                "CWE-{cwe} should have a Python rule"
            );
        }
    }

    /// Build a miniature Python suite shaped like the real one.
    fn python_corpus(cases: &[(&str, &str, bool, u32, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("temporary corpus");
        let sources = dir.path().join("testcode");
        std::fs::create_dir_all(&sources).expect("source tree");
        let mut csv = String::from(
            "# test name, category, real vulnerability, cwe, Benchmark version: 0.1, 2026-01-9\n",
        );
        for (name, category, vulnerable, cwe, body) in cases {
            csv.push_str(&format!("{name},{category},{vulnerable},{cwe}\n"));
            std::fs::write(sources.join(format!("{name}.py")), body).expect("case source");
        }
        std::fs::write(dir.path().join("expectedresults-0.1.csv"), csv).expect("csv");
        dir
    }

    #[test]
    fn a_python_checkout_is_scored_as_the_python_suite_with_python_rules() {
        let dir = python_corpus(&[
            (
                "BenchmarkTest00001",
                "codeinj",
                true,
                94,
                "from flask import request\n\ndef f():\n    eval(request.args.get('x'))\n",
            ),
            (
                "BenchmarkTest00002",
                "codeinj",
                false,
                94,
                "def f():\n    return 1\n",
            ),
            (
                "BenchmarkTest00003",
                "trustbound",
                true,
                501,
                "def f():\n    return 1\n",
            ),
        ]);
        assert_eq!(detect(dir.path()).expect("suite").id, "python");
        let cases = load_expectations(dir.path()).expect("expectations");
        let report = score(dir.path(), &cases).expect("score");
        assert_eq!(report.suite, "OWASP Benchmark for Python 0.1");
        assert_eq!(report.language, "Python");
        let codeinj = report
            .categories
            .iter()
            .find(|score| score.category == "codeinj")
            .expect("codeinj scored");
        // CWE-95 eval findings answer the suite's CWE-94 category.
        assert!(codeinj.covered);
        assert_eq!(codeinj.counts.true_positives, 1);
        assert_eq!(codeinj.counts.true_negatives, 1);
        assert_eq!(report.uncovered_totals.false_negatives, 1);
    }

    #[test]
    fn the_java_suite_keeps_its_name_so_existing_baselines_still_compare() {
        let dir = corpus(&[("BenchmarkTest00001", "cmdi", true, 78, VULNERABLE_EXEC)]);
        assert_eq!(detect(dir.path()).expect("suite").id, "java");
        let cases = load_expectations(dir.path()).expect("expectations");
        let report = score(dir.path(), &cases).expect("score");
        assert_eq!(report.suite, "OWASP Benchmark 1.2");
        assert_eq!(report.language, "Java");
    }

    #[test]
    fn a_missing_corpus_says_how_to_fetch_it() {
        let dir = tempfile::tempdir().expect("empty directory");
        let error = load_expectations(dir.path()).expect_err("no corpus");
        assert!(error.to_string().contains("fetch-external-benchmark"));
    }

    #[test]
    fn a_corrupted_truth_label_is_malformed_not_a_safe_case() {
        let dir = tempfile::tempdir().expect("corpus dir");
        let csv = dir.path().join("expectedresults-1.2.csv");
        // Anything but true or false used to score as a safe case, so a
        // corrupted label turned real findings into false positives.
        std::fs::write(
            &csv,
            "# suite version 1.2\nBenchmarkTest00001,cmdi,tru,78\n",
        )
        .expect("write expectations");
        let error = load_expectations(dir.path()).expect_err("corrupted label");
        assert!(
            error.to_string().contains("not a true/false label"),
            "{error}"
        );

        for (label, expected) in [("True", true), ("FALSE", false)] {
            std::fs::write(
                &csv,
                format!("# suite version 1.2\nBenchmarkTest00001,cmdi,{label},78\n"),
            )
            .expect("write expectations");
            let cases = load_expectations(dir.path()).expect("valid label");
            assert_eq!(cases[0].vulnerable, expected, "{label}");
        }
    }
}
