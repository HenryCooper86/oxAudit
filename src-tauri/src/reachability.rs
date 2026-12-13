//! Direct-usage reachability: does the project's own code reference a
//! vulnerable package?
//!
//! A package sitting in a lockfile is *present*; a package the project's
//! source imports is *in use*. The second is the stronger triage signal, so
//! the dependency scan builds one usage index from the scanned project's
//! source files and asks it about every vulnerable package.
//!
//! What it can and cannot say is stated precisely, because overstating either
//! direction costs more than the signal is worth:
//!
//! - `Some(true)` — project source references this package. Direct usage is
//!   *confirmed*, whatever else the graph does.
//! - `Some(false)` — the ecosystem's import forms map exactly to package
//!   names (npm, Go), the index is complete, and none reference this
//!   package. This does **not** mean the package is unreachable: a
//!   transitive dependency can load it without any import in this project.
//! - `None` — nothing is said in either direction: the ecosystem's imports
//!   do not map to package names (Maven, NuGet), or the mapping is not
//!   authoritative (PyPI, RubyGems, crates.io and Packagist all allow a
//!   distribution to import under a different name), or the index is
//!   incomplete.

use std::collections::{BTreeSet, HashMap};

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};

/// The answer for one vulnerable package.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DirectUsage {
    /// See the module docs: `true` confirms direct use, `false` means the
    /// ecosystem was mapped and no reference was found, `null` means the
    /// ecosystem cannot be mapped from source imports.
    pub referenced: Option<bool>,
    /// Source files that reference the package (0 when not referenced).
    #[serde(default)]
    pub referenced_files: usize,
    /// One referencing file, for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub example_file: Option<String>,
}

/// Which ecosystems have a mapping from source imports to package names.
pub fn mappable(ecosystem: &str) -> bool {
    matches!(
        ecosystem,
        "npm"
            | "PyPI"
            | "crates.io"
            | "Go"
            | "RubyGems"
            | "Packagist"
            | "Maven"
            | "NuGet"
            | "Hex"
            | "Pub"
    )
}

/// Which ecosystems a "no reference found" can be stated for: only those
/// where an import spells the package name itself. Everywhere else a package
/// may import under a different name than it distributes as, so a miss is
/// unknown, never absent.
fn negative_sound(ecosystem: &str) -> bool {
    matches!(ecosystem, "npm" | "Go" | "Pub")
}

/// One scanned project's worth of references, keyed `ecosystem \0 canonical-name`.
#[derive(Default)]
pub struct UsageIndex {
    references: HashMap<String, PackageUsage>,
    complete: bool,
    /// The project's Rust sources, kept for literal affected-function path
    /// matching (docs/reachability-scoping.md). Bounded with the same
    /// file-count/size budgets as the import index.
    rust_sources: Vec<String>,
    /// Go module paths a `/vN` import cannot rule out: the segment is a module
    /// boundary under semantic import versioning, but can also be an ordinary
    /// sub-directory of the unversioned module. `lookup` reports these as
    /// unknown, never as "not referenced".
    go_ambiguous: BTreeSet<String>,
}

#[derive(Default)]
struct PackageUsage {
    files: BTreeSet<String>,
}

impl UsageIndex {
    /// Build an index over one project's own source, walking with the same
    /// collection policy a scan uses. Bounded so a hundred-thousand-file
    /// monorepo does not pay a second full source scan; best-effort by
    /// construction — a walk or read failure simply leaves answers unmapped,
    /// never guessed.
    pub fn for_project(root: &std::path::Path, ignored_dirs: &[String]) -> Self {
        const MAX_FILES: usize = 5_000;
        const MAX_FILE_BYTES: u64 = 256 * 1024;
        let collection = match crate::fs_utils::collect_source_files_bounded(
            root,
            crate::fs_utils::CollectFilesOptions {
                project_root: root,
                include_git: false,
                follow_symlinks: false,
                extra_ignored: ignored_dirs,
            },
            crate::fs_utils::CollectionBudget::default(),
            None,
        ) {
            Ok(collection) => collection,
            Err(_) => return Self::default(),
        };
        let mut complete = collection.skipped == 0 && collection.files.len() <= MAX_FILES;
        let mut entries = Vec::new();
        for file in collection.files.into_iter().take(MAX_FILES) {
            let Some(language) = crate::fs_utils::detect_language(&file.canonical_path) else {
                continue;
            };
            if !matches!(
                language,
                "javascript"
                    | "python"
                    | "rust"
                    | "go"
                    | "ruby"
                    | "php"
                    | "java"
                    | "kotlin"
                    | "csharp"
                    | "elixir"
                    | "dart"
            ) {
                continue;
            }
            if let Some(content) =
                crate::fs_utils::read_text_file(&file.canonical_path, MAX_FILE_BYTES)
            {
                entries.push((
                    file.project_relative_path
                        .to_string_lossy()
                        .replace('\\', "/"),
                    content,
                ));
            } else {
                complete = false;
            }
        }
        let mut index = Self::build(&entries);
        index.complete = complete;
        index.rust_sources = entries
            .iter()
            .filter(|(path, _)| path.ends_with(".rs"))
            .map(|(_, content)| strip_rust_comments_and_strings(content))
            .collect();
        index
    }

    /// Build an index from `(path, content)` pairs of the project's source
    /// files. Files that do not look like a mapped language contribute
    /// nothing; no error is possible because a reference found in one file
    /// must not fail the scan for another.
    pub fn build(entries: &[(String, String)]) -> Self {
        let mut index = UsageIndex {
            complete: true,
            rust_sources: entries
                .iter()
                .filter(|(path, _)| path.ends_with(".rs"))
                .map(|(_, content)| strip_rust_comments_and_strings(content))
                .collect(),
            ..UsageIndex::default()
        };
        for (path, content) in entries {
            let cleaned = strip_comments(path, content);
            let extracted = extract(&cleaned);
            for (ecosystem, references) in extracted.references {
                for reference in references {
                    index
                        .references
                        .entry(key(ecosystem, &reference))
                        .or_default()
                        .files
                        .insert(path.clone());
                }
            }
            index.go_ambiguous.extend(extracted.go_ambiguous);
        }
        index
    }

    /// Which of an advisory's affected functions this project's own Rust
    /// sources reference by literal path (`crate::function` text covers call
    /// sites and `use` lines). Literal matching, not a call graph; both
    /// error directions are stated in docs/reachability-scoping.md.
    pub fn referenced_functions(&self, functions: &[String]) -> Vec<String> {
        functions
            .iter()
            .filter(|function| {
                let function = function.trim();
                !function.is_empty()
                    && self
                        .rust_sources
                        .iter()
                        .any(|source| source.contains(function))
            })
            .cloned()
            .collect()
    }

    /// The direct-usage answer for one package.
    pub fn lookup(&self, ecosystem: &str, package_name: &str) -> DirectUsage {
        // Go's standard library is imported by package path (`net/http`),
        // and the toolchain is not imported at all: neither maps to a
        // module, so "not referenced" would be a false statement.
        if ecosystem == "Go" && matches!(package_name, "stdlib" | "toolchain") {
            return DirectUsage {
                referenced: None,
                referenced_files: 0,
                example_file: None,
            };
        }
        match canonical_candidates(ecosystem, package_name).and_then(|candidates| {
            candidates
                .iter()
                .find_map(|candidate| self.references.get(&key(ecosystem, candidate)))
        }) {
            Some(usage) => DirectUsage {
                referenced: Some(true),
                referenced_files: usage.files.len(),
                example_file: usage.files.iter().next().cloned(),
            },
            None => {
                // A Go name that is a parent of a `/vN` import is ambiguous:
                // the `/vN` segment may be a module boundary (parent unused) or
                // a plain sub-directory (parent used), and one import cannot
                // tell them apart. Report unknown rather than not-referenced.
                let ambiguous = canonical_candidates(ecosystem, package_name)
                    .map(|candidates| {
                        candidates
                            .iter()
                            .any(|candidate| self.go_ambiguous.contains(candidate))
                    })
                    .unwrap_or(false);
                DirectUsage {
                    referenced: (self.complete && negative_sound(ecosystem) && !ambiguous)
                        .then_some(false),
                    referenced_files: 0,
                    example_file: None,
                }
            }
        }
    }
}

fn key(ecosystem: &str, name: &str) -> String {
    format!("{ecosystem}\0{name}")
}

/// The spelling extraction stores for one ecosystem, so lookup and build can
/// only disagree by accident. `None` = not mapped (Maven, NuGet, …).
fn canonical_name(ecosystem: &str, package_name: &str) -> Option<String> {
    match ecosystem {
        "npm" | "Pub" => Some(package_name.to_ascii_lowercase()),
        // Package names and imports disagree about `-` and `_` in these ecosystems.
        "PyPI" | "crates.io" | "RubyGems" | "Hex" => {
            Some(package_name.to_ascii_lowercase().replace('-', "_"))
        }
        "Go" => Some(package_name.to_string()),
        // Composer names are vendor/package; PHP namespaces use backslashes.
        "Packagist" => Some(package_name.to_ascii_lowercase().replace('/', "\\")),
        // Maven coordinates `groupId:artifactId` map to Java/Kotlin `import groupId.*`.
        "Maven" => {
            let group = package_name.split(':').next().unwrap_or(package_name);
            (package_name.contains(':') && !group.is_empty()).then(|| group.to_ascii_lowercase())
        }
        // NuGet package names map directly onto C#/F# `using Namespace.Prefix;`.
        "NuGet" => Some(package_name.to_ascii_lowercase()),
        _ => None,
    }
}

/// Every index key a package can legitimately match under.
///
/// The special case is Packagist's `vendor/vendor` convention: `monolog/monolog`
/// owns the `Monolog\…` namespace, so `use Monolog\Logger;` is a use of the
/// package even though the namespace prefix is only one segment deep. The bare
/// vendor prefix counts only when vendor and package are the same name, or
/// `use Illuminate\Foundation\…` would credit `illuminate/support`.
fn canonical_candidates(ecosystem: &str, package_name: &str) -> Option<Vec<String>> {
    let canonical = canonical_name(ecosystem, package_name)?;
    if ecosystem != "Packagist" {
        return Some(vec![canonical]);
    }
    let mut candidates = vec![canonical.clone()];
    if let Some((vendor, package)) = canonical.split_once('\\') {
        if vendor == package {
            candidates.push(vendor.to_string());
        }
    }
    Some(candidates)
}

// ---------------------------------------------------------------------------
// extraction
// ---------------------------------------------------------------------------

/// Every package reference in one file, per ecosystem, in canonical form,
/// plus the Go module paths that a `/vN` import leaves ambiguous.
struct Extracted {
    references: Vec<(&'static str, Vec<String>)>,
    go_ambiguous: Vec<String>,
}

/// Strip line and block comments (preserving quoted string literals needed by
/// import statements like `import "pkg"` or `require("pkg")`) so commented-out
/// imports do not trigger false-positive direct-usage reachability.
fn strip_comments(path: &str, source: &str) -> String {
    let hash_comments = path.ends_with(".py")
        || path.ends_with(".rb")
        || path.ends_with(".php")
        || path.ends_with(".ex")
        || path.ends_with(".exs");
    let slash_comments = !path.ends_with(".py") && !path.ends_with(".rb");
    let single_quote_str = !path.ends_with(".rs");
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut in_str: Option<u8> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = in_str {
            out.push(b as char);
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if b == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'`') || (single_quote_str && b == b'\'') {
            in_str = Some(b);
            out.push(b as char);
            i += 1;
            continue;
        }
        if slash_comments && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if slash_comments && b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push(' ');
            continue;
        }
        if hash_comments && b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if let Some(ch) = source[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

/// Strip comments AND double-quoted string literals from Rust source before
/// matching RustSec affected function paths so log messages and doc comments
/// do not falsely mark an advisory function as referenced.
fn strip_rust_comments_and_strings(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut block_depth = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if block_depth > 0 {
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
                out.push(' ');
            } else {
                if b == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if in_str {
            if b == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else if b == b'"' {
                in_str = false;
                i += 1;
                out.push(' ');
            } else {
                if b == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if let Some(ch) = source[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn extract(content: &str) -> Extracted {
    let (go_referenced, go_ambiguous) = go_references(content);
    Extracted {
        references: vec![
            ("npm", npm_references(content)),
            ("PyPI", pypi_references(content)),
            ("crates.io", cargo_references(content)),
            ("Go", go_referenced),
            ("RubyGems", rubygems_references(content)),
            ("Packagist", composer_references(content)),
            ("Maven", maven_references(content)),
            ("NuGet", nuget_references(content)),
            ("Hex", hex_references(content)),
            ("Pub", pub_references(content)),
        ],
        go_ambiguous,
    }
}

static JAVA_IMPORT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^\s*import\s+(?:static\s+)?([a-zA-Z_][\w]*(?:\.[a-zA-Z_][\w]*)+)")
        .expect("valid")
});
static CS_USING: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^\s*(?:global\s+)?using\s+(?:static\s+)?(?:[a-zA-Z_]\w*\s*=\s*)?([a-zA-Z_][\w]*(?:\.[a-zA-Z_][\w]*)*)\s*;")
        .expect("valid")
});
static EX_IMPORT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^\s*(?:alias|import|use)\s+([A-Z][A-Za-z0-9_]*)(?:\.[A-Z][A-Za-z0-9_]*)*")
        .expect("valid")
});
static DART_IMPORT: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?m)^\s*(?:import|export)\s+['"]package:([a-zA-Z_]\w*)/"#).expect("valid")
});

/// Emit every multi-segment Java/Kotlin package prefix so `import org.apache.logging.log4j.Logger;`
/// matches Maven groupId `org.apache.logging.log4j`.
fn maven_references(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for captures in JAVA_IMPORT.captures_iter(content) {
        let Some(path) = captures.get(1) else {
            continue;
        };
        let segments: Vec<&str> = path.as_str().split('.').collect();
        for len in 2..=segments.len() {
            out.push(segments[..len].join(".").to_ascii_lowercase());
        }
    }
    out
}

/// Emit every namespace prefix from C# `using Foo.Bar.Baz;` directives.
fn nuget_references(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for captures in CS_USING.captures_iter(content) {
        let Some(ns) = captures.get(1) else {
            continue;
        };
        let segments: Vec<&str> = ns.as_str().split('.').collect();
        for len in 1..=segments.len() {
            out.push(segments[..len].join(".").to_ascii_lowercase());
        }
    }
    out
}

/// Map Elixir top-level CamelCase module roots (`Phoenix.LiveView` -> `phoenix`,
/// `Jason` -> `jason`, `Plug.Conn` -> `plug`) to Hex package names.
fn hex_references(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for captures in EX_IMPORT.captures_iter(content) {
        let Some(root) = captures.get(1) else {
            continue;
        };
        // Convert CamelCase to snake_case to match Hex package naming.
        let mut snake = String::new();
        for (idx, ch) in root.as_str().chars().enumerate() {
            if ch.is_ascii_uppercase() && idx > 0 {
                snake.push('_');
            }
            snake.push(ch.to_ascii_lowercase());
        }
        out.push(snake);
    }
    out
}

/// Dart `import 'package:<pkg>/...';` names the exact Pub package.
fn pub_references(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for captures in DART_IMPORT.captures_iter(content) {
        if let Some(pkg) = captures.get(1) {
            out.push(pkg.as_str().to_ascii_lowercase());
        }
    }
    out
}

static FROM_SPECIFIER: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\bfrom\s+["']([^"']+)["']"#).expect("valid"));
static BARE_IMPORT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\bimport\s+["']([^"']+)["']"#).expect("valid"));
static REQUIRE_CALL: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\brequire\s*\(\s*["']([^"']+)["']\s*\)"#).expect("valid"));
static DYNAMIC_IMPORT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\bimport\s*\(\s*["']([^"']+)["']\s*\)"#).expect("valid"));

/// The package a JS/TS module specifier names: the bare name, or the scope
/// plus name for `@scope/name`. Relative specifiers name no package.
fn npm_package(specifier: &str) -> Option<String> {
    if specifier.starts_with('.') || specifier.starts_with('/') || specifier.is_empty() {
        return None;
    }
    let mut segments = specifier.split('/');
    let first = segments.next().unwrap_or_default();
    let package = if first.starts_with('@') {
        let second = segments.next().unwrap_or_default();
        if second.is_empty() {
            return None;
        }
        format!("{first}/{second}")
    } else {
        first.to_string()
    };
    Some(package.to_ascii_lowercase())
}

fn npm_references(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pattern in [
        FROM_SPECIFIER.captures_iter(content),
        BARE_IMPORT.captures_iter(content),
        REQUIRE_CALL.captures_iter(content),
        DYNAMIC_IMPORT.captures_iter(content),
    ] {
        for captures in pattern {
            if let Some(package) = captures.get(1).and_then(|m| npm_package(m.as_str())) {
                out.push(package);
            }
        }
    }
    out
}

static PY_IMPORT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*import\s+([\w.]+)").expect("valid"));
static PY_FROM: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*from\s+([\w.]+)\s+import").expect("valid"));

/// PyPI names and imports disagree about `-` and `_`: the package is
/// `requests-cache` and the import is `requests_cache`. Canonicalising both
/// to the underscore spelling makes either reference the other.
fn pypi_references(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pattern in [
        PY_IMPORT.captures_iter(content),
        PY_FROM.captures_iter(content),
    ] {
        for captures in pattern {
            let Some(module) = captures.get(1) else {
                continue;
            };
            let module = module.as_str();
            if module.starts_with('.') {
                continue; // relative import names no package
            }
            let package = module.split('.').next().unwrap_or_default();
            if !package.is_empty() {
                out.push(package.to_ascii_lowercase().replace('-', "_"));
            }
        }
    }
    out
}

static RS_USE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*use\s+([a-zA-Z_]\w*)").expect("valid"));
static RS_EXTERN: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"(?m)^\s*extern\s+crate\s+([a-zA-Z_]\w*)").expect("valid"));

/// Crates and imports disagree about `-` and `_` exactly as PyPI does, so the
/// same canonical form applies. `use crate::`, `use self::` and `use super::`
/// are paths inside the project, not crates.
fn cargo_references(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for captures in RS_USE
        .captures_iter(content)
        .chain(RS_EXTERN.captures_iter(content))
    {
        let Some(name) = captures.get(1) else {
            continue;
        };
        let name = name.as_str();
        if matches!(name, "crate" | "self" | "super") {
            continue;
        }
        out.push(name.to_ascii_lowercase().replace('-', "_"));
    }
    out
}

static GO_SINGLE_IMPORT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?m)^\s*import\s+(?:[\w.]+\s+)?"([^"]+)""#).expect("valid"));
static GO_IMPORT_BLOCK: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"(?s)\bimport\s*\(([^)]*)\)"#).expect("valid"));
static GO_QUOTED: Lazy<Regex> = Lazy::new(|| Regex::new(r#""([^"]+)""#).expect("valid"));

/// Every Go import path in one file, verbatim: `import "a/b"` and the quoted
/// members of a parenthesised `import (...)` block.
fn go_imports(content: &str) -> Vec<String> {
    let mut imports = Vec::new();
    for captures in GO_SINGLE_IMPORT.captures_iter(content) {
        if let Some(path) = captures.get(1) {
            imports.push(path.as_str().to_string());
        }
    }
    for captures in GO_IMPORT_BLOCK.captures_iter(content) {
        if let Some(block) = captures.get(1) {
            for quoted in GO_QUOTED.captures_iter(block.as_str()) {
                if let Some(path) = quoted.get(1) {
                    imports.push(path.as_str().to_string());
                }
            }
        }
    }
    imports
}

fn go_references(content: &str) -> (Vec<String>, Vec<String>) {
    let mut referenced = Vec::new();
    let mut ambiguous = Vec::new();
    for path in go_imports(content) {
        // Prefixes start at the module root: for a `/vN` path that is the
        // boundary itself, so nothing above it is credited. The parent
        // prefixes are still recorded as ambiguous, because `/vN` is a module
        // boundary only when the module is versioned that way; without go.mod
        // evidence it can be an ordinary sub-directory of the unversioned
        // module, so asserting the parent is unused would overstate the index.
        match semantic_import_root_end(&path) {
            Some(boundary) => {
                referenced.extend(prefixes_from(&path, boundary));
                let mut parents = prefixes_from(&path[..boundary], 0);
                parents.pop();
                ambiguous.extend(parents);
            }
            None => referenced.extend(prefixes_from(&path, 0)),
        }
    }
    (referenced, ambiguous)
}

static RB_REQUIRE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\brequire\s+["']([^"']+)["']"#).expect("valid"));
static RB_GEM: Lazy<Regex> =
    Lazy::new(|| Regex::new(r#"\bgem\s+["']([^"']+)["']"#).expect("valid"));

/// `require "x/y"` names the gem `x` by convention, and a `gem "x"` entry in
/// the Gemfile is a direct declaration. The `-`/`_` spelling disagreement is
/// handled the same way as PyPI and Cargo.
fn rubygems_references(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for pattern in [
        RB_REQUIRE.captures_iter(content),
        RB_GEM.captures_iter(content),
    ] {
        for captures in pattern {
            let Some(requirement) = captures.get(1) else {
                continue;
            };
            let gem = requirement.as_str().split('/').next().unwrap_or_default();
            if !gem.is_empty() {
                out.push(gem.to_ascii_lowercase().replace('-', "_"));
            }
        }
    }
    out
}

static PHP_USE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\buse\s+\\?([A-Za-z_][\w\\]*)\s*;").expect("valid"));

/// Composer names are `vendor/package`; PHP namespaces are `Vendor\Package\…`
/// and are case-insensitive. Prefixes are expanded on `\` so
/// `use Illuminate\Support\Facades\Log;` matches `illuminate/support`.
fn composer_references(content: &str) -> Vec<String> {
    let mut namespaces = Vec::new();
    for captures in PHP_USE.captures_iter(content) {
        if let Some(namespace) = captures.get(1) {
            namespaces.push(namespace.as_str().to_ascii_lowercase());
        }
    }
    expand_prefixes(&namespaces, '\\')
}

/// Every leading prefix of every path, so a package lookup is an exact-set
/// test even where the language matches packages by prefix. Prefixes exclude
/// the separator itself: `a/b/c` contributes `a`, `a/b`, and the full path.
fn expand_prefixes(paths: &[String], separator: char) -> Vec<String> {
    let mut out = Vec::new();
    for path in paths {
        for (position, ch) in path.char_indices() {
            if ch == separator {
                let segment = &path[..position];
                if !segment.is_empty() {
                    out.push(segment.to_string());
                }
            }
        }
        out.push(path.clone());
    }
    out
}

/// The byte index just past the first `/vN` (N ≥ 2) segment of a Go import
/// path, which is where the major-versioned module begins. `None` when the
/// path carries no such suffix.
fn semantic_import_root_end(path: &str) -> Option<usize> {
    let mut end = 0;
    for (index, segment) in path.split('/').enumerate() {
        if index > 0 {
            if let Some(major) = segment
                .strip_prefix('v')
                .and_then(|suffix| suffix.parse::<u64>().ok())
            {
                if major >= 2 {
                    return Some(end + segment.len());
                }
            }
        }
        end += segment.len() + 1;
    }
    None
}

/// Every leading prefix of `path` at or after `min` bytes, excluding the
/// separator itself: `a/b/c` from 0 contributes `a`, `a/b`, and the full
/// path; from the `/v2` boundary, `a/b/v2/c` contributes `a/b/v2` and the
/// full path, never `a` or `a/b`.
fn prefixes_from(path: &str, min: usize) -> Vec<String> {
    let mut out = Vec::new();
    for (position, ch) in path.char_indices() {
        if ch == '/' && position + 1 > min {
            let segment = &path[..position];
            if !segment.is_empty() {
                out.push(segment.to_string());
            }
        }
    }
    if path.len() >= min {
        out.push(path.to_string());
    }
    out
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn index(files: &[(&str, &str)]) -> UsageIndex {
        UsageIndex::build(
            &files
                .iter()
                .map(|(path, content)| ((*path).to_string(), (*content).to_string()))
                .collect::<Vec<_>>(),
        )
    }

    fn usage(index: &UsageIndex, ecosystem: &str, package: &str) -> DirectUsage {
        index.lookup(ecosystem, package)
    }

    #[test]
    fn npm_references_cover_import_require_and_scoped_forms() {
        let idx = index(&[(
            "src/app.ts",
            "import express from \"express\";\n\
             import { join } from \"node:path\";\n\
             const x = require(\"lodash/sub\");\n\
             import(\"next\");\n\
             import \"@scope/left-pad/extra\";\n\
             import relative from \"./local\";\n",
        )]);
        assert_eq!(
            usage(&idx, "npm", "express").referenced,
            Some(true),
            "import … from"
        );
        assert_eq!(
            usage(&idx, "npm", "lodash").referenced,
            Some(true),
            "require sub-path"
        );
        assert_eq!(
            usage(&idx, "npm", "next").referenced,
            Some(true),
            "dynamic import"
        );
        assert_eq!(
            usage(&idx, "npm", "@scope/left-pad").referenced,
            Some(true),
            "scoped package"
        );
        // Relative specifiers name no package, and a sub-path never counts as
        // a package of its own.
        assert_eq!(usage(&idx, "npm", "local").referenced, Some(false));
        assert_eq!(usage(&idx, "npm", "lodash/sub").referenced, Some(false));
    }

    #[test]
    fn pypi_matches_across_the_hyphen_underscore_spelling() {
        let idx = index(&[(
            "m.py",
            "import requests_cache\nfrom django.conf import settings\nfrom . import local\nimport os\n",
        )]);
        assert_eq!(
            usage(&idx, "PyPI", "requests-cache").referenced,
            Some(true),
            "the package spells it with a hyphen, the import with an underscore"
        );
        assert_eq!(usage(&idx, "PyPI", "django").referenced, Some(true));
        // Only the module counts, not the thing imported from it; a miss is
        // unknown because the distribution and its import may differ.
        assert_eq!(usage(&idx, "PyPI", "settings").referenced, None);
        assert_eq!(usage(&idx, "PyPI", "local").referenced, None);
    }

    #[test]
    fn cargo_matches_use_and_extern_and_skips_project_paths() {
        let idx = index(&[(
            "lib.rs",
            "use serde::Serialize;\nuse crate::x;\nuse self::y;\nextern crate rayon;\n",
        )]);
        assert_eq!(usage(&idx, "crates.io", "serde").referenced, Some(true));
        assert_eq!(usage(&idx, "crates.io", "rayon").referenced, Some(true));
        assert_eq!(usage(&idx, "crates.io", "crate").referenced, None);
        assert_eq!(usage(&idx, "crates.io", "tokio").referenced, None);
    }

    #[test]
    fn go_matches_module_paths_by_prefix() {
        let idx = index(&[(
            "main.go",
            "package main\nimport \"github.com/gin-gonic/gin\"\nimport (\n  \"github.com/spf13/cobra/cmd\"\n)\n",
        )]);
        assert_eq!(
            usage(&idx, "Go", "github.com/gin-gonic/gin").referenced,
            Some(true)
        );
        assert_eq!(
            usage(&idx, "Go", "github.com/spf13/cobra").referenced,
            Some(true),
            "an import of a sub-package is a use of the module"
        );
        assert_eq!(
            usage(&idx, "Go", "github.com/spf13/viper").referenced,
            Some(false)
        );
    }

    #[test]
    fn go_stdlib_and_toolchain_are_unmappable_not_unused() {
        // The standard library is imported by package path (net/http), never
        // as a module called "stdlib"; a confident "not referenced" would
        // rank every standard-library advisory below the rest.
        let idx = index(&[("main.go", "package main\nimport \"net/http\"\n")]);
        assert_eq!(usage(&idx, "Go", "stdlib").referenced, None);
        assert_eq!(usage(&idx, "Go", "toolchain").referenced, None);
    }

    #[test]
    fn rubygems_matches_requires_and_gem_declarations() {
        let idx = index(&[(
            "a.rb",
            "require \"nokogiri\"\nrequire_relative \"helper\"\ngem \"rspec-core\"\n",
        )]);
        assert_eq!(usage(&idx, "RubyGems", "nokogiri").referenced, Some(true));
        assert_eq!(usage(&idx, "RubyGems", "rspec-core").referenced, Some(true));
        assert_eq!(usage(&idx, "RubyGems", "helper").referenced, None);
    }

    #[test]
    fn composer_matches_namespaces_by_vendor_prefix() {
        let idx = index(&[(
            "x.php",
            "<?php\nuse Illuminate\\Support\\Facades\\Log;\nuse Monolog\\Logger;\n",
        )]);
        assert_eq!(
            usage(&idx, "Packagist", "illuminate/support").referenced,
            Some(true),
            "the use statement names a class under the package's namespace"
        );
        assert_eq!(
            usage(&idx, "Packagist", "monolog/monolog").referenced,
            Some(true)
        );
        assert_eq!(
            usage(&idx, "Packagist", "laravel/framework").referenced,
            None
        );
    }

    #[test]
    fn distribution_names_that_differ_from_import_names_say_unknown_not_absent() {
        // PyYAML imports as `yaml`, beautifulsoup4 as `bs4`: a miss on the
        // distribution name is not evidence of absence.
        let idx = index(&[("m.py", "import yaml\nfrom bs4 import BeautifulSoup\n")]);
        assert_eq!(usage(&idx, "PyPI", "PyYAML").referenced, None);
        assert_eq!(usage(&idx, "PyPI", "beautifulsoup4").referenced, None);
        // Exact matches still confirm.
        assert_eq!(usage(&idx, "PyPI", "yaml").referenced, Some(true));
        assert_eq!(usage(&idx, "PyPI", "bs4").referenced, Some(true));
        // And ecosystems whose import is the name itself keep their negative.
        assert_eq!(usage(&idx, "npm", "yaml").referenced, Some(false));
    }

    #[test]
    fn a_go_v2_import_is_not_credited_to_the_v1_module() {
        let idx = index(&[(
            "main.go",
            "package main\nimport \"example.com/mod/v2/pkg\"\n",
        )]);
        assert_eq!(
            usage(&idx, "Go", "example.com/mod/v2").referenced,
            Some(true)
        );
        // The parent module is neither credited nor asserted unused: `/v2`
        // could be a module boundary or a plain sub-directory.
        assert_eq!(usage(&idx, "Go", "example.com/mod").referenced, None);
        // An unrelated module is still confidently absent.
        assert_eq!(
            usage(&idx, "Go", "example.com/other").referenced,
            Some(false)
        );
    }

    #[test]
    fn an_unmapped_ecosystem_says_nothing_either_way() {
        let idx = index(&[("pom.xml", "<dependency>log4j-core</dependency>")]);
        assert_eq!(usage(&idx, "Maven", "log4j-core").referenced, None);
        assert_eq!(usage(&idx, "Maven", "anything").referenced, None);
    }

    #[test]
    fn an_incomplete_source_index_never_claims_a_package_is_absent() {
        let idx = UsageIndex {
            rust_sources: Vec::new(),
            references: HashMap::new(),
            complete: false,
            go_ambiguous: BTreeSet::new(),
        };

        assert_eq!(usage(&idx, "npm", "unseen-package").referenced, None);
    }

    #[test]
    fn an_unknown_reachability_answer_serializes_as_explicit_null() {
        let idx = UsageIndex {
            rust_sources: Vec::new(),
            references: HashMap::new(),
            complete: false,
            go_ambiguous: BTreeSet::new(),
        };
        let serialized = serde_json::to_value(usage(&idx, "npm", "unseen-package"))
            .expect("serialize direct usage");

        assert!(serialized.get("referenced").is_some());
        assert!(serialized["referenced"].is_null());
    }

    #[test]
    fn a_reference_in_one_of_many_files_counts_each_file() {
        let idx = index(&[
            ("a.js", "import express from \"express\";"),
            ("b.js", "const express = require(\"express\");"),
            ("c.js", "const nothing = 1;"),
        ]);
        let usage = usage(&idx, "npm", "express");
        assert_eq!(usage.referenced, Some(true));
        assert_eq!(usage.referenced_files, 2);
        assert!(usage.example_file.is_some());
    }

    #[test]
    fn affected_functions_are_matched_by_literal_path_in_rust_sources() {
        let index = super::UsageIndex::build(&[
            (
                "src/cleanup.rs".to_string(),
                "fn purge(p: &Path) { remove_dir_all::remove_dir_all(p) }".to_string(),
            ),
            (
                "src/other.rs".to_string(),
                "use serde::Deserialize; // unrelated".to_string(),
            ),
        ]);
        let referenced = index.referenced_functions(&[
            "remove_dir_all::remove_dir_all".to_string(),
            "remove_dir_all::remove_dir_contents".to_string(),
        ]);
        assert_eq!(referenced, ["remove_dir_all::remove_dir_all"]);
        // Non-.rs files never participate.
        let index = super::UsageIndex::build(&[(
            "script.js".to_string(),
            "remove_dir_all::remove_dir_all".to_string(),
        )]);
        assert!(index
            .referenced_functions(&["remove_dir_all::remove_dir_all".to_string()])
            .is_empty());
    }

    #[test]
    fn commented_imports_and_string_literals_do_not_trigger_reachability() {
        let index = super::UsageIndex::build(&[
            (
                "src/app.js".to_string(),
                "// import lodash from 'lodash';\n/* require('express') */\nconst x = 1;\n".to_string(),
            ),
            (
                "src/main.rs".to_string(),
                "// use remove_dir_all::remove_dir_all;\nfn main() { println!(\"remove_dir_all::remove_dir_all\"); }\n".to_string(),
            ),
        ]);
        assert_eq!(index.lookup("npm", "lodash").referenced, Some(false));
        assert_eq!(index.lookup("npm", "express").referenced, Some(false));
        assert!(index
            .referenced_functions(&["remove_dir_all::remove_dir_all".to_string()])
            .is_empty());
    }
}
