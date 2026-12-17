use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};

use ignore::WalkBuilder;
use walkdir::WalkDir;

/// Directories that are always skipped when walking source trees,
/// regardless of the user-configured ignore list.
const ALWAYS_IGNORED: &[&str] = &[".hg", ".svn", ".DS_Store"];

pub const MAX_SOURCE_FILES: usize = 100_000;
pub const MAX_SOURCE_BYTES: u64 = 20 * 1024 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CollectionBudget {
    pub max_files: usize,
    pub max_bytes: u64,
}

impl Default for CollectionBudget {
    fn default() -> Self {
        Self {
            max_files: MAX_SOURCE_FILES,
            max_bytes: MAX_SOURCE_BYTES,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CollectionError {
    Cancelled,
    FileLimitExceeded { limit: usize },
    ByteLimitExceeded { limit: u64 },
    LockfileDiscoveryIncomplete { path: PathBuf, reason: String },
}

impl fmt::Display for CollectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => write!(formatter, "file discovery was cancelled"),
            Self::FileLimitExceeded { limit } => write!(
                formatter,
                "file discovery exceeded the safety limit of {limit} eligible files; scan a \
                 smaller subdirectory or add ignore rules"
            ),
            Self::ByteLimitExceeded { limit } => write!(
                formatter,
                "file discovery exceeded the safety limit of {limit} eligible bytes; scan a \
                 smaller subdirectory or add ignore rules"
            ),
            Self::LockfileDiscoveryIncomplete { path, reason } => write!(
                formatter,
                "incomplete dependency coverage: lockfile discovery could not read {}: {reason}. \
                 Fix its permissions or add an ignore rule for that directory before checking \
                 advisories.",
                path.display()
            ),
        }
    }
}

impl std::error::Error for CollectionError {}

/// File extensions we treat as "known text-ish" to short-circuit binary sniffing
/// for files we know we want to scan. Empty extension means "sniff content".
pub fn is_binary(bytes: &[u8]) -> bool {
    // Check the first 8KB for a NUL byte — strong binary indicator.
    let probe = &bytes[..bytes.len().min(8192)];
    probe.contains(&0)
}

/// Whether the path sits under a CI workflow directory (`.github/workflows`,
/// `.gitlab/workflows`, …). Workflow files are YAML, but the rules that apply
/// to them are workflow rules, and a plain `yaml` classification would run
/// manifest rules over pipeline syntax.
fn is_workflow_path(path: &Path) -> bool {
    let mut has_vcs_dir = false;
    let mut has_workflows = false;
    for component in path.components() {
        let Some(text) = component.as_os_str().to_str() else {
            continue;
        };
        let lowered = text.to_ascii_lowercase();
        if lowered == ".github" || lowered == ".gitlab" || lowered == ".gitea" {
            has_vcs_dir = true;
        } else if lowered == "workflows" || lowered == "pipelines" {
            has_workflows = true;
        }
    }
    has_vcs_dir && has_workflows
}

/// Detect a human-readable language name from a file extension (for source patterns).
///
/// Filenames beat extensions: `Dockerfile` has none, and a workflow file is
/// YAML whose rules are workflow rules rather than manifest rules.
pub fn detect_language(path: &Path) -> Option<&'static str> {
    let file_name = path.file_name()?.to_str()?.to_ascii_lowercase();
    if file_name.starts_with("dockerfile") || file_name.ends_with(".dockerfile") {
        return Some("dockerfile");
    }
    if is_workflow_path(path) {
        return Some("github-actions");
    }
    let ext = path.extension()?.to_str()?.to_ascii_lowercase();
    let lang = match ext.as_str() {
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" => "javascript",
        "py" | "pyw" => "python",
        "java" => "java",
        "go" => "go",
        "c" | "h" => "c",
        "cpp" | "cc" | "cxx" | "hpp" | "hh" | "hxx" => "cpp",
        "php" | "phtml" => "php",
        "rb" => "ruby",
        "rs" => "rust",
        "sql" => "sql",
        "cs" => "csharp",
        "kt" | "kts" => "kotlin",
        "swift" => "swift",
        "tf" | "tfvars" => "terraform",
        "yaml" | "yml" => "yaml",
        "sh" | "bash" | "zsh" => "shell",
        "ps1" => "powershell",
        "pl" | "pm" => "perl",
        "lua" => "lua",
        "r" => "r",
        "dart" => "dart",
        "scala" => "scala",
        "groovy" => "groovy",
        "clj" | "cljs" => "clojure",
        "ex" | "exs" => "elixir",
        "erl" | "hrl" => "erlang",
        "hs" => "haskell",
        "ml" | "mli" => "ocaml",
        "vb" | "vbs" => "vb",
        "pas" => "pascal",
        "f" | "f90" | "f95" => "fortran",
        _ => return None,
    };
    Some(lang)
}

/// Whether a filename is one of the lockfiles / manifest files we parse for
/// dependency scanning.
pub fn is_lockfile_name(name: &str) -> bool {
    matches!(
        name,
        "package-lock.json"
            | "yarn.lock"
            | "pnpm-lock.yaml"
            | "Cargo.lock"
            | "go.sum"
            | "Pipfile.lock"
            | "Gemfile.lock"
            | "composer.lock"
            | "pom.xml"
            | "requirements.txt"
            | "gradle.lockfile"
            | "packages.lock.json"
            | "poetry.lock"
            | "go.mod"
            | "bun.lock"
            | "mix.lock"
            | "pubspec.lock"
            | "uv.lock"
            | "npm-shrinkwrap.json"
            | "gems.locked"
            | "pdm.lock"
            | "deno.lock"
            // Not parsed: discovered so the scan can say it was not read.
            | "bun.lockb"
    )
}

/// Collect candidate files under `root`, applying ignore rules.
///
/// The named policy keeps `.git` inclusion distinct from ordinary git-ignore
/// handling at every call site.
///
/// Returns (files, skipped_count, total_bytes).
pub struct CollectFilesOptions<'a> {
    /// Stable policy boundary for this walk. `root` may be a file, nested
    /// directory, or symlink within this project.
    pub project_root: &'a Path,
    pub include_git: bool,
    pub follow_symlinks: bool,
    pub extra_ignored: &'a [String],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceFile {
    /// Canonical, project-contained path used for metadata and file reads.
    pub canonical_path: PathBuf,
    /// Lexical identity relative to the explicit project policy boundary.
    pub project_relative_path: PathBuf,
    /// Lexical identity relative to the requested collection file/subtree.
    pub collection_relative_path: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SourceFileCollection {
    pub files: Vec<SourceFile>,
    pub skipped: usize,
    pub total_bytes: u64,
}

impl SourceFileCollection {
    fn empty() -> Self {
        Self {
            files: Vec::new(),
            skipped: 0,
            total_bytes: 0,
        }
    }
}

#[cfg(test)]
pub fn collect_files(root: &Path, options: CollectFilesOptions<'_>) -> (Vec<PathBuf>, usize, u64) {
    let collection = collect_source_files(root, options);
    (
        collection
            .files
            .into_iter()
            .map(|file| file.canonical_path)
            .collect(),
        collection.skipped,
        collection.total_bytes,
    )
}

/// Collect source files under one explicit project policy boundary.
///
/// Ignore evaluation is rooted at the project boundary with `parents(false)`;
/// a second contained walk selects the requested file/subtree and canonicalizes
/// every returned path. This preserves native project/nested ignore and
/// negation semantics without consulting ignore files above the project, while
/// making later reads independent from a swapped lexical symlink alias.
#[cfg(test)]
pub fn collect_source_files(root: &Path, options: CollectFilesOptions<'_>) -> SourceFileCollection {
    collect_source_files_bounded(root, options, CollectionBudget::default(), None)
        .unwrap_or_else(|_| SourceFileCollection::empty())
}

/// Canonical paths a walk's entry filter already resolved, keyed by the
/// lexical path, so the loop consuming that walk does not resolve each file
/// a second time. Only non-directory entries are kept, and each is taken
/// when read, so the map holds at most the entries the walker has buffered.
#[derive(Clone, Default)]
struct ResolvedEntries(
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<PathBuf, PathBuf>>>,
);

impl ResolvedEntries {
    fn remember(&self, entry: &ignore::DirEntry, canonical: PathBuf) {
        if entry.file_type().is_some_and(|kind| kind.is_dir()) {
            return;
        }
        if let Ok(mut resolved) = self.0.lock() {
            resolved.insert(entry.path().to_path_buf(), canonical);
        }
    }

    /// The filter's answer for `path`, or a fresh resolution when the filter
    /// did not see it (the walk root is never passed to the filter).
    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        let remembered = self
            .0
            .lock()
            .ok()
            .and_then(|mut resolved| resolved.remove(path));
        remembered.or_else(|| path.canonicalize().ok())
    }
}

const MAX_TRACKED_LIST_BYTES: u64 = 64 * 1024 * 1024;

/// Read the index without letting a partial or malformed listing change the
/// collection policy. Index inspection is best-effort for an ordinary walk.
fn ignored_tracked_index_listing(repository_root: &Path) -> Option<Vec<u8>> {
    let mut command = crate::git_context::hardened_git_command(repository_root);
    command
        .args([
            "ls-files",
            "--stage",
            "--cached",
            "--ignored",
            "--exclude-standard",
            "-z",
            "--",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let mut limited = stdout.take(MAX_TRACKED_LIST_BYTES + 1);
        limited.read_to_end(&mut bytes)?;
        if bytes.len() as u64 > MAX_TRACKED_LIST_BYTES {
            // Keep draining after the retained prefix fills: stopping early
            // would leave Git blocked on a full pipe while we wait for it.
            let mut remainder = limited.into_inner();
            std::io::copy(&mut remainder, &mut std::io::sink())?;
        }
        Ok::<Vec<u8>, std::io::Error>(bytes)
    });
    let status = child.wait().ok()?;
    let bytes = reader.join().ok()?.ok()?;
    if !status.success()
        || bytes.len() as u64 > MAX_TRACKED_LIST_BYTES
        || (!bytes.is_empty() && bytes.last() != Some(&0))
    {
        return None;
    }
    Some(bytes)
}

/// The ignore crate does not consult Git's index. Make tracked files explicit
/// walk roots so an ignore rule cannot prune them or one of their parents.
/// Explicit oxAudit directory exclusions still win, and an unavailable index
/// leaves the ordinary ignore-only walk unchanged.
fn tracked_source_file_roots(
    project_root: &Path,
    collection_root: &Path,
    include_git: bool,
    follow_symlinks: bool,
    ignored: &[String],
) -> Option<Vec<PathBuf>> {
    let repository_root = crate::git_context::repo_root(project_root).ok()?;
    let project_prefix = project_root.strip_prefix(&repository_root).ok()?;
    let listing = ignored_tracked_index_listing(&repository_root)?;
    let mut roots = BTreeSet::new();
    for repository_relative in tracked_listing_paths(&listing) {
        let Ok(project_relative) = repository_relative.strip_prefix(project_prefix) else {
            continue;
        };
        // A record that names the project root itself is no file inside it.
        if project_relative.as_os_str().is_empty() {
            continue;
        }
        let lexical_path = project_root.join(project_relative);
        if !lexical_path.starts_with(collection_root)
            || (!include_git && has_git_component(project_relative))
        {
            continue;
        }
        let explicitly_ignored = under_ignored_directory(project_relative, ignored);
        let Ok(metadata) = lexical_path.symlink_metadata() else {
            continue;
        };
        if !explicitly_ignored && (follow_symlinks || !metadata.file_type().is_symlink()) {
            roots.insert(lexical_path);
        }
    }
    Some(roots.into_iter().collect())
}

/// Whether a path relative to the project boundary sits inside a directory
/// the explicit ignore list names — `--ignore-dir` and the config's
/// `ignore_dirs` match a directory by name at any depth — or one that is
/// always left out. Only directories are consulted: the path's own file name
/// is never a directory, so a file called `vendor` is not ignored by it.
pub(crate) fn under_ignored_directory(project_relative: &Path, ignored: &[String]) -> bool {
    let mut parent = project_relative.parent();
    while let Some(directory) = parent {
        if directory.as_os_str().is_empty() {
            return false;
        }
        let name = directory
            .file_name()
            .map(|name| name.to_string_lossy())
            .unwrap_or_default();
        if ALWAYS_IGNORED.contains(&name.as_ref()) || ignored.iter().any(|ignored| ignored == &name)
        {
            return true;
        }
        parent = directory.parent();
    }
    false
}

/// Paths of the file and symlink entries in a `git ls-files --stage -z`
/// listing, relative to the repository root.
///
/// Each record stands on its own: one that is malformed or does not name a
/// plain path inside the repository is skipped, because refusing the listing
/// would hand every other tracked file back to the ignore rule it escapes.
fn tracked_listing_paths(listing: &[u8]) -> Vec<PathBuf> {
    listing
        .split(|byte| *byte == 0)
        .filter(|record| !record.is_empty())
        .filter_map(tracked_listing_record_path)
        .collect()
}

/// One record is `<mode> <object> <stage>\t<path>`.
fn tracked_listing_record_path(record: &[u8]) -> Option<PathBuf> {
    let tab = record.iter().position(|byte| *byte == b'\t')?;
    let header = std::str::from_utf8(&record[..tab]).ok()?;
    let path = &record[tab + 1..];
    let fields: Vec<_> = header.split(' ').collect();
    if fields.len() != 3 || fields[2].parse::<u8>().is_err() {
        return None;
    }
    // Gitlinks name directories, not source files. Symlinks remain walk
    // entries so the existing follow/containment policy decides them.
    if !matches!(fields[0], "100644" | "100755" | "120000") {
        return None;
    }
    // Git prints the path unquoted, so the bytes are kept as printed: a Unix
    // file system addresses names by bytes, and a name that is not UTF-8
    // still reaches the file the ordinary walk reports. Elsewhere Git prints
    // UTF-8.
    #[cfg(unix)]
    let repository_relative = {
        use std::os::unix::ffi::OsStrExt;
        PathBuf::from(std::ffi::OsStr::from_bytes(path))
    };
    #[cfg(not(unix))]
    let repository_relative = PathBuf::from(std::str::from_utf8(path).ok()?);
    if path.is_empty()
        || repository_relative.is_absolute()
        || repository_relative
            .components()
            .any(|component| !matches!(component, std::path::Component::Normal(_)))
    {
        return None;
    }
    Some(repository_relative)
}

/// Collect source files while enforcing a hard inventory budget and optional
/// cancellation signal. Any interruption discards the partial inventory.
pub fn collect_source_files_bounded(
    root: &Path,
    options: CollectFilesOptions<'_>,
    budget: CollectionBudget,
    cancel: Option<&AtomicBool>,
) -> Result<SourceFileCollection, CollectionError> {
    let Some((
        project_root,
        canonical_collection_root,
        lexical_collection_root,
        project_relative_root,
    )) = validated_collection_scope(
        options.project_root,
        root,
        options.include_git,
        options.follow_symlinks,
    )
    else {
        return Ok(SourceFileCollection::empty());
    };

    let ignored = options.extra_ignored.to_vec();
    let tracked_roots = tracked_source_file_roots(
        &project_root,
        &lexical_collection_root,
        options.include_git,
        options.follow_symlinks,
        &ignored,
    )
    .unwrap_or_default();
    let filter_project_root = project_root.clone();
    let filter_collection_root = lexical_collection_root.clone();
    let filter_canonical_collection_root = canonical_collection_root.clone();
    let filter_ignored = ignored.clone();
    let include_git = options.include_git;
    // Each walk resolves an entry once: the filter's answer is handed to the
    // loop below instead of resolving the same path again a moment later.
    // The two walks never share answers, so the second still re-resolves
    // every path and catches one whose target changed in between.
    let policy_resolved = ResolvedEntries::default();
    let filter_resolved = policy_resolved.clone();
    let mut policy_builder = WalkBuilder::new(&project_root);
    policy_builder
        .hidden(false)
        .follow_links(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(false)
        .require_git(false)
        .parents(false)
        .filter_entry(move |entry| {
            let lexical_path = entry.path();
            let within_requested_identity = filter_collection_root.starts_with(lexical_path)
                || lexical_path.starts_with(&filter_collection_root);
            let within_canonical_target = filter_canonical_collection_root
                .starts_with(lexical_path)
                || lexical_path.starts_with(&filter_canonical_collection_root);
            if !(within_requested_identity || within_canonical_target) {
                return false;
            }
            let Ok(canonical_path) = entry.path().canonicalize() else {
                return false;
            };
            let allowed = source_entry_allowed(
                lexical_path,
                &canonical_path,
                &filter_project_root,
                canonical_path.is_dir(),
                include_git,
                &filter_ignored,
            );
            if allowed {
                filter_resolved.remember(entry, canonical_path);
            }
            allowed
        });
    for path in &tracked_roots {
        policy_builder.add(path);
    }

    let mut allowed_files = BTreeSet::new();
    let mut allowed_bytes = 0_u64;
    for entry in policy_builder.build().flatten() {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(CollectionError::Cancelled);
        }
        if !entry
            .file_type()
            .is_some_and(|file_type| file_type.is_file())
        {
            continue;
        }
        let Some(canonical_path) = policy_resolved.resolve(entry.path()) else {
            continue;
        };
        if canonical_path.starts_with(&project_root) && !allowed_files.contains(&canonical_path) {
            if allowed_files.len() >= budget.max_files {
                return Err(CollectionError::FileLimitExceeded {
                    limit: budget.max_files,
                });
            }
            let Ok(metadata) = std::fs::metadata(&canonical_path) else {
                continue;
            };
            let next_bytes = allowed_bytes.checked_add(metadata.len()).ok_or(
                CollectionError::ByteLimitExceeded {
                    limit: budget.max_bytes,
                },
            )?;
            if next_bytes > budget.max_bytes {
                return Err(CollectionError::ByteLimitExceeded {
                    limit: budget.max_bytes,
                });
            }
            allowed_files.insert(canonical_path);
            allowed_bytes = next_bytes;
        }
    }

    let filter_project_root = project_root.clone();
    let filter_collection_root = lexical_collection_root.clone();
    let filter_ignored = ignored.clone();
    let include_git = options.include_git;
    let selection_resolved = ResolvedEntries::default();
    let filter_resolved = selection_resolved.clone();
    let mut selection_builder = WalkBuilder::new(&project_root);
    selection_builder
        .hidden(false)
        .follow_links(options.follow_symlinks)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(false)
        .require_git(false)
        .parents(false)
        .filter_entry(move |entry| {
            let lexical_path = entry.path();
            if !(filter_collection_root.starts_with(lexical_path)
                || lexical_path.starts_with(&filter_collection_root))
            {
                return false;
            }
            let Ok(canonical_path) = lexical_path.canonicalize() else {
                return false;
            };
            let allowed = source_entry_allowed(
                lexical_path,
                &canonical_path,
                &filter_project_root,
                canonical_path.is_dir(),
                include_git,
                &filter_ignored,
            );
            if allowed {
                filter_resolved.remember(entry, canonical_path);
            }
            allowed
        });
    for path in &tracked_roots {
        selection_builder.add(path);
    }

    let mut files = BTreeMap::new();
    let mut skipped = 0usize;
    let mut total_bytes = 0_u64;
    for entry in selection_builder.build() {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(CollectionError::Cancelled);
        }
        match entry {
            Ok(entry) => {
                let Some(canonical_path) = selection_resolved.resolve(entry.path()) else {
                    skipped += 1;
                    continue;
                };
                if !canonical_path.is_file() {
                    continue;
                }
                let Ok(project_relative_path) = entry.path().strip_prefix(&project_root) else {
                    skipped += 1;
                    continue;
                };
                let mut collection_relative_path = if project_relative_root.as_os_str().is_empty() {
                    project_relative_path.to_path_buf()
                } else {
                    let Ok(relative) = project_relative_path.strip_prefix(&project_relative_root)
                    else {
                        skipped += 1;
                        continue;
                    };
                    relative.to_path_buf()
                };
                if collection_relative_path.as_os_str().is_empty() {
                    let Some(file_name) = project_relative_path.file_name() else {
                        skipped += 1;
                        continue;
                    };
                    collection_relative_path = PathBuf::from(file_name);
                }
                if !allowed_files.contains(&canonical_path) {
                    skipped += 1;
                    continue;
                }
                let canonical_relative_path = canonical_path
                    .strip_prefix(&project_root)
                    .ok()
                    .map(Path::to_path_buf);
                let candidate = SourceFile {
                    canonical_path: canonical_path.clone(),
                    project_relative_path: project_relative_path.to_path_buf(),
                    collection_relative_path,
                };
                if !files.contains_key(&canonical_path) {
                    if files.len() >= budget.max_files {
                        return Err(CollectionError::FileLimitExceeded {
                            limit: budget.max_files,
                        });
                    }
                    let Ok(metadata) = std::fs::metadata(&canonical_path) else {
                        skipped += 1;
                        continue;
                    };
                    let next_bytes = total_bytes.checked_add(metadata.len()).ok_or(
                        CollectionError::ByteLimitExceeded {
                            limit: budget.max_bytes,
                        },
                    )?;
                    if next_bytes > budget.max_bytes {
                        return Err(CollectionError::ByteLimitExceeded {
                            limit: budget.max_bytes,
                        });
                    }
                    total_bytes = next_bytes;
                }
                files
                    .entry(canonical_path)
                    .and_modify(|current: &mut SourceFile| {
                        let candidate_is_direct = canonical_relative_path.as_ref()
                            == Some(&candidate.project_relative_path);
                        let current_is_direct = canonical_relative_path.as_ref()
                            == Some(&current.project_relative_path);
                        if (candidate_is_direct && !current_is_direct)
                            || (candidate_is_direct == current_is_direct
                                && candidate.project_relative_path < current.project_relative_path)
                        {
                            *current = candidate.clone();
                        }
                    })
                    .or_insert(candidate);
            }
            Err(_) => skipped += 1,
        }
    }

    let files: Vec<SourceFile> = files.into_values().collect();
    Ok(SourceFileCollection {
        files,
        skipped,
        total_bytes,
    })
}

fn validated_collection_scope(
    project_root: &Path,
    root: &Path,
    include_git: bool,
    follow_symlinks: bool,
) -> Option<(PathBuf, PathBuf, PathBuf, PathBuf)> {
    let canonical_project_root = project_root.canonicalize().ok()?;
    let canonical_collection_root = root.canonicalize().ok()?;
    let lexical_project_root = normalized_lexical_absolute(project_root)?;
    let lexical_requested_root = normalized_lexical_absolute(root)?;
    let project_relative_root = lexical_requested_root
        .strip_prefix(&lexical_project_root)
        .ok()
        .map(Path::to_path_buf)
        .or_else(|| {
            canonical_collection_root
                .strip_prefix(&canonical_project_root)
                .ok()
                .map(Path::to_path_buf)
        })?;
    let lexical_collection_root = canonical_project_root.join(&project_relative_root);
    if !canonical_collection_root.starts_with(&canonical_project_root)
        || (!include_git
            && (has_git_component(root)
                || has_git_component(&canonical_collection_root)
                || has_git_component(project_root)
                || has_git_component(&canonical_project_root)
                || has_git_component(&project_relative_root)))
        || lexical_collection_root.canonicalize().ok()? != canonical_collection_root
        || (!follow_symlinks
            && scoped_path_uses_symlink(&lexical_project_root, &lexical_requested_root))
    {
        return None;
    }
    Some((
        canonical_project_root,
        canonical_collection_root,
        lexical_collection_root,
        project_relative_root,
    ))
}

fn normalized_lexical_absolute(path: &Path) -> Option<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                if !normalized.pop() {
                    return None;
                }
            }
            _ => normalized.push(component.as_os_str()),
        }
    }
    Some(normalized)
}

fn source_entry_allowed(
    lexical_path: &Path,
    canonical_path: &Path,
    project_root: &Path,
    is_dir: bool,
    include_git: bool,
    ignored: &[String],
) -> bool {
    if !canonical_path.starts_with(project_root)
        || (!include_git && (has_git_component(lexical_path) || has_git_component(canonical_path)))
    {
        return false;
    }
    if !is_dir {
        return true;
    }
    let name = lexical_path
        .file_name()
        .map(|name| name.to_string_lossy())
        .unwrap_or_default();
    !ALWAYS_IGNORED.contains(&name.as_ref()) && !ignored.iter().any(|ignored| ignored == &name)
}

fn scoped_path_uses_symlink(project_root: &Path, root: &Path) -> bool {
    let mut current = Some(root);
    while let Some(path) = current {
        if path
            .symlink_metadata()
            .is_ok_and(|metadata| metadata.file_type().is_symlink())
        {
            return true;
        }
        if path == project_root {
            return false;
        }
        current = path
            .parent()
            .filter(|parent| parent.starts_with(project_root));
    }
    false
}

/// Whether a file's name makes it something dependency discovery collects.
fn is_lockfile_candidate(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(is_lockfile_name)
        || crate::deps::lockfiles::is_requirements_file(path)
        || crate::deps::lockfiles::is_msbuild_project(path)
}

fn has_git_component(path: &Path) -> bool {
    path.components()
        .any(|component| component.as_os_str() == ".git")
}

/// Discover dependency lockfiles with a policy independent from source scans:
/// ordinary ignore files are deliberately not consulted, `.git` is always
/// excluded, symlinks are never followed, and canonical paths must stay within
/// the explicit project boundary. A directory or entry that cannot be read
/// fails discovery with [`CollectionError::LockfileDiscoveryIncomplete`]: it
/// may hold lockfiles, so a partial list must not pass as complete coverage.
#[cfg(test)]
pub fn discover_lockfiles(
    project_root: &Path,
    root: &Path,
    extra_ignored: &[String],
) -> Vec<PathBuf> {
    discover_lockfiles_bounded(
        project_root,
        root,
        extra_ignored,
        crate::deps::lockfiles::MAX_LOCKFILES,
        None,
    )
    .unwrap_or_default()
}

pub fn discover_lockfiles_bounded(
    project_root: &Path,
    root: &Path,
    extra_ignored: &[String],
    max_lockfiles: usize,
    cancel: Option<&AtomicBool>,
) -> Result<Vec<PathBuf>, CollectionError> {
    let Some((project_root, collection_root, _, _)) =
        validated_collection_scope(project_root, root, false, false)
    else {
        return Ok(Vec::new());
    };
    let mut out = BTreeSet::new();
    // .NET project files and Bun's binary lockfile are often made redundant
    // by a sibling (packages.lock.json, bun.lock) and dropped after the walk,
    // so they get their own budget instead of crowding out real lockfiles.
    let mut secondary = BTreeSet::new();
    let ignored: Vec<String> = extra_ignored.to_vec();
    // A directory that cannot be read may hold lockfiles. Report it instead of
    // returning what was readable as if it were the whole project.
    let unreadable = std::cell::RefCell::new(None::<CollectionError>);
    let unreadable_entry = &unreadable;
    let walker = WalkDir::new(&collection_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(move |e| {
            // A regular file that cannot be a lockfile is never collected,
            // and resolving it answers nothing: it sits in a directory this
            // filter already resolved and placed inside the project, and it
            // is not a link. Resolving every such file is most of the cost
            // of discovery in a large tree, so only directories, links and
            // lockfile candidates are resolved.
            if e.file_type().is_file() && !is_lockfile_candidate(e.path()) {
                return !has_git_component(e.path());
            }
            let canonical_path = match e.path().canonicalize() {
                Ok(canonical_path) => canonical_path,
                // Symlinks are never followed or collected, so a dangling
                // one hides nothing.
                Err(_) if e.path_is_symlink() => return false,
                Err(error) => {
                    unreadable_entry.borrow_mut().get_or_insert(
                        CollectionError::LockfileDiscoveryIncomplete {
                            path: e.path().to_path_buf(),
                            reason: error.to_string(),
                        },
                    );
                    return false;
                }
            };
            if !canonical_path.starts_with(&project_root)
                || has_git_component(e.path())
                || has_git_component(&canonical_path)
            {
                return false;
            }
            if !e.file_type().is_dir() {
                return true;
            }
            let name = e.file_name().to_string_lossy().to_string();
            if ALWAYS_IGNORED.contains(&name.as_str()) {
                return false;
            }
            !ignored.iter().any(|d| d == &name)
        });
    for entry in walker {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(CollectionError::Cancelled);
        }
        if let Some(error) = unreadable.borrow_mut().take() {
            return Err(error);
        }
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                return Err(CollectionError::LockfileDiscoveryIncomplete {
                    path: error
                        .path()
                        .map_or_else(|| collection_root.clone(), Path::to_path_buf),
                    reason: error
                        .io_error()
                        .map_or_else(|| error.to_string(), ToString::to_string),
                });
            }
        };
        if entry.file_type().is_file() {
            if let Some(name) = entry.file_name().to_str() {
                if is_lockfile_candidate(entry.path()) {
                    let canonical_path = entry.path().canonicalize().map_err(|error| {
                        CollectionError::LockfileDiscoveryIncomplete {
                            path: entry.path().to_path_buf(),
                            reason: error.to_string(),
                        }
                    })?;
                    let set = if name == "bun.lockb"
                        || crate::deps::lockfiles::is_msbuild_project(entry.path())
                    {
                        &mut secondary
                    } else {
                        &mut out
                    };
                    if !set.contains(&canonical_path) && set.len() >= max_lockfiles {
                        return Err(CollectionError::FileLimitExceeded {
                            limit: max_lockfiles,
                        });
                    }
                    set.insert(canonical_path);
                }
            }
        }
    }
    if let Some(error) = unreadable.into_inner() {
        return Err(error);
    }
    out.extend(secondary);
    Ok(out.into_iter().collect())
}

/// Read a file's contents as a lossy UTF-8 string, returning None if it is
/// binary or larger than `max_bytes`.
pub fn read_text_file(path: &Path, max_bytes: u64) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > max_bytes {
        return None;
    }
    read_text_bounded(std::fs::File::open(path).ok()?, max_bytes)
}

/// Whether a file is over the size cap and text: the one case a scan leaves
/// unevaluated. Binary content is never read at any size, so a large binary
/// is the ordinary binary skip, not input that was missed. Decided from the
/// same first bytes by the same rule as [`read_text_file`].
pub fn is_oversized_text(path: &Path, max_bytes: u64) -> bool {
    use std::io::Read;
    let Ok(mut file) = std::fs::File::open(path) else {
        return false;
    };
    if !file
        .metadata()
        .map(|metadata| metadata.len() > max_bytes)
        .unwrap_or(false)
    {
        return false;
    }
    let mut probe = [0u8; 8192];
    let read = (&mut file).take(8192).read(&mut probe).unwrap_or(0);
    !is_binary(&probe[..read])
}

/// Whether a blob's leading bytes can be text: valid UTF-8 up to a character
/// the cut may have truncated. The history and staged readers take a whole
/// blob as text by this rule, so a blob this refuses would have been skipped
/// as binary at any size.
pub fn is_text_head(probe: &[u8]) -> bool {
    std::str::from_utf8(probe)
        .map(|_| true)
        .unwrap_or_else(|error| error.error_len().is_none())
}

fn read_text_bounded(reader: impl std::io::Read, max_bytes: u64) -> Option<String> {
    use std::io::Read;
    let mut bytes = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    if is_binary(&bytes) {
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Build a sorted vector of line-start byte offsets for `content`.
pub fn line_starts(content: &str) -> Vec<usize> {
    let mut starts = Vec::with_capacity(content.len() / 40 + 1);
    starts.push(0);
    for (i, b) in content.bytes().enumerate() {
        if b == b'\n' {
            starts.push(i + 1);
        }
    }
    starts
}

/// Given a byte offset and the line-start index, return (1-based line, 1-based column).
pub fn line_col(starts: &[usize], offset: usize) -> (usize, usize) {
    let idx = match starts.binary_search(&offset) {
        Ok(i) => i,
        Err(i) => i - 1,
    };
    (idx + 1, offset - starts[idx] + 1)
}

/// Extract `radius` lines around `line_index` (0-based) from the content.
pub fn context_lines(content: &str, starts: &[usize], line_index: usize, radius: usize) -> String {
    if starts.is_empty() {
        return String::new();
    }
    let first = line_index.saturating_sub(radius);
    let last = (line_index + radius).min(starts.len() - 1);
    let mut out = String::new();
    for i in first..=last {
        let start = starts[i];
        let end = starts.get(i + 1).copied().unwrap_or(content.len());
        let line = &content[start..end.min(content.len())];
        let trimmed = line.trim_end_matches(['\n', '\r']);
        out.push_str(&format!("{:>5} │ {}\n", i + 1, trimmed));
    }
    out
}

/// Turn a relative display path into a cross-platform string.
#[cfg(test)]
pub fn display_path(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

#[cfg(test)]
mod tests {
    #[test]
    fn bounded_text_read_caps_actual_bytes_when_the_input_grows() {
        struct GrowingInput(std::rc::Rc<std::cell::Cell<usize>>);
        impl std::io::Read for GrowingInput {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                buffer.fill(b'a');
                self.0.set(self.0.get() + buffer.len());
                Ok(buffer.len())
            }
        }
        let bytes_read = std::rc::Rc::new(std::cell::Cell::new(0));
        assert!(super::read_text_bounded(GrowingInput(bytes_read.clone()), 1024).is_none());
        assert_eq!(bytes_read.get(), 1025);
    }
    use super::{
        collect_files, collect_source_files, collect_source_files_bounded, detect_language,
        discover_lockfiles, discover_lockfiles_bounded, read_text_file, tracked_listing_paths,
        under_ignored_directory, CollectFilesOptions, CollectionBudget, CollectionError,
    };
    use std::fs;
    use std::path::{Path, PathBuf};

    fn fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".git")).unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::write(root.path().join(".git/config"), "[core]\n").unwrap();
        fs::write(root.path().join(".gitignore"), "ignored.rs\n").unwrap();
        fs::write(root.path().join("ignored.rs"), "ignored\n").unwrap();
        fs::write(root.path().join("src/main.rs"), "fn main() {}\n").unwrap();
        root
    }

    fn repository_with_tracked_file(
        relative: &str,
        contents: &str,
        gitignore: &str,
    ) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        fs::write(root.path().join(".gitignore"), gitignore).unwrap();
        for args in [
            vec!["init", "--quiet"],
            vec!["add", "--force", "--", relative],
            vec![
                "-c",
                "user.name=oxAudit tests",
                "-c",
                "user.email=tests@oxaudit.invalid",
                "commit",
                "--quiet",
                "-m",
                "fixture",
            ],
        ] {
            let output = std::process::Command::new("git")
                .args(&args)
                .current_dir(root.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        root
    }

    #[test]
    fn source_collection_fails_when_the_file_budget_is_exceeded() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(root.path().join("one.rs"), "one").expect("fixture");
        fs::write(root.path().join("two.rs"), "two").expect("fixture");

        let result = collect_source_files_bounded(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
            CollectionBudget {
                max_files: 1,
                max_bytes: 1024,
            },
            None,
        );

        assert_eq!(result, Err(CollectionError::FileLimitExceeded { limit: 1 }));
        assert!(result
            .expect_err("file budget")
            .to_string()
            .contains("smaller subdirectory"));
    }

    #[test]
    fn source_collection_fails_when_the_byte_budget_is_exceeded() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(root.path().join("large.rs"), "123456789").expect("fixture");

        let result = collect_source_files_bounded(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
            CollectionBudget {
                max_files: 10,
                max_bytes: 8,
            },
            None,
        );

        assert_eq!(result, Err(CollectionError::ByteLimitExceeded { limit: 8 }));
        assert!(result
            .expect_err("byte budget")
            .to_string()
            .contains("ignore rules"));
    }

    #[test]
    fn a_subdirectory_scan_does_not_spend_its_budget_on_project_siblings() {
        let project = tempfile::tempdir().expect("project");
        let requested = project.path().join("src");
        let sibling = project.path().join("generated");
        fs::create_dir(&requested).expect("requested directory");
        fs::create_dir(&sibling).expect("sibling directory");
        fs::write(requested.join("main.rs"), "fn main() {}\n").expect("requested fixture");
        fs::write(sibling.join("one.rs"), "one\n").expect("sibling fixture");
        fs::write(sibling.join("two.rs"), "two\n").expect("sibling fixture");

        let collection = collect_source_files_bounded(
            &requested,
            CollectFilesOptions {
                project_root: project.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
            CollectionBudget {
                max_files: 1,
                max_bytes: 1024,
            },
            None,
        )
        .expect("only the requested subtree consumes its inventory budget");

        assert_eq!(collection.files.len(), 1);
        assert_eq!(
            collection.files[0].collection_relative_path,
            Path::new("main.rs")
        );
    }

    #[test]
    fn source_collection_honors_cancellation_during_discovery() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(root.path().join("one.rs"), "one").expect("fixture");
        let cancel = std::sync::atomic::AtomicBool::new(true);

        let result = collect_source_files_bounded(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
            CollectionBudget::default(),
            Some(&cancel),
        );

        assert_eq!(result, Err(CollectionError::Cancelled));
    }

    #[test]
    fn lockfile_discovery_fails_instead_of_returning_a_partial_inventory() {
        let root = tempfile::tempdir().expect("tempdir");
        fs::write(root.path().join("Cargo.lock"), "").expect("fixture");
        fs::write(root.path().join("requirements.txt"), "package==1\n").expect("fixture");

        assert_eq!(
            discover_lockfiles_bounded(root.path(), root.path(), &[], 1, None),
            Err(CollectionError::FileLimitExceeded { limit: 1 })
        );
    }

    fn relative_files(root: &Path, include_git: bool) -> Vec<PathBuf> {
        let canonical_root = root.canonicalize().unwrap();
        let (files, _, _) = collect_files(
            root,
            CollectFilesOptions {
                project_root: root,
                include_git,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );
        files
            .into_iter()
            .map(|path| path.strip_prefix(&canonical_root).unwrap().to_path_buf())
            .collect()
    }

    #[test]
    fn iac_file_kinds_are_detected_for_scanning() {
        assert_eq!(detect_language(Path::new("Dockerfile")), Some("dockerfile"));
        assert_eq!(
            detect_language(Path::new("deploy/Dockerfile.prod")),
            Some("dockerfile")
        );
        assert_eq!(
            detect_language(Path::new("build.dockerfile")),
            Some("dockerfile")
        );
        assert_eq!(detect_language(Path::new("main.tf")), Some("terraform"));
        assert_eq!(detect_language(Path::new("prod.tfvars")), Some("terraform"));
        assert_eq!(detect_language(Path::new("deployment.yaml")), Some("yaml"));
        assert_eq!(detect_language(Path::new("k8s/service.yml")), Some("yaml"));
        assert_eq!(
            detect_language(Path::new(".github/workflows/build.yml")),
            Some("github-actions")
        );
        // A plain yaml file outside a workflow directory stays a manifest.
        assert_eq!(
            detect_language(Path::new("config/application.yml")),
            Some("yaml")
        );
        assert_eq!(
            detect_language(Path::new("workflows/ingress.yaml")),
            Some("yaml")
        );
        assert_eq!(detect_language(Path::new("notes.txt")), None);
    }

    #[test]
    fn include_git_toggle_controls_the_git_metadata_directory() {
        let root = fixture();

        let excluded = relative_files(root.path(), false);
        let included = relative_files(root.path(), true);

        assert!(!excluded.contains(&PathBuf::from(".git/config")));
        assert!(
            included.contains(&PathBuf::from(".git/config")),
            "Include .git must make metadata files available to the scan"
        );
    }

    #[test]
    fn gitignore_remains_respected_for_both_metadata_toggle_states() {
        let root = fixture();

        for include_git in [false, true] {
            assert!(
                !relative_files(root.path(), include_git).contains(&PathBuf::from("ignored.rs")),
                "Include .git must not invert ordinary .gitignore behavior"
            );
        }
    }

    #[test]
    fn tracked_and_ignored_file_is_collected() {
        let root = repository_with_tracked_file(
            "config/production.json",
            "{\"awsAccessKey\":\"secret\"}\n",
            "config/production.json\n",
        );

        let files = relative_files(root.path(), false);

        assert!(
            files.contains(&PathBuf::from("config/production.json")),
            "Git never ignores a tracked file: {files:?}",
        );
    }

    #[test]
    fn malformed_or_unsafe_listing_records_do_not_hide_the_tracked_files_beside_them() {
        let mut listing =
            b"100644 0123456789abcdef0123456789abcdef01234567 0\tfirst.json\0".to_vec();
        for bad_record in [
            // A path that leaves the repository, or names nothing.
            &b"100644 0123456789abcdef0123456789abcdef01234567 0\t../outside.json\0"[..],
            b"100644 0123456789abcdef0123456789abcdef01234567 0\t/absolute.json\0",
            b"100644 0123456789abcdef0123456789abcdef01234567 0\tconfig/../../escape.json\0",
            b"100644 0123456789abcdef0123456789abcdef01234567 0\t\0",
            // A header that is not `<mode> <object> <stage>`.
            b"100644 0123456789abcdef0123456789abcdef01234567\0",
            b"100644 0123456789abcdef0123456789abcdef01234567 staged\tsrc/main.rs\0",
            // A gitlink names a directory, not a source file.
            b"160000 0123456789abcdef0123456789abcdef01234567 0\tvendor/tool\0",
        ] {
            listing.extend_from_slice(bad_record);
        }
        listing
            .extend_from_slice(b"100644 0123456789abcdef0123456789abcdef01234567 0\tlast.json\0");

        assert_eq!(
            tracked_listing_paths(&listing),
            [PathBuf::from("first.json"), PathBuf::from("last.json")]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_listing_name_that_is_not_utf8_keeps_its_bytes() {
        use std::os::unix::ffi::OsStrExt;

        let listing = b"100644 0123456789abcdef0123456789abcdef01234567 0\tconfig/keys-\xff.env\0";

        assert_eq!(
            tracked_listing_paths(listing),
            [PathBuf::from(std::ffi::OsStr::from_bytes(
                b"config/keys-\xff.env"
            ))]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_tracked_file_with_a_non_utf8_name_does_not_hide_the_tracked_files_beside_it() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let root = tempfile::tempdir().unwrap();
        let odd_name = OsStr::from_bytes(b"config/keys-\xff.env");
        fs::create_dir(root.path().join("config")).unwrap();
        fs::write(root.path().join(".gitignore"), "config/\n").unwrap();
        fs::write(
            root.path().join("config/production.json"),
            "{\"awsAccessKey\":\"secret\"}\n",
        )
        .unwrap();
        if let Err(error) = fs::write(root.path().join(odd_name), "key=secret\n") {
            // Filesystems such as APFS reject names that are not valid UTF-8
            // (EILSEQ), so the fixture this test pins cannot exist there; the
            // Linux CI still exercises it for real.
            if error.raw_os_error() == Some(92) {
                return;
            }
            panic!("could not create the invalid-utf-8 fixture: {error}");
        }
        for args in [
            vec![OsStr::new("init"), OsStr::new("--quiet")],
            vec![
                OsStr::new("add"),
                OsStr::new("--force"),
                OsStr::new("--"),
                odd_name,
                OsStr::new("config/production.json"),
            ],
        ] {
            let output = std::process::Command::new("git")
                .args(&args)
                .current_dir(root.path())
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }

        let files = relative_files(root.path(), false);

        assert!(
            files.contains(&PathBuf::from("config/production.json")),
            "the tracked file beside the odd name: {files:?}"
        );
        assert!(
            files.contains(&PathBuf::from(odd_name)),
            "the tracked file with the odd name: {files:?}"
        );
    }

    #[test]
    fn untracked_and_ignored_file_remains_excluded_without_a_skip() {
        let root = tempfile::tempdir().unwrap();
        let output = std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(root.path())
            .output()
            .unwrap();
        assert!(output.status.success());
        fs::create_dir(root.path().join("config")).unwrap();
        fs::write(root.path().join(".gitignore"), "config/production.json\n").unwrap();
        fs::write(root.path().join("config/production.json"), "local\n").unwrap();

        let (files, skipped, _) = collect_files(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );

        assert!(!files.contains(
            &root
                .path()
                .join("config/production.json")
                .canonicalize()
                .unwrap()
        ));
        assert_eq!(skipped, 0);
    }

    #[test]
    fn an_ignored_directory_is_matched_by_its_name_at_any_depth() {
        let ignored = vec!["vendor".to_owned(), "node_modules".to_owned()];
        for (path, expected) in [
            // Named at the top and nested below other directories.
            ("vendor/lib.js", true),
            ("packages/node_modules/x.js", true),
            // Always left out, whatever the ignore list says.
            ("a/.hg/config", true),
            ("a/.svn/entries", true),
            // The file's own name is not a directory, and names are whole.
            ("src/vendor", false),
            ("vendored/lib.js", false),
            ("src/lib.js", false),
        ] {
            assert_eq!(
                under_ignored_directory(Path::new(path), &ignored),
                expected,
                "{path}"
            );
        }
        assert!(!under_ignored_directory(Path::new("lib.js"), &ignored));
    }

    #[test]
    fn explicit_ignore_still_excludes_a_tracked_file() {
        let root = repository_with_tracked_file("config/production.json", "secret\n", "config/\n");
        let ignored = vec!["config".to_owned()];

        let (files, skipped, _) = collect_files(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &ignored,
            },
        );

        assert!(!files.contains(
            &root
                .path()
                .join("config/production.json")
                .canonicalize()
                .unwrap()
        ));
        assert_eq!(skipped, 0);
    }

    #[test]
    fn non_git_directory_keeps_ignore_only_collection() {
        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join(".gitignore"), "ignored.rs\n").unwrap();
        fs::write(root.path().join("ignored.rs"), "ignored\n").unwrap();
        fs::write(root.path().join("main.rs"), "fn main() {}\n").unwrap();

        let files = relative_files(root.path(), false);

        assert!(!files.contains(&PathBuf::from("ignored.rs")));
        assert!(files.contains(&PathBuf::from("main.rs")));
    }

    #[test]
    fn tracked_file_is_collected_from_a_root_narrower_than_the_repository() {
        let root = repository_with_tracked_file("config/production.json", "secret\n", "config/\n");

        let collection = collect_source_files(
            &root.path().join("config"),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );

        assert_eq!(collection.files.len(), 1);
        assert_eq!(
            collection.files[0].project_relative_path,
            PathBuf::from("config/production.json")
        );
        assert_eq!(
            collection.files[0].collection_relative_path,
            PathBuf::from("production.json")
        );
    }

    #[test]
    fn tracked_and_ignored_files_consume_both_inventory_budgets() {
        let root = repository_with_tracked_file(
            "config/production.json",
            "secret\n",
            ".gitignore\nconfig/\n",
        );
        let options = CollectFilesOptions {
            project_root: root.path(),
            include_git: false,
            follow_symlinks: false,
            extra_ignored: &[],
        };

        let file_limited = collect_source_files_bounded(
            root.path(),
            options,
            CollectionBudget {
                max_files: 0,
                max_bytes: 1024,
            },
            None,
        );
        let byte_limited = collect_source_files_bounded(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
            CollectionBudget {
                max_files: 10,
                max_bytes: 3,
            },
            None,
        );

        assert_eq!(
            file_limited,
            Err(CollectionError::FileLimitExceeded { limit: 0 })
        );
        assert_eq!(
            byte_limited,
            Err(CollectionError::ByteLimitExceeded { limit: 3 })
        );
    }

    #[cfg(unix)]
    #[test]
    fn tracked_ignored_symlinks_keep_follow_and_containment_policy() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("shared")).unwrap();
        fs::write(root.path().join("shared/value.rs"), "inside\n").unwrap();
        fs::write(outside.path().join("outside.rs"), "outside\n").unwrap();
        symlink(
            root.path().join("shared/value.rs"),
            root.path().join("alias"),
        )
        .unwrap();
        symlink(
            outside.path().join("outside.rs"),
            root.path().join("external"),
        )
        .unwrap();
        fs::write(root.path().join(".gitignore"), "alias\nexternal\n").unwrap();
        for args in [
            &["init", "--quiet"][..],
            &["add", "--force", "--", "alias", "external"][..],
        ] {
            let output = std::process::Command::new("git")
                .args(args)
                .current_dir(root.path())
                .output()
                .unwrap();
            assert!(output.status.success());
        }

        for follow_symlinks in [false, true] {
            let collection = collect_source_files(
                root.path(),
                CollectFilesOptions {
                    project_root: root.path(),
                    include_git: false,
                    follow_symlinks,
                    extra_ignored: &[],
                },
            );
            assert!(collection.files.iter().all(|file| {
                file.canonical_path
                    .starts_with(root.path().canonicalize().unwrap())
            }));
            assert!(collection.files.iter().all(|file| {
                file.project_relative_path != Path::new("alias")
                    && file.project_relative_path != Path::new("external")
            }));
        }
    }

    #[test]
    fn direct_git_file_root_is_excluded_unless_git_metadata_is_enabled() {
        let root = fixture();
        let git_config = root.path().join(".git/config");

        let (excluded, _, _) = collect_files(
            &git_config,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );
        let (included, _, _) = collect_files(
            &git_config,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: true,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );

        assert!(
            excluded.is_empty(),
            "direct .git roots must obey include_git=false"
        );
        assert_eq!(included, [git_config.canonicalize().unwrap()]);
    }

    #[test]
    fn nested_collection_root_honors_project_gitignore_ancestry() {
        let root = fixture();
        fs::write(root.path().join("src/ignored.rs"), "ignored\n").unwrap();

        let (files, _, _) = collect_files(
            &root.path().join("src"),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );

        assert!(
            !files.contains(&root.path().join("src/ignored.rs").canonicalize().unwrap()),
            "a nested walk must retain the project root's .gitignore rules"
        );
        assert!(
            files.contains(&root.path().join("src/main.rs").canonicalize().unwrap()),
            "nested collection files: {files:?}",
        );
    }

    #[cfg(unix)]
    #[test]
    fn symlink_alias_to_git_metadata_cannot_bypass_exclusion() {
        use std::os::unix::fs::symlink;

        let root = fixture();
        let alias = root.path().join("metadata");
        symlink(root.path().join(".git"), &alias).unwrap();

        let (files, _, _) = collect_files(
            &alias,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: true,
                extra_ignored: &[],
            },
        );

        assert!(
            files.is_empty(),
            "a followed alias must not conceal .git metadata"
        );
    }

    #[cfg(unix)]
    #[test]
    fn followed_symlinks_remain_contained_in_the_project_root() {
        use std::os::unix::fs::symlink;

        let root = fixture();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("outside.rs");
        fs::write(&outside_file, "outside\n").unwrap();
        symlink(outside.path(), root.path().join("external")).unwrap();
        let canonical_root = root.path().canonicalize().unwrap();

        let (files, _, _) = collect_files(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: true,
                extra_ignored: &[],
            },
        );

        assert!(
            files
                .iter()
                .all(|path| path.canonicalize().unwrap().starts_with(&canonical_root)),
            "followed symlinks must not collect files outside the project root: {files:?}"
        );
    }

    #[test]
    fn lockfile_discovery_never_descends_into_git_metadata() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".git")).unwrap();
        fs::write(root.path().join("Cargo.lock"), "").unwrap();
        fs::write(root.path().join(".git/package-lock.json"), "{}").unwrap();

        let files = discover_lockfiles(root.path(), root.path(), &[]);

        assert_eq!(
            files,
            [root.path().join("Cargo.lock").canonicalize().unwrap()],
        );
    }

    #[cfg(unix)]
    #[test]
    fn lexical_git_alias_to_ordinary_content_is_excluded() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("ordinary")).unwrap();
        fs::write(root.path().join("ordinary/config"), "ordinary\n").unwrap();
        symlink(root.path().join("ordinary"), root.path().join(".git")).unwrap();

        let (files, _, _) = collect_files(
            &root.path().join(".git/config"),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: true,
                extra_ignored: &[],
            },
        );

        assert!(
            files.is_empty(),
            "lexical .git components must remain excluded"
        );
    }

    #[test]
    fn project_boundary_preserves_nested_negation_without_parent_ignore_leakage() {
        let parent = tempfile::tempdir().unwrap();
        let project = parent.path().join("project");
        let nested = project.join("nested");
        fs::create_dir_all(&nested).unwrap();
        fs::write(
            parent.path().join(".gitignore"),
            "project/nested/parent-only.txt\n",
        )
        .unwrap();
        fs::write(nested.join(".gitignore"), "*.rs\n!keep.rs\n").unwrap();
        fs::write(nested.join("drop.rs"), "drop\n").unwrap();
        fs::write(nested.join("keep.rs"), "keep\n").unwrap();
        fs::write(nested.join("parent-only.txt"), "visible\n").unwrap();

        let (files, _, _) = collect_files(
            &nested,
            CollectFilesOptions {
                project_root: &project,
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );

        assert!(
            files.contains(&nested.join("keep.rs").canonicalize().unwrap()),
            "boundary collection files: {files:?}",
        );
        assert!(!files.contains(&nested.join("drop.rs").canonicalize().unwrap()));
        assert!(
            files.contains(&nested.join("parent-only.txt").canonicalize().unwrap()),
            "ignore files above the explicit project boundary must not apply",
        );
    }

    #[cfg(unix)]
    #[test]
    fn followed_internal_alias_returns_stable_canonical_paths_before_reads() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("shared")).unwrap();
        fs::write(root.path().join("shared/value.rs"), "inside\n").unwrap();
        fs::write(outside.path().join("value.rs"), "outside\n").unwrap();
        let alias = root.path().join("alias");
        symlink(root.path().join("shared"), &alias).unwrap();

        let (excluded, _, _) = collect_files(
            &alias,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );
        let (included, _, _) = collect_files(
            &alias,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: true,
                extra_ignored: &[],
            },
        );

        assert!(excluded.is_empty());
        assert_eq!(
            included,
            [root.path().join("shared/value.rs").canonicalize().unwrap()],
        );
        fs::remove_file(&alias).unwrap();
        symlink(outside.path(), &alias).unwrap();
        assert_eq!(
            read_text_file(&included[0], 1024).as_deref(),
            Some("inside\n")
        );
    }

    #[cfg(unix)]
    #[test]
    fn project_gitignore_cannot_be_bypassed_by_a_followed_internal_alias_root() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("shared")).unwrap();
        fs::write(root.path().join("shared/exposed.rs"), "exposed\n").unwrap();
        fs::write(root.path().join(".gitignore"), "alias\n").unwrap();
        let alias = root.path().join("alias");
        symlink(root.path().join("shared"), &alias).unwrap();

        let (files, _, _) = collect_files(
            &alias,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: true,
                extra_ignored: &[],
            },
        );

        assert!(
            files.is_empty(),
            "the lexical alias identity must remain subject to project .gitignore: {files:?}",
        );
    }

    #[cfg(unix)]
    #[test]
    fn followed_internal_alias_retains_safe_lexical_relative_identities() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("shared")).unwrap();
        fs::write(root.path().join("shared/value.rs"), "inside\n").unwrap();
        let alias = root.path().join("alias");
        symlink(root.path().join("shared"), &alias).unwrap();

        let collection = collect_source_files(
            &alias,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: true,
                extra_ignored: &[],
            },
        );

        assert_eq!(collection.files.len(), 1);
        assert_eq!(
            collection.files[0].canonical_path,
            root.path().join("shared/value.rs").canonicalize().unwrap(),
        );
        assert_eq!(
            collection.files[0].project_relative_path,
            PathBuf::from("alias/value.rs"),
        );
        assert_eq!(
            collection.files[0].collection_relative_path,
            PathBuf::from("value.rs"),
        );

        let project_collection = collect_source_files(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: true,
                extra_ignored: &[],
            },
        );
        let physical_file = root.path().join("shared/value.rs").canonicalize().unwrap();
        let identities: Vec<_> = project_collection
            .files
            .iter()
            .filter(|file| file.canonical_path == physical_file)
            .map(|file| file.project_relative_path.clone())
            .collect();
        assert_eq!(
            identities,
            [PathBuf::from("shared/value.rs")],
            "a project-wide followed walk keeps one canonical file with its direct identity",
        );
    }

    #[test]
    fn skipped_file_metric_does_not_count_traversed_directories() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join("src/nested")).unwrap();
        fs::write(root.path().join("src/nested/main.rs"), "fn main() {}\n").unwrap();

        let (files, skipped, _) = collect_files(
            root.path(),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );

        assert_eq!(files.len(), 1);
        assert_eq!(
            skipped, 0,
            "walking ordinary directories must not inflate files_skipped",
        );
    }

    #[test]
    fn ordinary_direct_file_and_subdirectory_roots_use_the_same_source_policy() {
        let root = fixture();
        let direct_file = root.path().join("src/main.rs");
        let (file, _, _) = collect_files(
            &direct_file,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );
        let (subdirectory, _, _) = collect_files(
            &root.path().join("src"),
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );

        let canonical_file = direct_file.canonicalize().unwrap();
        assert_eq!(file.as_slice(), std::slice::from_ref(&canonical_file));
        assert_eq!(subdirectory, [canonical_file]);

        let direct_collection = collect_source_files(
            &direct_file,
            CollectFilesOptions {
                project_root: root.path(),
                include_git: false,
                follow_symlinks: false,
                extra_ignored: &[],
            },
        );
        assert_eq!(
            direct_collection.files[0].collection_relative_path,
            PathBuf::from("main.rs"),
            "a direct file root needs a safe non-empty matching/display identity",
        );
    }

    #[test]
    fn dependency_discovery_finds_gitignored_lockfiles_but_never_direct_git_roots() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".git")).unwrap();
        fs::write(root.path().join(".gitignore"), "Cargo.lock\n").unwrap();
        fs::write(root.path().join("Cargo.lock"), "").unwrap();
        fs::write(root.path().join(".git/package-lock.json"), "{}").unwrap();

        assert_eq!(
            discover_lockfiles(root.path(), root.path(), &[]),
            [root.path().join("Cargo.lock").canonicalize().unwrap()],
        );
        assert!(discover_lockfiles(root.path(), &root.path().join(".git"), &[],).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn dependency_discovery_rejects_a_symlink_root_outside_its_boundary() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("Cargo.lock"), "").unwrap();
        let alias = root.path().join("external");
        symlink(outside.path(), &alias).unwrap();

        assert!(discover_lockfiles(&alias, &alias, &[]).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn lockfile_discovery_reports_unreadable_directories_instead_of_complete() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("Cargo.lock"), "").unwrap();
        let locked = root.path().join("service");
        fs::create_dir(&locked).unwrap();
        fs::write(locked.join("package-lock.json"), "{}").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read_dir(&locked).is_ok() {
            // Running with privileges that ignore directory modes.
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
            return;
        }

        let result = discover_lockfiles_bounded(root.path(), root.path(), &[], 16, None);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

        let error = result.expect_err("an unreadable directory may hide lockfiles");
        assert!(
            matches!(error, CollectionError::LockfileDiscoveryIncomplete { .. }),
            "{error:?}"
        );
        let message = error.to_string();
        assert!(
            message.contains("incomplete dependency coverage"),
            "{message}"
        );
        assert!(message.contains("service"), "{message}");

        // An ignored directory is never read, so the user can opt out.
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let ignored =
            discover_lockfiles_bounded(root.path(), root.path(), &["service".into()], 16, None);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            ignored.unwrap(),
            [root.path().join("Cargo.lock").canonicalize().unwrap()]
        );
    }

    #[cfg(unix)]
    #[test]
    fn lockfile_discovery_tolerates_dangling_symlinks_it_never_follows() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        fs::write(root.path().join("Cargo.lock"), "").unwrap();
        symlink(root.path().join("missing"), root.path().join("dangling")).unwrap();
        symlink(root.path().join("gone.lock"), root.path().join("yarn.lock")).unwrap();

        assert_eq!(
            discover_lockfiles_bounded(root.path(), root.path(), &[], 16, None).unwrap(),
            [root.path().join("Cargo.lock").canonicalize().unwrap()]
        );
    }

    #[test]
    fn uv_lock_is_a_discovered_lockfile() {
        assert!(super::is_lockfile_name("uv.lock"));
    }
}

#[cfg(test)]
mod project_file_budget_tests {
    #[test]
    fn project_files_beside_lock_files_do_not_exhaust_the_lockfile_budget() {
        // Every locked .NET project has a project file next to its
        // packages.lock.json; counting both against one budget halved what a
        // solution could hold before the scan refused.
        let root = tempfile::tempdir().unwrap();
        for index in 0..3 {
            let project = root.path().join(format!("P{index}"));
            std::fs::create_dir_all(&project).unwrap();
            std::fs::write(project.join(format!("P{index}.csproj")), "<Project />").unwrap();
            std::fs::write(
                project.join("packages.lock.json"),
                "{\"version\":1,\"dependencies\":{}}",
            )
            .unwrap();
        }
        let mut found = super::discover_lockfiles_bounded(root.path(), root.path(), &[], 4, None)
            .expect("three lock files fit a budget of four");
        assert_eq!(found.len(), 6);
        crate::deps::drop_shadowed_lockfiles(&mut found);
        assert_eq!(found.len(), 3);
    }
}
