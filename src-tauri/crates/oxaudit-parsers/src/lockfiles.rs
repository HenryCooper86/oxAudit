use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;

use crate::models::Dependency;

pub const MAX_LOCKFILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_LOCKFILES: usize = 256;
pub const MAX_DEPENDENCIES: usize = 100_000;
pub(crate) const RESOURCE_LIMIT_PREFIX: &str = "resource limit:";

pub fn is_resource_limit_error(error: &str) -> bool {
    error.starts_with(RESOURCE_LIMIT_PREFIX)
}

/// Every lockfile name [`parse_lockfile_content`] has a parser for.
pub const LOCKFILE_NAMES: [&str; 22] = [
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "go.sum",
    "Pipfile.lock",
    "Gemfile.lock",
    "composer.lock",
    "pom.xml",
    "requirements.txt",
    "gradle.lockfile",
    "packages.lock.json",
    "poetry.lock",
    "go.mod",
    "bun.lock",
    "mix.lock",
    "pubspec.lock",
    "uv.lock",
    "npm-shrinkwrap.json",
    "gems.locked",
    "pdm.lock",
    "deno.lock",
];

/// Kind identifiers returned to the UI.
pub fn lockfile_kind(name: &str) -> &'static str {
    match name {
        "package-lock.json" => "npm",
        "yarn.lock" => "yarn",
        "pnpm-lock.yaml" => "pnpm",
        "Cargo.lock" => "cargo",
        "go.sum" => "go",
        "Pipfile.lock" => "pipenv",
        "Gemfile.lock" => "bundler",
        "composer.lock" => "composer",
        "pom.xml" => "maven",
        "requirements.txt" => "pip",
        "gradle.lockfile" => "gradle",
        "packages.lock.json" => "nuget",
        "poetry.lock" => "poetry",
        "go.mod" => "gomod",
        "bun.lock" => "bun",
        "mix.lock" => "mix",
        "pubspec.lock" => "pubspec",
        "uv.lock" => "uv",
        // The publishable form of package-lock.json, and Bundler's
        // alternative name for Gemfile.lock: same formats, same parsers.
        "npm-shrinkwrap.json" => "npm",
        "gems.locked" => "bundler",
        "pdm.lock" => "pdm",
        "deno.lock" => "deno",
        MSBUILD_FORMAT => "msbuild",
        _ => "unknown",
    }
}

/// Whether `path` is a pip requirements file: `requirements.txt`, the common
/// variants (`requirements-dev.txt`, `requirements_test.txt`,
/// `requirements.prod.txt`, `dev-requirements.txt`) and any `.txt` file in a
/// `requirements/` directory (`requirements/base.txt`).
pub fn is_requirements_file(path: &Path) -> bool {
    let Some(stem) = path
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(".txt"))
    else {
        return false;
    };
    !stem.is_empty()
        && (stem.starts_with("requirements")
            || stem.ends_with("-requirements")
            || stem.ends_with("_requirements")
            || path
                .parent()
                .and_then(|parent| parent.file_name())
                .and_then(|name| name.to_str())
                == Some("requirements"))
}

pub use crate::msbuild::is_msbuild_project;

/// The format name every .NET project file (`*.csproj`, `*.fsproj`,
/// `*.vbproj`) is parsed as.
pub const MSBUILD_FORMAT: &str = "project.csproj";

/// The parser format for a discovered file: its own name for the fixed
/// lockfile names, and `requirements.txt` for every pip requirements file.
pub fn lockfile_format(path: &Path) -> Option<&'static str> {
    let name = path.file_name()?.to_str()?;
    LOCKFILE_NAMES
        .iter()
        .copied()
        .find(|known| *known == name)
        .or_else(|| is_requirements_file(path).then_some("requirements.txt"))
        .or_else(|| is_msbuild_project(path).then_some(MSBUILD_FORMAT))
}

/// [`lockfile_kind`] for a discovered path, so requirements variants such as
/// `requirements-dev.txt` are read as pip requirements.
pub fn lockfile_kind_for_path(path: &Path) -> &'static str {
    lockfile_format(path).map_or("unknown", lockfile_kind)
}

/// Map a lockfile kind to the OSV ecosystem name.
pub fn ecosystem_for_kind(kind: &str) -> &'static str {
    match kind {
        "npm" | "yarn" | "pnpm" => "npm",
        "cargo" => "crates.io",
        "go" => "Go",
        "pipenv" | "pip" | "poetry" | "uv" | "pdm" => "PyPI",
        "bundler" => "RubyGems",
        "gomod" => "Go",
        "bun" | "deno" => "npm",
        "mix" => "Hex",
        "pubspec" => "Pub",
        "composer" => "Packagist",
        "maven" | "gradle" => "Maven",
        "nuget" | "msbuild" => "NuGet",
        _ => "unknown",
    }
}

/// Parse a lockfile into dependencies. Returns Err with a human-readable
/// reason when the file cannot be understood.
pub fn parse_lockfile(path: &Path, kind: &str) -> Result<Vec<Dependency>, String> {
    parse_lockfile_inventory(path, kind).map(|inventory| inventory.dependencies)
}

/// A parsed lockfile: its dependencies plus inventory notes about entries the
/// parser read but could not turn into a checked dependency (for example a
/// `pom.xml` version oxAudit cannot resolve). Notes describe incomplete
/// advisory coverage the user should see; they are not parser failures.
#[derive(Debug, Default)]
pub struct LockfileInventory {
    pub dependencies: Vec<Dependency>,
    /// Inventory caveats (e.g. pom dependencies skipped for unresolved
    /// versions); the dependency scan reports them as inventory notes.
    pub notes: Vec<String>,
}

/// Like [`parse_lockfile`], but keeps the inventory notes.
pub fn parse_lockfile_inventory(path: &Path, kind: &str) -> Result<LockfileInventory, String> {
    parse_lockfile_inventory_with_limit(path, kind, MAX_LOCKFILE_BYTES)
}

/// Parse a .NET project file, resolving centrally managed versions from the
/// nearest `Directory.Packages.props` between the project's directory and
/// `scan_root` (inclusive). Nothing above the scan root is read; a symlinked
/// props file is ignored.
pub fn parse_msbuild_inventory(path: &Path, scan_root: &Path) -> Result<LockfileInventory, String> {
    let content = read_bounded_text(path, MAX_LOCKFILE_BYTES)?;
    let scan_root = scan_root
        .canonicalize()
        .map_err(|error| format!("read failed: {error}"))?;
    // MSBuild imports the nearest Directory.Packages.props, Directory.Build.props
    // and Directory.Build.targets above a project; each is looked for
    // separately, and nothing above the scan root is read.
    let mut central_file = None;
    let mut found_central = false;
    let mut build_files: Vec<std::path::PathBuf> = Vec::new();
    let mut found_props = false;
    let mut found_targets = false;
    let mut symlink_notes = Vec::new();
    let mut directory = path.parent();
    while let Some(dir) = directory {
        let canonical = match dir.canonicalize() {
            Ok(canonical) => canonical,
            Err(_) => break,
        };
        if !canonical.starts_with(&scan_root) {
            break;
        }
        // The nearest file of each name is the one MSBuild uses. A symlink
        // is not read, but it still ends that file's search: falling through
        // to an outer file would apply pins this project does not use.
        let mut nearest = |name: &str, found: &mut bool| -> Option<std::path::PathBuf> {
            if *found {
                return None;
            }
            let candidate = canonical.join(name);
            let metadata = std::fs::symlink_metadata(&candidate).ok()?;
            *found = true;
            if metadata.file_type().is_symlink() {
                symlink_notes.push(format!(
                    "{} is a symlink and was not read; the packages it declares or pins are not checked",
                    candidate.display()
                ));
                None
            } else {
                metadata.is_file().then_some(candidate)
            }
        };
        if let Some(file) = nearest("Directory.Packages.props", &mut found_central) {
            central_file = Some(file);
        }
        if let Some(file) = nearest("Directory.Build.props", &mut found_props) {
            build_files.push(file);
        }
        if let Some(file) = nearest("Directory.Build.targets", &mut found_targets) {
            build_files.push(file);
        }
        if canonical == scan_root {
            break;
        }
        directory = dir.parent();
    }
    let central = match &central_file {
        Some(file) => Some(crate::msbuild::parse_central_versions(&read_bounded_text(
            file,
            MAX_LOCKFILE_BYTES,
        )?)?),
        None => None,
    };
    let mut project = crate::msbuild::parse_project(&content, central.as_ref())?;
    for file in &build_files {
        let shared = read_bounded_text(file, MAX_LOCKFILE_BYTES)?;
        project.merge(
            crate::msbuild::parse_project(&shared, central.as_ref())
                .map_err(|error| format!("{}: {error}", file.display()))?,
        );
    }
    if let Some(central) = &central {
        project.merge(crate::msbuild::MsbuildInventory::from_pins(
            central.global_references(),
        ));
        project.unchecked.extend(central.notes().iter().cloned());
    }
    project.unchecked.extend(symlink_notes);
    let packages_config = path.with_file_name("packages.config");
    if std::fs::symlink_metadata(&packages_config).is_ok_and(|metadata| metadata.is_file()) {
        project.merge(crate::msbuild::parse_packages_config(&read_bounded_text(
            &packages_config,
            MAX_LOCKFILE_BYTES,
        )?)?);
    }
    let lockfile = path.to_string_lossy().replace('\\', "/");
    Ok(inventory_from(
        registry_packages(project.packages),
        project.unchecked,
        "NuGet",
        &lockfile,
    ))
}

/// Read a dependency file as text, refusing one larger than `max_bytes`
/// before reading it whole: the one bounded read every lockfile goes through.
fn read_bounded_text(path: &Path, max_bytes: u64) -> Result<String, String> {
    let metadata = std::fs::metadata(path).map_err(|error| format!("read failed: {error}"))?;
    if metadata.len() > max_bytes {
        return Err(format!(
            "{RESOURCE_LIMIT_PREFIX} lockfile exceeds {max_bytes} bytes; scan a smaller \
             subdirectory or exclude that generated/vendor path"
        ));
    }
    let file = std::fs::File::open(path).map_err(|error| format!("read failed: {error}"))?;
    let mut content = String::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_string(&mut content)
        .map_err(|error| format!("read failed: {error}"))?;
    if content.len() as u64 > max_bytes {
        return Err(format!(
            "{RESOURCE_LIMIT_PREFIX} lockfile exceeds {max_bytes} bytes; scan a smaller \
             subdirectory or exclude that generated/vendor path"
        ));
    }
    Ok(content)
}

#[cfg(test)]
fn parse_lockfile_with_limit(
    path: &Path,
    kind: &str,
    max_bytes: u64,
) -> Result<Vec<Dependency>, String> {
    parse_lockfile_inventory_with_limit(path, kind, max_bytes)
        .map(|inventory| inventory.dependencies)
}

/// One locked package. `source` is `None` for the ecosystem's package
/// registry and `git`, `local` or `url` for code that did not come from it;
/// only registry packages are advisory queries (see
/// [`crate::models::is_queryable_dependency`]).
#[derive(Debug, Clone, PartialEq, Eq)]
struct LockedPackage {
    name: String,
    version: String,
    source: Option<&'static str>,
}

fn registry_packages(packages: Vec<(String, String)>) -> Vec<LockedPackage> {
    packages
        .into_iter()
        .map(|(name, version)| LockedPackage {
            name,
            version,
            source: None,
        })
        .collect()
}

fn complete(dependencies: Vec<Dependency>) -> LockfileInventory {
    LockfileInventory {
        dependencies,
        notes: Vec::new(),
    }
}

fn parse_lockfile_inventory_with_limit(
    path: &Path,
    kind: &str,
    max_bytes: u64,
) -> Result<LockfileInventory, String> {
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    // A file reached through a requirements `-r` include can have any name;
    // its `pip` kind selects the requirements parser.
    let name = lockfile_format(path)
        .or_else(|| (kind == "pip").then_some("requirements.txt"))
        .unwrap_or(file_name);
    let lockfile = path.to_string_lossy().replace('\\', "/");
    let content = read_bounded_text(path, max_bytes)?;
    if name == "go.sum" && !path.with_file_name("go.mod").is_file() {
        return Err(
            "go.sum is checksum history, not an installed inventory; supply the sibling go.mod"
                .into(),
        );
    }
    parse_lockfile_text(name, kind, &lockfile, &content)
}

/// Parse lockfile text that is already in memory. `name` is the lockfile's
/// file name (`Cargo.lock`, `pom.xml`, ...), which selects the format and its
/// ecosystem and is recorded as each dependency's `lockfile`.
///
/// This is the parsing half of [`parse_lockfile_inventory`] without the file
/// read and its size limit, so callers holding untrusted bytes (and the fuzz
/// harness) reach the same parsers. A `go.sum` is only validated here: it is
/// checksum history, so the file-based entry point additionally refuses one
/// that has no sibling `go.mod`.
pub fn parse_lockfile_content(name: &str, content: &str) -> Result<LockfileInventory, String> {
    parse_lockfile_text(name, lockfile_kind(name), name, content)
}

fn parse_lockfile_text(
    name: &str,
    kind: &str,
    lockfile: &str,
    content: &str,
) -> Result<LockfileInventory, String> {
    parse_lockfile_text_with(name, kind, lockfile, content, None)
}

fn parse_lockfile_text_with(
    name: &str,
    kind: &str,
    lockfile: &str,
    content: &str,
    central: Option<&crate::msbuild::CentralVersions>,
) -> Result<LockfileInventory, String> {
    let ecosystem = ecosystem_for_kind(kind).to_string();
    let lockfile = lockfile.to_string();

    if name == "package-lock.json" || name == "npm-shrinkwrap.json" {
        let root: serde_json::Value = serde_json::from_str(content)
            .map_err(|error| format!("invalid package-lock.json: {error}"))?;
        if root.get("packages").is_some() {
            let mut dependencies = super::relationships::parse_packages(&root)?;
            for dependency in &mut dependencies {
                dependency.lockfile = lockfile.clone();
            }
            return Ok(complete(dependencies));
        }
    }
    if name == "go.mod" {
        let (dependencies, notes) = super::go_inventory::parse_inventory(content, &lockfile)?;
        return Ok(LockfileInventory {
            dependencies,
            notes,
        });
    }
    if name == "go.sum" {
        super::go_inventory::validate_sums(content)?;
        return Ok(LockfileInventory::default());
    }
    if name == "Gemfile.lock" || name == "gems.locked" {
        let mut inventory = complete(parse_gemfile_lock(content, &lockfile)?);
        attach_relationships(name, content, &mut inventory.dependencies);
        return Ok(inventory);
    }
    let mut notes = Vec::new();
    let packages = match name {
        "package-lock.json" | "npm-shrinkwrap.json" => parse_package_lock(content)?,
        "yarn.lock" => parse_yarn_lock(content)?,
        "pnpm-lock.yaml" => registry_packages(parse_pnpm_lock(content)?),
        "Cargo.lock" => parse_cargo_lock(content)?,
        "Pipfile.lock" => {
            let (packages, pipfile_notes) = parse_pipfile_lock(content)?;
            notes = pipfile_notes;
            registry_packages(packages)
        }
        "composer.lock" => parse_composer_lock(content)?,
        "pom.xml" => {
            let (packages, pom_notes) = parse_pom(content)?;
            notes = pom_notes;
            registry_packages(packages)
        }
        "requirements.txt" => {
            let (packages, requirement_notes) = parse_requirements(content)?;
            notes = requirement_notes;
            registry_packages(packages)
        }
        "gradle.lockfile" => registry_packages(parse_gradle_lockfile(content)?),
        "packages.lock.json" => registry_packages(parse_packages_lock_json(content)?),
        "poetry.lock" => parse_poetry_lock(content)?,
        "uv.lock" => parse_uv_lock(content)?,
        "pdm.lock" => parse_pdm_lock(content)?,
        "deno.lock" => {
            let (packages, deno_notes) = parse_deno_lock(content)?;
            notes = deno_notes;
            packages
        }
        MSBUILD_FORMAT => {
            let project = crate::msbuild::parse_project(content, central)?;
            notes = project.unchecked;
            registry_packages(project.packages)
        }
        "bun.lock" => registry_packages(parse_bun_lock(content)?),
        "mix.lock" => registry_packages(parse_mix_lock(content)?),
        "pubspec.lock" => parse_pubspec_lock(content)?,
        _ => return Err("unsupported lockfile".into()),
    };

    let mut inventory = inventory_from(packages, notes, &ecosystem, &lockfile);
    attach_relationships(name, content, &mut inventory.dependencies);
    Ok(inventory)
}

/// Whether an occurrence warning is about the inventory itself (a
/// non-registry source, a Ruby platform variant) rather than about
/// relationship evidence. Scans surface inventory warnings as notes;
/// relationship warnings stay on the occurrence, where the dependency-path
/// view shows them.
pub fn is_inventory_warning(warning: &str) -> bool {
    warning.contains("Registry advisory lookup is skipped")
        || warning.starts_with("Ruby platform variant:")
}

/// Add relationship evidence for formats whose lockfile records both the
/// edges and the project's direct declarations. The dependency set and its
/// order are never changed; only `status`, `paths` and `warnings` move.
/// Formats without that evidence stay `unavailable`.
fn attach_relationships(name: &str, content: &str, dependencies: &mut [Dependency]) {
    use crate::graph_paths::{build, compute, merge};
    let Some(built) = build(name, content) else {
        return;
    };
    let graph = match built {
        Ok(graph) => graph,
        Err(error) => {
            // The inventory parsed, so keep it and say why relationships are unknown.
            let message: String = format!("Relationship evidence unavailable: {error}")
                .chars()
                .take(240)
                .collect();
            for dependency in dependencies {
                dependency.occurrence.warnings.push(message.clone());
            }
            return;
        }
    };
    let mut by_coordinate: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (index, node) in graph.nodes.iter().enumerate() {
        by_coordinate
            .entry((node.name.clone(), node.version.clone()))
            .or_default()
            .push(index);
    }
    let sources: Vec<Option<String>> = graph.nodes.iter().map(|n| n.source.clone()).collect();
    let evidence = compute(graph);
    for dependency in dependencies {
        let key = (dependency.name.clone(), dependency.version.clone());
        let Some(nodes) = by_coordinate.get(&key) else {
            dependency.occurrence.warnings.push(
                "Relationship evidence unavailable: this package has no entry in the lockfile's dependency graph".into(),
            );
            continue;
        };
        let merged = merge(nodes.iter().map(|&i| (&sources[i], &evidence[i])).collect());
        dependency.occurrence.status = merged.status.into();
        dependency.occurrence.paths = merged.paths;
        dependency.occurrence.warnings.extend(merged.warnings);
    }
}

/// Turn parsed packages into inventory dependencies: non-registry sources
/// are marked and warned about, so they are inventoried but never queried.
fn inventory_from(
    packages: Vec<LockedPackage>,
    notes: Vec<String>,
    ecosystem: &str,
    lockfile: &str,
) -> LockfileInventory {
    let ecosystem = ecosystem.to_string();
    let lockfile = lockfile.to_string();
    let dependencies = packages
        .into_iter()
        .map(|package| {
            let mut occurrence = crate::models::DependencyOccurrence {
                status: "unavailable".into(),
                ..Default::default()
            };
            if let Some(source) = package.source {
                occurrence.source = Some(source.into());
                occurrence.local_workspace = source == "local";
                occurrence.warnings.push(format!(
                    "{} {} is from a {source} source, not the {ecosystem} registry; its declared \
                     version does not prove a registry release. Registry advisory lookup is \
                     skipped; review its source code.",
                    package.name, package.version
                ));
            }
            Dependency {
                license: None,
                occurrence,
                ecosystem: ecosystem.clone(),
                name: package.name,
                version: package.version,
                lockfile: lockfile.clone(),
            }
        })
        .collect();
    LockfileInventory {
        dependencies,
        notes,
    }
}

pub fn extend_dependencies_bounded(
    aggregate: &mut Vec<Dependency>,
    incoming: Vec<Dependency>,
    max_dependencies: usize,
) -> Result<(), String> {
    if aggregate
        .len()
        .checked_add(incoming.len())
        .is_none_or(|total| total > max_dependencies)
    {
        return Err(format!(
            "{RESOURCE_LIMIT_PREFIX} dependency scan exceeds {max_dependencies} packages; scan a \
             smaller subdirectory or add ignore rules"
        ));
    }
    aggregate.extend(incoming);
    Ok(())
}

fn dependency_key(dependency: &Dependency) -> (String, String, String) {
    (
        dependency.ecosystem.clone(),
        dependency.name.clone(),
        dependency.version.clone(),
    )
}

// ------------------------------------------------------------------ parsers

fn parse_package_lock(content: &str) -> Result<Vec<LockedPackage>, String> {
    let root: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("invalid package-lock.json: {e}"))?;
    let root_object = root
        .as_object()
        .ok_or_else(|| "invalid package-lock.json: expected an object".to_string())?;
    if !root_object.contains_key("packages") && !root_object.contains_key("dependencies") {
        return Err(
            "invalid package-lock.json: expected packages or dependencies inventory".into(),
        );
    }

    if root.get("packages").is_some() {
        return super::relationships::parse_packages(&root).map(|dependencies| {
            dependencies
                .into_iter()
                .map(|dependency| LockedPackage {
                    name: dependency.name,
                    version: dependency.version,
                    source: match dependency.occurrence.source.as_deref() {
                        Some("local") => Some("local"),
                        Some("git") => Some("git"),
                        Some(_) => Some("url"),
                        None => None,
                    },
                })
                .collect()
        });
    }

    // v1: "dependencies" object (recursive)
    fn walk_deps(node: &serde_json::Value, out: &mut Vec<LockedPackage>) -> Result<(), String> {
        if let Some(deps_value) = node.get("dependencies") {
            let deps = deps_value.as_object().ok_or_else(|| {
                "invalid package-lock.json: dependencies must be an object".to_string()
            })?;
            for (name, val) in crate::sorted_entries(deps) {
                let dependency = val.as_object().ok_or_else(|| {
                    format!("invalid package-lock.json: dependency {name:?} must be an object")
                })?;
                let no_version =
                    || format!("invalid package-lock.json: dependency {name:?} has no version");
                let recorded = dependency
                    .get("version")
                    .and_then(|v| v.as_str())
                    .filter(|version| !version.trim().is_empty());
                let resolved = dependency.get("resolved").and_then(|v| v.as_str());
                // npm 6 keeps a git, file or tarball resolution in `version`
                // itself; a v1-shaped file written by a newer npm keeps it in
                // `resolved`. Either way the package stays in the inventory,
                // marked so it is never asked about as a registry release.
                let source =
                    super::relationships::resolution_source(recorded.unwrap_or_default(), resolved);
                let version = match recorded {
                    Some(version) => version,
                    // A link with no version of its own is recorded the way
                    // the v2/v3 inventory records it: an empty version.
                    None if source.is_some() => "",
                    None => return Err(no_version()),
                };
                if name.trim().is_empty() {
                    return Err(no_version());
                }
                // v1 aliases record the registry identity as `npm:name@version`.
                // An alias that names no package or no resolution at all is
                // malformed data, not an entry to fabricate or silently drop.
                if let Some(aliased) = version.strip_prefix("npm:") {
                    let (target, target_version) = split_name_range(aliased);
                    let readable_name = !target.is_empty()
                        && !target.contains('\\')
                        && if let Some(scoped) = target.strip_prefix('@') {
                            scoped
                                .split_once('/')
                                .is_some_and(|(scope, name)| !scope.is_empty() && !name.is_empty())
                        } else {
                            !target.contains('@')
                        };
                    if !readable_name || target_version.is_empty() {
                        return Err(format!(
                            "invalid package-lock.json: dependency {name:?} has an unresolved alias version"
                        ));
                    }
                    out.push(LockedPackage {
                        name: target,
                        version: target_version.clone(),
                        source: super::relationships::resolution_source(&target_version, resolved),
                    });
                } else {
                    out.push(LockedPackage {
                        name: name.clone(),
                        version: version.to_string(),
                        source,
                    });
                }
                walk_deps(val, out)?;
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk_deps(&root, &mut out)?;

    // A supported lockfile that declares an empty inventory is complete: it
    // should yield zero OSV queries, not be recast as a parser failure.
    Ok(out)
}

/// Decode `%XX` escapes, as yarn writes the descriptor inside a `patch:`.
fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && index + 2 < bytes.len()
            && bytes[index + 1].is_ascii_hexdigit()
            && bytes[index + 2].is_ascii_hexdigit()
        {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3]).unwrap_or("0");
            out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The package name and registry source of one yarn block selector.
///
/// `range` is everything after the package name's `@`. Yarn (Berry and
/// classic) names non-registry resolutions by protocol; a `patch:` wraps the
/// descriptor of the package it patches, which is still that registry
/// release.
fn yarn_selector(selector: &str, classic: bool) -> Option<(String, Option<&'static str>)> {
    // Yarn writes one `patch:` around a patched descriptor; a second level is
    // tolerated, and anything deeper is not a lockfile yarn wrote. Bounded so
    // a hostile lockfile cannot recurse or re-decode without end.
    const MAX_PATCH_DEPTH: usize = 2;
    let mut owned: Option<String> = None;
    for _ in 0..=MAX_PATCH_DEPTH {
        let current = owned.as_deref().unwrap_or(selector);
        let (name, range) = split_yarn_selector(current);
        if let Some(inner) = range.strip_prefix("patch:") {
            let inner = inner
                .split_once('#')
                .map_or(inner, |(descriptor, _)| descriptor);
            owned = Some(percent_decode(inner));
            continue;
        }
        return yarn_resolution(name, range, classic);
    }
    None
}

/// Split a yarn selector into its package name and the range after the
/// name's `@` (a scoped name's leading `@` is part of the name).
fn split_yarn_selector(selector: &str) -> (&str, &str) {
    match selector
        .get(1..)
        .and_then(|rest| rest.find('@'))
        .map(|at| at + 1)
    {
        Some(at) => (&selector[..at], &selector[at + 1..]),
        None => (selector, ""),
    }
}

/// The package name and registry source for a selector whose range is not a
/// `patch:`.
fn yarn_resolution(
    name: &str,
    range: &str,
    classic: bool,
) -> Option<(String, Option<&'static str>)> {
    if let Some(target) = range.strip_prefix("npm:") {
        // Classic's npm: descriptor names the aliased package. Berry also
        // uses npm: for ordinary semver descriptors.
        let name = if classic || target.contains('@') {
            split_name_range(target).0
        } else {
            name.to_string()
        };
        return (!name.is_empty()).then_some((name, None));
    }
    let source = if ["workspace:", "file:", "link:", "portal:", "exec:"]
        .iter()
        .any(|protocol| range.starts_with(protocol))
    {
        Some("local")
    } else if [
        "git+",
        "git:",
        "git@",
        "ssh:",
        "github:",
        "gitlab:",
        "bitbucket:",
    ]
    .iter()
    .any(|protocol| range.starts_with(protocol))
    {
        Some("git")
    } else if range.starts_with("http://") || range.starts_with("https://") {
        let location = range.split_once('#').map_or(range, |(url, _)| url);
        if location.ends_with(".git") || range.contains("#commit=") {
            Some("git")
        } else {
            Some("url")
        }
    } else {
        None
    };
    let name = name.to_string();
    (!name.is_empty()).then_some((name, source))
}

fn parse_yarn_lock(content: &str) -> Result<Vec<LockedPackage>, String> {
    let mut out = Vec::new();
    let mut current_names: Vec<String> = Vec::new();
    let mut current_version: Option<String> = None;
    let mut field_indent: Option<usize> = None;
    let mut classic = false;

    /// Record one selector block. Yarn writes a version in every block it
    /// generates, so a block that names packages but records none — or whose
    /// selector cannot be read — is not an entry to drop quietly: it fails
    /// the file.
    fn flush(
        names: &[String],
        version: Option<&String>,
        classic: bool,
        out: &mut Vec<LockedPackage>,
    ) -> Result<(), String> {
        if names.is_empty() {
            return Ok(());
        }
        let invalid = |what: &str| format!("invalid yarn.lock: {what}");
        let Some(version) = version.filter(|version| !version.is_empty()) else {
            let listed = names
                .iter()
                .take(5)
                .map(|name| name.chars().take(120).collect::<String>())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(invalid(&format!("no version recorded for {listed}")));
        };
        for selector in names {
            let Some((name, source)) = yarn_selector(selector, classic) else {
                let brief = selector.chars().take(120).collect::<String>();
                return Err(invalid(&format!("unreadable selector {brief:?}")));
            };
            // Berry records workspace members with this placeholder.
            let source = if version == "0.0.0-use.local" {
                Some("local")
            } else {
                source
            };
            out.push(LockedPackage {
                name,
                version: version.clone(),
                source,
            });
        }
        Ok(())
    }

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let is_header = trimmed.ends_with(':') && !line.starts_with([' ', '\t']);
        if is_header {
            flush(&current_names, current_version.as_ref(), classic, &mut out)?;
            current_names.clear();
            current_version = None;
            field_indent = None;
            classic = false;
            if trimmed == "__metadata:" {
                continue;
            }
            let header = trimmed.trim_end_matches(':');
            for part in header.split(',') {
                let part = part.trim().trim_matches(['"', '\'']);
                if part.is_empty() {
                    continue;
                }
                current_names.push(part.to_owned());
            }
        } else if !current_names.is_empty() {
            let indent = line.len() - line.trim_start().len();
            if indent != *field_indent.get_or_insert(indent) {
                continue;
            }
            // Classic uses `version "1.2.3"`; Berry uses `version: 1.2.3`.
            if let Some(value) = trimmed
                .strip_prefix("version ")
                .or_else(|| trimmed.strip_prefix("version:"))
            {
                let value = value.trim().trim_matches(['"', '\'']);
                if !value.is_empty() {
                    classic = trimmed.starts_with("version ");
                    current_version = Some(value.to_string());
                }
            }
        }
    }
    flush(&current_names, current_version.as_ref(), classic, &mut out)?;

    // Yarn writes its format marker even for a project with no dependencies:
    // the `# yarn lockfile v1` comment (classic) or a `__metadata:` block
    // (Berry). With the marker, an empty inventory is complete; without it,
    // the file is not a readable yarn lockfile.
    let marked = content.lines().any(|line| {
        let line = line.trim_end();
        line == "# yarn lockfile v1" || line == "__metadata:"
    });
    if out.is_empty() && !marked {
        return Err("no packages found in yarn.lock".into());
    }
    Ok(out)
}

/// Split '"@scope/name@^1.2.3"' into ("@scope/name", "^1.2.3").
fn split_name_range(s: &str) -> (String, String) {
    let s = s.trim();
    if let Some((name, range)) = s.rsplit_once('@') {
        if name.is_empty() {
            // string starts with @ but has no @range (e.g. "@scope/name")
            (s.to_string(), String::new())
        } else {
            (name.to_string(), range.to_string())
        }
    } else {
        (s.to_string(), String::new())
    }
}

// Only YAML inventories retain source order; JSON inventories keep their
// existing deterministic key order.
type YamlPackages = indexmap::IndexMap<String, serde_json::Value>;

#[derive(serde::Deserialize)]
struct YamlPackageLockfile {
    packages: Option<YamlPackages>,
}

/// pnpm lockfiles across versions carry a `lockfileVersion` marker plus one
/// of a few known inventory sections. The envelope check separates a real
/// lockfile (possibly empty) from arbitrary YAML that happens to sit in a
/// file named `pnpm-lock.yaml`.
#[derive(serde::Deserialize)]
struct PnpmLockfile {
    #[serde(rename = "lockfileVersion")]
    lockfile_version: Option<serde_json::Value>,
    packages: Option<YamlPackages>,
    importers: Option<serde_json::Value>,
    snapshots: Option<serde_json::Value>,
    specifiers: Option<serde_json::Value>,
}

/// pnpm writes its format marker as an unquoted YAML number (`5.4`) or a
/// quoted string (`'6.0'`, `'9.0'`); YAML numbers arrive as f64 and string
/// forms must parse as numbers. Any positive numeric marker identifies a
/// pnpm lockfile — a whitelist would reject valid past (5.2) and future
/// markers, and f64 round-trips like 6.0/9.0 would not match a string list.
fn positive_pnpm_lockfile_version(value: &serde_json::Value) -> bool {
    let number = match value {
        serde_json::Value::Number(number) => number.as_f64(),
        serde_json::Value::String(text) => text.trim().parse::<f64>().ok(),
        _ => None,
    };
    number.is_some_and(|number| number.is_finite() && number > 0.0)
}

/// Explicit non-registry resolution specifiers. `git@` covers scp-style git
/// URLs, `github:`/`gitlab:`/`bitbucket:` the npm shorthand host forms.
pub(crate) fn nonregistry_protocol(text: &str) -> bool {
    [
        "link:",
        "file:",
        "workspace:",
        "git+",
        "http://",
        "https://",
        "git://",
        "git@",
        "github:",
        "gitlab:",
        "bitbucket:",
    ]
    .iter()
    .any(|protocol| text.starts_with(protocol))
}

/// Registry evidence inside an importer or specifier value. The default is
/// registry: numbers and plain strings — including alias identities such as
/// `@aspect-test/a@5.0.2` and peer-suffixed versions like
/// `18.2.0(react@18.2.0)`, which contain slashes — prove a registry
/// dependency. Only the explicit non-registry protocols above are local
/// resolutions that carry no registry version.
fn registry_version_evidence(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Number(_) => true,
        serde_json::Value::String(text) => !nonregistry_protocol(text),
        _ => false,
    }
}

#[derive(serde::Deserialize)]
struct PipfileLockfile {
    #[serde(rename = "_meta")]
    meta: Option<serde_json::Value>,
    default: Option<YamlPackages>,
    develop: Option<YamlPackages>,
}

pub(crate) fn parse_yaml_lockfile<T: serde::de::DeserializeOwned>(
    content: &str,
    name: &str,
) -> Result<T, String> {
    // Lockfiles are untrusted. Bound expansion as well as the file bytes
    // checked by the caller, and retain the previous YAML 1.2 scalar/merge behavior.
    let options = serde_saphyr::options! {
        strict_booleans: true,
        ignore_binary_tag_for_string: true,
        merge_keys: serde_saphyr::MergeKeyPolicy::AsOrdinary,
        with_snippet: false,
        budget: serde_saphyr::budget! {
            max_depth: 64,
            max_documents: 1,
            max_nodes: MAX_DEPENDENCIES * 16,
            max_events: MAX_DEPENDENCIES * 32,
            max_anchors: 1_024,
            max_aliases: 1_024,
            max_recorded_anchor_events: 100_000,
            max_recorded_anchor_bytes: MAX_LOCKFILE_BYTES as usize,
            max_total_scalar_bytes: MAX_LOCKFILE_BYTES as usize,
        },
        alias_limits: serde_saphyr::alias_limits! {
            max_total_replayed_events: 100_000,
            max_replay_stack_depth: 32,
            max_alias_expansions_per_anchor: 1_024,
        },
    };
    serde_saphyr::from_str_with_options(content, options).map_err(|error| {
        use serde_saphyr::Error;
        if matches!(
            error.without_snippet(),
            Error::Budget { .. }
                | Error::AliasReplayCounterOverflow { .. }
                | Error::AliasReplayLimitExceeded { .. }
                | Error::AliasExpansionLimitExceeded { .. }
                | Error::AliasReplayStackDepthExceeded { .. }
        ) {
            format!("{RESOURCE_LIMIT_PREFIX} {name}: {error}")
        } else {
            format!("invalid {name}: {error}")
        }
    })
}

/// Split a pnpm package key (`/name/1.0.0`, `name@1.0.0(peer@2)`,
/// `@scope/name@1.0.0_peer@2`) into name and version. Peer contexts are
/// install identities, not advisory versions.
pub(crate) fn pnpm_coordinate(key: &str) -> Option<(&str, &str)> {
    // v5 uses /name/version; v6+ uses name@version.
    let coordinate = key.trim_start_matches('/').split('(').next().unwrap_or("");
    let name_start = if coordinate.starts_with('@') {
        coordinate
            .find('/')
            .map(|slash| slash + 1)
            .unwrap_or(coordinate.len())
    } else {
        0
    };
    let separator = coordinate[name_start..]
        .find(['@', '/'])
        .map(|offset| name_start + offset)?;
    let name = &coordinate[..separator];
    // The `_` peer suffix is an install identity, not part of the version;
    // split it before inspecting the version itself.
    let version = coordinate[separator + 1..].split('_').next().unwrap_or("");
    (!name.is_empty() && !version.is_empty()).then_some((name, version))
}

fn parse_pnpm_lock(content: &str) -> Result<Vec<(String, String)>, String> {
    let root: PnpmLockfile = parse_yaml_lockfile(content, "pnpm-lock.yaml")?;
    // A real pnpm lockfile always declares its format version and at least
    // one of the known inventory sections; without both, the document is not
    // a readable pnpm inventory and must not scan as a complete empty one.
    if !root
        .lockfile_version
        .as_ref()
        .is_some_and(positive_pnpm_lockfile_version)
    {
        return Err("invalid pnpm-lock.yaml: unsupported or missing lockfileVersion".into());
    }
    if root.packages.is_none()
        && root.importers.is_none()
        && root.snapshots.is_none()
        && root.specifiers.is_none()
    {
        return Err("invalid pnpm-lock.yaml: no packages or importers inventory".into());
    }
    // The inventory sections are mappings in every pnpm format; a scalar
    // in their place (e.g. `importers: false`) is not a readable inventory.
    if let Some(importers) = &root.importers {
        if importers.as_object().is_none() {
            return Err("invalid pnpm-lock.yaml: importers must be a mapping".into());
        }
    }
    if let Some(snapshots) = &root.snapshots {
        if snapshots.as_object().is_none() {
            return Err("invalid pnpm-lock.yaml: snapshots must be a mapping".into());
        }
    }
    if let Some(specifiers) = &root.specifiers {
        if specifiers.as_object().is_none() {
            return Err("invalid pnpm-lock.yaml: specifiers must be a mapping".into());
        }
    }
    // An omitted or empty packages map is only a complete empty inventory
    // when nothing else declares a registry dependency. Importers and
    // specifiers that still pin registry versions, or a non-empty snapshots
    // map, mean the packages section was lost or truncated.
    if root
        .packages
        .as_ref()
        .is_none_or(|packages| packages.is_empty())
    {
        if let Some(importers) = root
            .importers
            .as_ref()
            .and_then(serde_json::Value::as_object)
        {
            for (_, importer) in crate::sorted_entries(importers) {
                let importer = importer
                    .as_object()
                    .ok_or("invalid pnpm-lock.yaml: importer entries must be mappings")?;
                for field in ["dependencies", "devDependencies", "optionalDependencies"] {
                    let Some(declarations) = importer.get(field) else {
                        continue;
                    };
                    let declarations = declarations.as_object().ok_or(
                        "invalid pnpm-lock.yaml: importer dependency sections must be mappings",
                    )?;
                    for (_, entry) in crate::sorted_entries(declarations) {
                        let evidence = match entry {
                            serde_json::Value::String(_) | serde_json::Value::Number(_) => {
                                registry_version_evidence(entry)
                            }
                            serde_json::Value::Object(_) => {
                                let entry = entry.as_object().expect("matched object");
                                for key in ["version", "specifier"] {
                                    if let Some(field_value) = entry.get(key) {
                                        if !matches!(
                                            field_value,
                                            serde_json::Value::String(_)
                                                | serde_json::Value::Number(_)
                                        ) {
                                            return Err(format!(
                                                "invalid pnpm-lock.yaml: importer {key} must be a string or number"
                                            ));
                                        }
                                    }
                                }
                                // The actual resolution wins: a local link
                                // version overrides a registry-looking
                                // specifier, and a registry version survives
                                // a non-registry specifier (tarballs keep
                                // their URL in the specifier).
                                match entry.get("version") {
                                    Some(version) => registry_version_evidence(version),
                                    None => match entry.get("specifier") {
                                        Some(specifier) => registry_version_evidence(specifier),
                                        None => {
                                            return Err("invalid pnpm-lock.yaml: importer dependency entry declares neither version nor specifier".into())
                                        }
                                    },
                                }
                            }
                            _ => {
                                return Err("invalid pnpm-lock.yaml: importer dependency entries must be strings, numbers, or specifier/version objects".into())
                            }
                        };
                        if evidence {
                            return Err("invalid pnpm-lock.yaml: importers declare registry dependencies but the packages inventory is missing".into());
                        }
                    }
                }
            }
        }
        if let Some(specifiers) = root
            .specifiers
            .as_ref()
            .and_then(serde_json::Value::as_object)
        {
            for (_, spec) in crate::sorted_entries(specifiers) {
                if !matches!(
                    spec,
                    serde_json::Value::String(_) | serde_json::Value::Number(_)
                ) {
                    return Err(
                        "invalid pnpm-lock.yaml: specifier values must be strings or numbers"
                            .into(),
                    );
                }
                if registry_version_evidence(spec) {
                    return Err("invalid pnpm-lock.yaml: specifiers declare registry dependencies but the packages inventory is missing".into());
                }
            }
        }
        if let Some(snapshots) = root
            .snapshots
            .as_ref()
            .and_then(serde_json::Value::as_object)
        {
            if !snapshots.is_empty() {
                return Err(
                    "invalid pnpm-lock.yaml: snapshots exist but the packages inventory is missing"
                        .into(),
                );
            }
        }
    }
    let mut out = Vec::new();
    if let Some(packages) = root.packages {
        for k in packages.keys() {
            let Some((name, version)) = pnpm_coordinate(k) else {
                return Err(format!(
                    "invalid pnpm-lock.yaml: unreadable package coordinate {k:?}"
                ));
            };
            // Git, link, and tarball resolutions keep their URL or path in
            // the coordinate; the same skip as bun.lock's: local and remote
            // sources have no registry version to query, and reporting the
            // URL or commit as an installed version would fabricate an
            // identity. These packages are excluded from the inventory and
            // from OSV queries, not reported with a false version.
            if version.contains(':') || version.contains('/') {
                continue;
            }
            out.push((name.to_string(), version.to_string()));
        }
    }
    // A supported lockfile that declares no registry packages (a project
    // with no dependencies, or only local/git sources) is a complete empty
    // inventory: it should yield zero OSV queries, not be recast as a
    // parser failure.
    Ok(out)
}

/// Cargo.lock packages without a `source` are workspace members or path
/// dependencies: project code, never a crates.io release. `git+` sources are
/// git checkouts. Only `registry+`/`sparse+` packages are registry queries.
fn parse_cargo_lock(content: &str) -> Result<Vec<LockedPackage>, String> {
    let root: toml::Value =
        toml::from_str(content).map_err(|e| format!("invalid Cargo.lock: {e}"))?;
    let mut out = Vec::new();
    if let Some(packages) = root.get("package").and_then(|p| p.as_array()) {
        for pkg in packages {
            let name = pkg
                .get("name")
                .and_then(|v| v.as_str())
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    "invalid Cargo.lock package: name must be a nonempty string".to_string()
                })?
                .to_string();
            let version = pkg
                .get("version")
                .and_then(|v| v.as_str())
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    format!("invalid Cargo.lock package {name}: version must be a nonempty string")
                })?
                .to_string();
            let source = match pkg.get("source") {
                None => Some("local"),
                Some(source) => {
                    let source = source.as_str().ok_or_else(|| {
                        format!("invalid Cargo.lock package {name}: source must be a string")
                    })?;
                    source.starts_with("git+").then_some("git")
                }
            };
            out.push(LockedPackage {
                name,
                version,
                source,
            });
        }
    }
    if out.is_empty() {
        return Err("no packages found in Cargo.lock".into());
    }
    Ok(out)
}

/// Bun's JSONC package map is keyed by installation location (including
/// aliases). The first tuple element carries the resolved package identity.
fn parse_bun_lock(content: &str) -> Result<Vec<(String, String)>, String> {
    let root = parse_bun_jsonc(content)?;
    let packages = root
        .get("packages")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "bun.lock has no packages object".to_string())?;
    let mut out = Vec::new();
    for (key, entry) in crate::sorted_entries(packages) {
        let invalid =
            || format!("invalid bun.lock package {key}: expected a resolved name@version tuple");
        let resolution = entry
            .as_array()
            .and_then(|tuple| tuple.first())
            .and_then(serde_json::Value::as_str)
            .ok_or_else(invalid)?;
        let start = usize::from(resolution.starts_with('@'));
        let at = resolution[start..].find('@').ok_or_else(invalid)? + start;
        let (name, version) = (&resolution[..at], &resolution[at + 1..]);
        if name.is_empty() || version.is_empty() {
            return Err(invalid());
        }
        // Local, git and tarball resolutions have no registry version to query.
        if version.contains(':') || version.contains('/') || version.starts_with("git+") {
            continue;
        }
        if !version.starts_with(|c: char| c.is_ascii_digit()) {
            return Err(invalid());
        }
        out.push((name.to_string(), version.to_string()));
    }
    Ok(out)
}

/// Normalize only JSONC comments and trailing commas, outside quoted strings.
/// Replacing bytes with whitespace preserves locations for serde diagnostics.
fn parse_bun_jsonc(content: &str) -> Result<serde_json::Value, String> {
    let mut bytes = content.as_bytes().to_vec();
    let mut quoted = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if quoted => i += 2,
            b'"' => {
                quoted = !quoted;
                i += 1;
            }
            b'/' if !quoted && bytes.get(i + 1) == Some(&b'/') => {
                while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n') {
                    bytes[i] = b' ';
                    i += 1;
                }
            }
            b'/' if !quoted && bytes.get(i + 1) == Some(&b'*') => {
                bytes[i..i + 2].fill(b' ');
                i += 2;
                while i + 1 < bytes.len() && &bytes[i..i + 2] != b"*/" {
                    if !matches!(bytes[i], b'\r' | b'\n') {
                        bytes[i] = b' ';
                    }
                    i += 1;
                }
                if i + 1 >= bytes.len() {
                    return Err("invalid bun.lock: unterminated comment".into());
                }
                bytes[i..i + 2].fill(b' ');
                i += 2;
            }
            _ => i += 1,
        }
    }
    quoted = false;
    i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' if quoted => i += 2,
            b'"' => {
                quoted = !quoted;
                i += 1;
            }
            b',' if !quoted => {
                let next = bytes[i + 1..]
                    .iter()
                    .find(|byte| !byte.is_ascii_whitespace());
                let previous = bytes[..i]
                    .iter()
                    .rev()
                    .find(|byte| !byte.is_ascii_whitespace());
                if matches!(next, Some(b'}' | b']'))
                    && !matches!(previous, None | Some(b'{' | b'[' | b','))
                {
                    bytes[i] = b' ';
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    serde_json::from_slice(&bytes).map_err(|error| format!("invalid bun.lock: {error}"))
}

/// `mix.lock`: an Erlang map of `"name" => {:hex, :name, "version", …}`.
/// `:git` and `:path` entries are project or remote code, not registry
/// packages, and are not inventoried. A `:hex` entry oxAudit cannot read is
/// a malformed inventory, not a package to skip.
fn parse_mix_lock(content: &str) -> Result<Vec<(String, String)>, String> {
    // Every mix.lock is one Elixir map literal, `%{}` when nothing is locked.
    let body = content.trim();
    if !(body.starts_with("%{") && body.ends_with('}')) {
        return Err("invalid mix.lock: expected an Elixir map (%{...})".into());
    }
    let mut out = Vec::new();
    for (index, line) in content.lines().enumerate() {
        // One package per line; the shape is fixed enough to read without an
        // Erlang term parser. A line that is not a `:hex` entry is a
        // `:git`/`:path` package or the map's own braces, none of which name
        // a registry package.
        if !line.contains("{:hex") {
            continue;
        }
        let invalid = || {
            format!(
                "invalid mix.lock: unreadable Hex entry on line {}",
                index + 1
            )
        };
        // `"name": {:hex, :atom, "version", …}: the atom names the package
        // again and the version is the first quoted field after it; the
        // checksum and dependencies follow in later fields.
        let rest = line.trim_start().strip_prefix('"').ok_or_else(invalid)?;
        let (name, rest) = rest.split_once("\": ").ok_or_else(invalid)?;
        let rest = rest.strip_prefix("{:hex,").ok_or_else(invalid)?;
        let (atom, tail) = rest.split_once(',').ok_or_else(invalid)?;
        if atom.trim().strip_prefix(':').is_none_or(str::is_empty) {
            return Err(invalid());
        }
        let after_open = tail.trim_start().strip_prefix('"').ok_or_else(invalid)?;
        let (version, after) = after_open.split_once('"').ok_or_else(invalid)?;
        if name.is_empty() || version.is_empty() || !after.trim_start().starts_with([',', '}']) {
            return Err(invalid());
        }
        out.push((name.to_string(), version.to_string()));
    }
    // A well-formed map whose entries are all git or path dependencies is a
    // complete, empty registry inventory.
    Ok(out)
}

/// `pubspec.lock`: YAML, one entry per package under `packages:`. Hosted
/// packages carry a registry version. `git` packages are inventoried as git
/// code: their version is the pubspec's claim, not a pub.dev release. `path`
/// is local code and `sdk` is the Dart/Flutter SDK itself — neither is
/// inventoried.
fn parse_pubspec_lock(content: &str) -> Result<Vec<LockedPackage>, String> {
    let root: YamlPackageLockfile = parse_yaml_lockfile(content, "pubspec.lock")?;
    let packages = root
        .packages
        .ok_or_else(|| "pubspec.lock has no packages map".to_string())?;
    let mut out = Vec::new();
    for (name, entry) in packages {
        let entry = entry
            .as_object()
            .ok_or_else(|| format!("invalid pubspec.lock package {name}: expected an object"))?;
        let source = entry
            .get("source")
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        if matches!(source, "path" | "sdk") {
            continue;
        }
        let version = entry
            .get("version")
            .and_then(serde_json::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                format!("invalid pubspec.lock package {name}: version must be a nonempty string")
            })?;
        if name.trim().is_empty() {
            return Err("invalid pubspec.lock package: name must be nonempty".into());
        }
        out.push(LockedPackage {
            name: name.to_string(),
            version: version.to_string(),
            source: (source == "git").then_some("git"),
        });
    }
    // A packages map holding only SDK and path packages is complete and empty.
    Ok(out)
}

/// Pinned `(name, version)` packages plus inventory notes.
type PipfileInventory = (Vec<(String, String)>, Vec<String>);

fn parse_pipfile_lock(content: &str) -> Result<PipfileInventory, String> {
    let root: PipfileLockfile = parse_yaml_lockfile(content, "Pipfile.lock")?;
    // Pipenv always writes `_meta` plus the `default`/`develop` sections;
    // a document with none of them is not a Pipfile.lock.
    if !root.meta.as_ref().is_some_and(serde_json::Value::is_object)
        && root.default.is_none()
        && root.develop.is_none()
    {
        return Err("invalid Pipfile.lock: no _meta, default or develop section".into());
    }
    let mut out = Vec::new();
    let mut unpinned = Vec::new();
    for map in [root.default, root.develop].into_iter().flatten() {
        for (name, val) in map {
            let entry = val.as_object().ok_or_else(|| {
                format!("invalid Pipfile.lock package {name}: expected an object")
            })?;
            match entry.get("version") {
                Some(version) => {
                    let version = version.as_str().map(str::trim).unwrap_or_default();
                    if name.trim().is_empty() || version.is_empty() {
                        return Err(format!(
                            "invalid Pipfile.lock package {name}: version must be a nonempty string"
                        ));
                    }
                    // Only `==` (and `===`) pins one release. Any other
                    // specifier — `>=`, `~=`, `!=` — names a constraint, not
                    // the installed version, and is never read as one.
                    match exact_pin(version) {
                        Some(pin) => out.push((name.to_string(), pin)),
                        None => unpinned.push(format!("{name} ({version})")),
                    }
                }
                // Git, path and direct-file requirements carry no registry
                // version; they are project or remote code, not PyPI releases.
                None if ["git", "path", "file", "editable"]
                    .iter()
                    .any(|key| entry.contains_key(*key)) => {}
                None => {
                    return Err(format!(
                        "invalid Pipfile.lock package {name}: no version or non-registry source"
                    ))
                }
            }
        }
    }
    let mut notes = Vec::new();
    if !unpinned.is_empty() {
        let plural = if unpinned.len() == 1 {
            "package"
        } else {
            "packages"
        };
        notes.push(format!(
            "not checked against advisories: {} Pipfile.lock {} without an exact `==` version \
             pin, so the installed release is not recorded: {}",
            unpinned.len(),
            plural,
            bounded_note_list(&unpinned)
        ));
    }
    // Sections whose entries are all git/path requirements (or are empty) are
    // a complete, empty registry inventory.
    Ok((out, notes))
}

fn parse_gemfile_lock(content: &str, lockfile: &str) -> Result<Vec<Dependency>, String> {
    static VERSION: once_cell::sync::Lazy<regex::Regex> =
        once_cell::sync::Lazy::new(|| regex::Regex::new(r"^[0-9]+(?:\.[0-9A-Za-z]+)*$").unwrap());
    static NAME: once_cell::sync::Lazy<regex::Regex> =
        once_cell::sync::Lazy::new(|| regex::Regex::new(r"^[A-Za-z0-9_.-]+$").unwrap());
    let mut out = Vec::new();
    let mut source = None;
    let mut in_specs = false;
    let mut saw_specs = false;
    for (index, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            source = match trimmed {
                "GEM" => Some("registry"),
                "GIT" => Some("git"),
                "PATH" => Some("local"),
                _ => None,
            };
            in_specs = false;
            continue;
        }
        let Some(source) = source else {
            continue;
        };
        if line == "  specs:" {
            in_specs = true;
            saw_specs = true;
            continue;
        }
        if !in_specs {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 6 {
            continue;
        } // Nested gem requirements, never resolved versions.
        let invalid = || format!("invalid Gemfile.lock specification on line {}", index + 1);
        if indent != 4 {
            return Err(invalid());
        }
        let (name, version) = trimmed.split_once(" (").ok_or_else(invalid)?;
        let version = version.strip_suffix(')').ok_or_else(invalid)?;
        let (version, platform) = version
            .split_once('-')
            .map_or((version, None), |(v, p)| (v, Some(p)));
        if !NAME.is_match(name) || !VERSION.is_match(version) || platform == Some("") {
            return Err(invalid());
        }
        let mut warnings = Vec::new();
        if source != "registry" {
            warnings.push(format!("{name} is from a {source} source; its declared gem version does not prove a RubyGems release. Registry advisory lookup is skipped; review its source code."));
        }
        if let Some(platform) = platform {
            warnings.push(format!("Ruby platform variant: {platform}; the lockfile may include platforms other than the current installation."));
        }
        out.push(Dependency {
            ecosystem: "RubyGems".into(),
            name: name.into(),
            version: version.into(),
            lockfile: lockfile.into(),
            license: None,
            occurrence: crate::models::DependencyOccurrence {
                source: Some(source.into()),
                platform: platform.map(str::to_string),
                local_workspace: source == "local",
                status: "unavailable".into(),
                warnings,
                ..Default::default()
            },
        });
    }
    if !saw_specs {
        return Err("no specification section found in Gemfile.lock".into());
    }
    Ok(out)
}

/// `composer.lock`. Path repositories (`dist`/`source` type `path`) are local
/// code, and a `dev-*` or `*-dev` version is a VCS branch rather than a
/// Packagist release; both are inventoried but not registry queries.
fn parse_composer_lock(content: &str) -> Result<Vec<LockedPackage>, String> {
    let root: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("invalid composer.lock: {e}"))?;
    // Composer always writes the `packages` array, empty for a project with
    // no dependencies; without it the document is not a composer.lock.
    if !root
        .as_object()
        .is_some_and(|object| object.contains_key("packages"))
    {
        return Err("invalid composer.lock: no packages inventory".into());
    }
    let mut out = Vec::new();
    for section in ["packages", "packages-dev"] {
        if let Some(value) = root.get(section) {
            let arr = value
                .as_array()
                .ok_or_else(|| format!("invalid composer.lock: {section} must be an array"))?;
            for pkg in arr {
                let name = pkg
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|value| !value.trim().is_empty())
                    .ok_or_else(|| {
                        "invalid composer.lock package: name must be a nonempty string".to_string()
                    })?
                    .to_string();
                let version = pkg
                    .get("version")
                    .and_then(|v| v.as_str())
                    .filter(|value| !value.trim_start_matches('v').trim().is_empty())
                    .ok_or_else(|| format!("invalid composer.lock package {name}: version must be a nonempty string"))?
                    .trim_start_matches('v').to_string();
                let repository_type = |key: &str| {
                    pkg.get(key)
                        .and_then(|value| value.get("type"))
                        .and_then(|value| value.as_str())
                };
                let source = if repository_type("dist") == Some("path")
                    || repository_type("source") == Some("path")
                {
                    Some("local")
                } else if version.starts_with("dev-") || version.ends_with("-dev") {
                    Some("git")
                } else {
                    None
                };
                out.push(LockedPackage {
                    name,
                    version,
                    source,
                });
            }
        }
    }
    Ok(out)
}

/// Placeholder expansion is bounded in nesting, output length and total
/// lookups: a hostile `pom.xml` must not turn `${...}` into a blow-up.
const MAX_POM_PROPERTY_DEPTH: usize = 16;
const MAX_POM_RESOLVED_CHARS: usize = 512;
const MAX_POM_PROPERTY_LOOKUPS: usize = 1_024;
const MAX_POM_NOTE_ITEMS: usize = 10;

/// Text of one POM element. An entity oxAudit cannot decode — one defined in
/// a DTD oxAudit does not read, or a malformed character reference — leaves
/// the text as written and marked: what stands on either side of it is not
/// one value, so such a coordinate is never looked up.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PomText {
    Decoded(String),
    Undecodable(String),
}

impl Default for PomText {
    fn default() -> Self {
        Self::Decoded(String::new())
    }
}

impl PomText {
    fn as_written(&self) -> &str {
        match self {
            Self::Decoded(text) | Self::Undecodable(text) => text,
        }
    }
}

/// Why a POM value does not resolve to a coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unresolved {
    /// A property this POM does not define, a cycle, or an expansion past the bounds.
    Undefined,
    /// An entity oxAudit cannot decode.
    Undecodable,
}

#[derive(Debug, Default)]
struct RawPomDependency {
    group: PomText,
    artifact: PomText,
    version: PomText,
}

/// Values a POM can reference about itself without fetching anything: its
/// own `<properties>` and the project/parent coordinates.
#[derive(Debug, Default)]
struct PomModel {
    properties: BTreeMap<String, PomText>,
    group: Option<PomText>,
    artifact: Option<PomText>,
    version: Option<PomText>,
    parent_group: Option<PomText>,
    parent_artifact: Option<PomText>,
    parent_version: Option<PomText>,
}

impl PomModel {
    fn lookup(&self, key: &str) -> Option<&PomText> {
        // Maven model values take precedence over user properties; a child's
        // version and groupId default to its parent's.
        let model = match key {
            "project.version" | "pom.version" | "version" => {
                self.version.as_ref().or(self.parent_version.as_ref())
            }
            "project.groupId" | "pom.groupId" | "groupId" => {
                self.group.as_ref().or(self.parent_group.as_ref())
            }
            "project.artifactId" | "pom.artifactId" | "artifactId" => self.artifact.as_ref(),
            "project.parent.version" | "parent.version" => self.parent_version.as_ref(),
            "project.parent.groupId" | "parent.groupId" => self.parent_group.as_ref(),
            "project.parent.artifactId" | "parent.artifactId" => self.parent_artifact.as_ref(),
            _ => None,
        };
        model.or_else(|| self.properties.get(key))
    }

    /// Expand `${...}` placeholders. `Err` means the value is undecodable, or
    /// references something this POM does not define (a parent or BOM
    /// property, an environment or settings value), is cyclic, or exceeds
    /// the bounds.
    fn resolve(
        &self,
        value: &PomText,
        depth: usize,
        lookups: &mut usize,
    ) -> Result<String, Unresolved> {
        let value: &str = match value {
            PomText::Decoded(text) => text,
            PomText::Undecodable(_) => return Err(Unresolved::Undecodable),
        };
        if depth > MAX_POM_PROPERTY_DEPTH {
            return Err(Unresolved::Undefined);
        }
        let mut out = String::new();
        let mut rest = value;
        while let Some(start) = rest.find("${") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let end = after.find('}').ok_or(Unresolved::Undefined)?;
            *lookups += 1;
            if *lookups > MAX_POM_PROPERTY_LOOKUPS {
                return Err(Unresolved::Undefined);
            }
            let resolved = self.resolve(
                self.lookup(&after[..end]).ok_or(Unresolved::Undefined)?,
                depth + 1,
                lookups,
            )?;
            out.push_str(&resolved);
            if out.len() > MAX_POM_RESOLVED_CHARS {
                return Err(Unresolved::Undefined);
            }
            rest = &after[end + 1..];
        }
        out.push_str(rest);
        if out.len() > MAX_POM_RESOLVED_CHARS {
            return Err(Unresolved::Undefined);
        }
        Ok(out)
    }
}

fn bounded_note_list(items: &[String]) -> String {
    let mut listed = items
        .iter()
        .take(MAX_POM_NOTE_ITEMS)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if items.len() > MAX_POM_NOTE_ITEMS {
        listed.push_str(&format!(", and {} more", items.len() - MAX_POM_NOTE_ITEMS));
    }
    listed
}

/// Versioned `(group:artifact, version)` coordinates plus inventory notes.
type PomInventory = (Vec<(String, String)>, Vec<String>);

/// Read the declared dependencies of one `pom.xml`. Placeholders resolve from
/// the POM's own `<properties>` and project/parent coordinates; parent POMs
/// and imported BOMs are not fetched. Dependencies whose version is managed
/// elsewhere, references an unresolvable property, is missing an artifactId,
/// or holds an entity oxAudit cannot decode are not queried — a literal
/// `${...}` is not a version — and are named in the returned notes so the gap
/// in advisory coverage stays visible.
fn parse_pom(content: &str) -> Result<PomInventory, String> {
    use quick_xml::events::Event;
    use quick_xml::{Reader, XmlVersion};

    let mut reader = Reader::from_str(content);
    let mut model = PomModel::default();
    let mut raw = Vec::new();
    let mut stack: Vec<String> = Vec::new();
    let mut saw_project = false;
    // The dependency being read and the stack depth of its element.
    let mut current: Option<(RawPomDependency, usize)> = None;
    let mut pending_text = String::new();
    // Whether `pending_text` holds an entity that could not be decoded.
    let mut pending_undecodable = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.name().as_ref().to_string();
                if stack.is_empty() {
                    if name != "project" {
                        return Err("invalid pom.xml: root element must be <project>".into());
                    }
                    saw_project = true;
                }
                pending_text.clear();
                pending_undecodable = false;
                // A dependency is declared directly inside `<dependencies>`
                // (or, leniently, `<dependencyManagement>`), never elsewhere.
                if name == "dependency"
                    && matches!(
                        stack.last().map(String::as_str),
                        Some("dependencies" | "dependencyManagement")
                    )
                {
                    current = Some((RawPomDependency::default(), stack.len() + 1));
                }
                stack.push(name);
            }
            Ok(Event::Empty(e)) => {
                if stack.is_empty() {
                    if e.name().as_ref() != "project" {
                        return Err("invalid pom.xml: root element must be <project>".into());
                    }
                    saw_project = true;
                } else if e.name().as_ref() == "dependency"
                    && matches!(
                        stack.last().map(String::as_str),
                        Some("dependencies" | "dependencyManagement")
                    )
                {
                    // `<dependency/>` declares a dependency that names nothing.
                    raw.push(RawPomDependency::default());
                }
            }
            Ok(Event::Text(t)) => {
                pending_text.push_str(&t.xml_content(XmlVersion::Implicit1_0));
            }
            Ok(Event::CData(t)) => {
                pending_text.push_str(&t.xml_content(XmlVersion::Implicit1_0));
            }
            // `&amp;` and `&#38;` arrive as their own events. A group or
            // artifact id containing one is unusual but legal.
            Ok(Event::GeneralRef(r)) => {
                let decoded = match r.resolve_char_ref() {
                    Ok(Some(ch)) => Some(ch.to_string()),
                    Ok(None) => {
                        quick_xml::escape::resolve_predefined_entity(&r).map(str::to_string)
                    }
                    Err(_) => None,
                };
                match decoded {
                    Some(decoded) => pending_text.push_str(&decoded),
                    None => {
                        // The text on either side of an undecoded entity is
                        // not one coordinate; it is kept as written and marked.
                        pending_undecodable = true;
                        pending_text.push('&');
                        pending_text.push_str(&r);
                        pending_text.push(';');
                    }
                }
            }
            Ok(Event::End(_)) => {
                let text = std::mem::take(&mut pending_text);
                let value = if std::mem::take(&mut pending_undecodable) {
                    PomText::Undecodable(text.trim().to_string())
                } else {
                    PomText::Decoded(text.trim().to_string())
                };
                let depth = stack.len();
                if !value.as_written().is_empty() {
                    let path = stack.iter().map(String::as_str).collect::<Vec<_>>();
                    match path.as_slice() {
                        ["project", "properties", key] => {
                            model.properties.insert((*key).to_string(), value.clone());
                        }
                        ["project", "groupId"] => model.group = Some(value.clone()),
                        ["project", "artifactId"] => model.artifact = Some(value.clone()),
                        ["project", "version"] => model.version = Some(value.clone()),
                        ["project", "parent", "groupId"] => {
                            model.parent_group = Some(value.clone())
                        }
                        ["project", "parent", "artifactId"] => {
                            model.parent_artifact = Some(value.clone())
                        }
                        ["project", "parent", "version"] => {
                            model.parent_version = Some(value.clone())
                        }
                        _ => {}
                    }
                    // Only the dependency's own children name it; exclusion
                    // coordinates nested deeper must not overwrite them.
                    if let Some((dependency, dependency_depth)) = &mut current {
                        if depth == *dependency_depth + 1 {
                            match stack.last().map(String::as_str) {
                                Some("groupId") => dependency.group = value.clone(),
                                Some("artifactId") => dependency.artifact = value.clone(),
                                Some("version") => dependency.version = value.clone(),
                                _ => {}
                            }
                        }
                    }
                }
                if current
                    .as_ref()
                    .is_some_and(|(_, dependency_depth)| *dependency_depth == depth)
                {
                    raw.push(current.take().expect("checked above").0);
                }
                stack.pop();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(format!("invalid pom.xml: {e}")),
            _ => {}
        }
    }
    if let Some(open) = stack.last() {
        return Err(format!("invalid pom.xml: unclosed <{open}> element"));
    }
    if !saw_project {
        return Err("invalid pom.xml: no <project> root element".into());
    }

    let mut out = Vec::new();
    let mut unversioned = Vec::new();
    let mut unresolved = Vec::new();
    let mut undecodable = Vec::new();
    let mut unnamed = Vec::new();
    let described = |coordinate: String, version: &str| {
        if version.is_empty() {
            coordinate
        } else {
            format!("{coordinate} ({version})")
        }
    };
    for dependency in raw {
        if dependency.artifact.as_written().is_empty() {
            // A <dependency> without an artifactId names no package oxAudit
            // could look up; it is counted, never dropped.
            let coordinate = if dependency.group.as_written().is_empty() {
                "<dependency>".to_string()
            } else {
                dependency.group.as_written().to_string()
            };
            unnamed.push(described(coordinate, dependency.version.as_written()));
            continue;
        }
        let mut lookups = 0;
        let group = model.resolve(&dependency.group, 0, &mut lookups);
        let artifact = model.resolve(&dependency.artifact, 0, &mut lookups);
        let version = model.resolve(&dependency.version, 0, &mut lookups);
        let display = |group: &str, artifact: &str| {
            if group.is_empty() {
                artifact.to_string()
            } else {
                format!("{group}:{artifact}")
            }
        };
        let undecoded = [&group, &artifact, &version]
            .into_iter()
            .any(|value| matches!(value, Err(Unresolved::Undecodable)));
        match (group.ok(), artifact.ok(), version.ok()) {
            (Some(group), Some(artifact), Some(version)) if !version.is_empty() => {
                out.push((display(&group, &artifact), version));
            }
            (Some(group), Some(artifact), Some(_)) => {
                unversioned.push(display(&group, &artifact));
            }
            _ if undecoded => undecodable.push(described(
                display(
                    dependency.group.as_written(),
                    dependency.artifact.as_written(),
                ),
                dependency.version.as_written(),
            )),
            _ => unresolved.push(format!(
                "{} ({})",
                display(
                    dependency.group.as_written(),
                    dependency.artifact.as_written()
                ),
                if dependency.version.as_written().is_empty() {
                    "no version"
                } else {
                    dependency.version.as_written()
                }
            )),
        }
    }

    let plural = |count: usize| {
        if count == 1 {
            "dependency"
        } else {
            "dependencies"
        }
    };
    let mut notes = Vec::new();
    if !unversioned.is_empty() {
        notes.push(format!(
            "not checked against advisories: {} Maven {} with no version in this POM (managed by \
             a parent POM or imported BOM, which oxAudit does not fetch): {}",
            unversioned.len(),
            plural(unversioned.len()),
            bounded_note_list(&unversioned)
        ));
    }
    if !unnamed.is_empty() {
        notes.push(format!(
            "not checked against advisories: {} Maven {} without an artifactId in this POM, so no \
             package can be named: {}",
            unnamed.len(),
            plural(unnamed.len()),
            bounded_note_list(&unnamed)
        ));
    }
    if !unresolved.is_empty() {
        notes.push(format!(
            "not checked against advisories: {} Maven {} using properties this POM does not \
             define (inherited, external, or cyclic): {}",
            unresolved.len(),
            plural(unresolved.len()),
            bounded_note_list(&unresolved)
        ));
    }
    if !undecodable.is_empty() {
        notes.push(format!(
            "not checked against advisories: {} Maven {} whose coordinate contains an XML entity \
             oxAudit cannot decode (it is defined in a DTD oxAudit does not read, or malformed): {}",
            undecodable.len(),
            plural(undecodable.len()),
            bounded_note_list(&undecodable)
        ));
    }
    if out.is_empty() && notes.is_empty() {
        if let (Some(group), Some(artifact)) = (&model.parent_group, &model.parent_artifact) {
            notes.push(format!(
                "declares no versioned dependencies; dependencies inherited from parent POM \
                 {}:{} are not fetched and were not checked against advisories",
                group.as_written(),
                artifact.as_written()
            ));
        }
    }
    Ok((out, notes))
}

#[cfg(test)]
fn parse_pom_xml(content: &str) -> Result<Vec<(String, String)>, String> {
    parse_pom(content).map(|(dependencies, _)| dependencies)
}

/// pip options that change where packages come from or how they install,
/// never which packages are installed. `-r`/`-c` are files: includes are
/// followed by discovery ([`requirements_includes`]) and constraints only
/// narrow versions of packages listed elsewhere.
const REQUIREMENTS_SKIPPED_OPTIONS: [&str; 17] = [
    "-i",
    "--index-url",
    "--extra-index-url",
    "--no-index",
    "-f",
    "--find-links",
    "--trusted-host",
    "--require-hashes",
    "--pre",
    "--only-binary",
    "--no-binary",
    "--prefer-binary",
    "--use-feature",
    "-r",
    "--requirement",
    "-c",
    "--constraint",
];

/// Logical requirement lines: continuations joined, comments and blank lines
/// dropped.
fn requirement_lines(content: &str) -> Vec<String> {
    let joined = content.replace("\\\r\n", " ").replace("\\\n", " ");
    joined
        .lines()
        .map(|line| {
            let line = line.trim();
            if line.starts_with('#') {
                ""
            } else {
                // pip treats ` #` (whitespace, then #) as a comment.
                line.split(" #").next().unwrap_or(line).trim()
            }
        })
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect()
}

/// The option a requirements line starts with and its value, accepting
/// `-r file`, `-rfile`, `--requirement file` and `--requirement=file`.
fn requirement_option(line: &str) -> Option<(&str, &str)> {
    if !line.starts_with('-') {
        return None;
    }
    let (token, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
    if let Some((option, value)) = token.split_once('=') {
        if option.starts_with("--") {
            return Some((option, value.trim()));
        }
    }
    if !token.starts_with("--") {
        // `-rfile`: the option is the first two characters. Split on a
        // character boundary, not byte 2, so `-é…` cannot cut a character.
        if let Some((split, _)) = token.char_indices().nth(2) {
            return Some((&token[..split], token[split..].trim()));
        }
    }
    Some((token, rest.trim()))
}

/// Files a requirements file includes with `-r`/`--requirement`, as written
/// (relative to the including file). Discovery scans them as requirements
/// files of their own.
pub fn requirements_includes(content: &str) -> Vec<String> {
    requirement_lines(content)
        .iter()
        .filter_map(|line| match requirement_option(line) {
            Some(("-r" | "--requirement", value)) if !value.is_empty() => Some(value.to_string()),
            _ => None,
        })
        .collect()
}

fn is_requirement_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// A direct file, path or URL reference with no package name.
fn is_unnamed_reference(line: &str) -> bool {
    line.starts_with(['.', '/', '~'])
        || line.contains("://")
        || line.starts_with("git+")
        || [".whl", ".tar.gz", ".zip", ".tar.bz2"]
            .iter()
            .any(|suffix| line.ends_with(suffix))
}

/// One PEP 440 specifier clause: an operator and a version, such as `>=2.0`
/// or `== 1.*`.
fn is_version_clause(clause: &str) -> bool {
    let clause = clause.trim();
    let version = ["===", "==", "!=", "<=", ">=", "~=", "<", ">"]
        .iter()
        .find_map(|operator| clause.strip_prefix(operator))
        .map(str::trim);
    version.is_some_and(|version| {
        !version.is_empty()
            && version.chars().all(|c| {
                c.is_ascii_alphanumeric() || matches!(c, '.' | '*' | '+' | '!' | '-' | '_')
            })
    })
}

/// The exact release a version specifier pins, if it pins one: `==1.0` or
/// `===1.0`, alone or alongside exclusions (`==1.0, !=0.9`). Ranges and
/// wildcards (`==1.*`) pin nothing.
fn exact_pin(specifier: &str) -> Option<String> {
    let mut pins = specifier.split(',').map(str::trim).filter_map(|clause| {
        clause
            .strip_prefix("===")
            .or_else(|| clause.strip_prefix("=="))
            .map(str::trim)
    });
    let version = pins.next()?;
    if pins.next().is_some()
        || version.is_empty()
        || !version
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '!' | '+'))
    {
        return None;
    }
    Some(version.to_string())
}

/// pip requirements. Exact pins (`==`, `===`) are the inventory. Lines pip
/// accepts that name no single registry release (version ranges, editable
/// installs, direct URL or path references) are named in notes, which the
/// dependency scan reports as unchecked, instead of failing the scan.
/// Anything pip would not read as a requirement is malformed.
/// Pinned `(name, version)` requirements plus inventory notes.
type RequirementsInventory = (Vec<(String, String)>, Vec<String>);

fn parse_requirements(content: &str) -> Result<RequirementsInventory, String> {
    let mut out = Vec::new();
    let mut unpinned = Vec::new();
    let mut editable = Vec::new();
    let mut direct = Vec::new();
    for line in requirement_lines(content) {
        let malformed = || format!("malformed requirement {line:?}: not a pip requirement line");
        if let Some((option, value)) = requirement_option(&line) {
            match option {
                "-e" | "--editable" if !value.is_empty() => editable.push(value.to_string()),
                option if REQUIREMENTS_SKIPPED_OPTIONS.contains(&option) => {}
                _ => return Err(malformed()),
            }
            continue;
        }
        // Environment markers and per-requirement options (`--hash=…`) do not
        // change which release a line names.
        let base = line.split(';').next().unwrap_or(&line);
        let base = base.split(" --").next().unwrap_or(base).trim();
        if let Some((name, reference)) = base.split_once('@') {
            let name = name.trim();
            let name = name.split_once('[').map_or(name, |(name, _)| name).trim();
            if !is_requirement_name(name) || reference.trim().is_empty() {
                return Err(malformed());
            }
            direct.push(name.to_string());
            continue;
        }
        if is_unnamed_reference(base) {
            direct.push(base.to_string());
            continue;
        }
        let name_end = base
            .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
            .unwrap_or(base.len());
        let name = &base[..name_end];
        let mut rest = base[name_end..].trim_start();
        if let Some(extras) = rest.strip_prefix('[') {
            let (_, after) = extras.split_once(']').ok_or_else(malformed)?;
            rest = after.trim_start();
        }
        // Legacy `name (>=1.0)` parentheses are accepted.
        let specifier = match rest.strip_prefix('(') {
            Some(inner) => inner.strip_suffix(')').ok_or_else(malformed)?.trim(),
            None => rest.trim(),
        };
        if !is_requirement_name(name)
            || (!specifier.is_empty() && !specifier.split(',').all(is_version_clause))
        {
            return Err(malformed());
        }
        match exact_pin(specifier) {
            Some(version) => out.push((name.to_string(), version)),
            None => unpinned.push(name.to_string()),
        }
    }
    let mut notes = Vec::new();
    let plural = |count: usize| {
        if count == 1 {
            "requirement"
        } else {
            "requirements"
        }
    };
    if !unpinned.is_empty() {
        notes.push(format!(
            "not checked against advisories: {} {} without an exact `==` version pin \
             (the installed release is not recorded): {}",
            unpinned.len(),
            plural(unpinned.len()),
            bounded_note_list(&unpinned)
        ));
    }
    if !editable.is_empty() {
        notes.push(format!(
            "not checked against advisories: {} editable {} (local or VCS source, not a \
             registry release): {}",
            editable.len(),
            plural(editable.len()),
            bounded_note_list(&editable)
        ));
    }
    if !direct.is_empty() {
        notes.push(format!(
            "not checked against advisories: {} direct URL or path {} (not a registry \
             release): {}",
            direct.len(),
            plural(direct.len()),
            bounded_note_list(&direct)
        ));
    }
    Ok((out, notes))
}

/// Gradle's dependency-locking format: one `group:artifact:version=classifiers`
/// entry per resolved module, grouped by module with a blank line and a
/// `# comment` header between groups. Coordinates become the same
/// `group:artifact` OSV Maven name a `pom.xml` produces.
fn parse_gradle_lockfile(content: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut saw_empty_marker = false;
    for (index, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let invalid = || {
            format!(
                "invalid gradle.lockfile line {}: expected group:artifact:version=configurations",
                index + 1
            )
        };
        let (coordinate, _classifiers) = line.split_once('=').ok_or_else(invalid)?;
        // `empty=` is Gradle's marker for configurations with no dependencies.
        if coordinate == "empty" {
            saw_empty_marker = true;
            continue;
        }
        let parts: Vec<&str> = coordinate.split(':').collect();
        if parts.len() < 3 || parts[0].is_empty() || parts[1].is_empty() || parts[2].is_empty() {
            return Err(invalid());
        }
        // Extra colon-separated segments exist for classifier coordinates
        // (`group:artifact:version:classifier`); the first three fields are
        // the identity OSV matches on.
        out.push((format!("{}:{}", parts[0], parts[1]), parts[2].to_string()));
    }
    // Gradle always writes an `empty=` line; with it and no modules, the
    // lockfile is a complete, empty inventory.
    if out.is_empty() && !saw_empty_marker {
        return Err("no locked modules or empty= marker found in gradle.lockfile".into());
    }
    Ok(out)
}

/// NuGet's restore lock format. Every target framework (including RID-specific
/// ones like `net8.0/linux-x64`) repeats the packages that apply to it; the
/// same pinned package under several targets is one dependency. Project
/// references carry no `resolved` version and are not registry packages.
fn parse_packages_lock_json(content: &str) -> Result<Vec<(String, String)>, String> {
    let root: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("invalid packages.lock.json: {e}"))?;
    let dependencies = root
        .get("dependencies")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "invalid packages.lock.json: no dependencies inventory".to_string())?;
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (_framework, packages) in crate::sorted_entries(dependencies) {
        let Some(packages) = packages.as_object() else {
            return Err("invalid packages.lock.json: framework inventory must be an object".into());
        };
        for (name, details) in crate::sorted_entries(packages) {
            if details.get("type").and_then(|value| value.as_str()) == Some("Project") {
                continue;
            }
            let version = details.get("resolved").and_then(|v| v.as_str())
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| format!("invalid packages.lock.json package {name}: resolved must be a nonempty string"))?;
            if name.trim().is_empty() {
                return Err("invalid packages.lock.json package: name must be nonempty".into());
            }
            if seen.insert((name.clone(), version.to_string())) {
                out.push((name.clone(), version.to_string()));
            }
        }
    }
    // A restore lock with only project references (or no packages) is a
    // complete, empty registry inventory.
    Ok(out)
}

/// Poetry's lock format: `[[package]]` tables with `name` and `version`, the
/// same shape a `Cargo.lock` carries. Optional and dev packages are pinned
/// too, so they stay in the inventory. `[package.source]` marks packages that
/// did not come from PyPI: `git` checkouts, local `directory`/`file` code and
/// direct `url` archives. A `legacy` source is a PyPI-compatible index.
fn parse_poetry_lock(content: &str) -> Result<Vec<LockedPackage>, String> {
    let root: toml::Table =
        toml::from_str(content).map_err(|e| format!("invalid poetry.lock: {e}"))?;
    let packages = match root.get("package") {
        None => &[][..],
        Some(packages) => packages
            .as_array()
            .ok_or("invalid poetry.lock: package must be an array of tables")?
            .as_slice(),
    };
    // Poetry always writes `[metadata]`; a dependency-free project has only
    // that table. Without packages or metadata the file is not a poetry.lock.
    if packages.is_empty() && !root.get("metadata").is_some_and(toml::Value::is_table) {
        return Err("invalid poetry.lock: no packages or [metadata] table".into());
    }
    let mut out = Vec::new();
    for pkg in packages {
        let name = pkg
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                "invalid poetry.lock package: name must be a nonempty string".to_string()
            })?
            .to_string();
        let version = pkg
            .get("version")
            .and_then(|v| v.as_str())
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                format!("invalid poetry.lock package {name}: version must be a nonempty string")
            })?
            .to_string();
        let source = match pkg.get("source") {
            None => None,
            Some(source) => {
                let kind = source
                    .as_table()
                    .and_then(|table| table.get("type"))
                    .and_then(toml::Value::as_str)
                    .ok_or_else(|| {
                        format!("invalid poetry.lock package {name}: source must be a table with a type")
                    })?;
                match kind {
                    "git" => Some("git"),
                    "directory" | "file" => Some("local"),
                    "url" => Some("url"),
                    _ => None,
                }
            }
        };
        out.push(LockedPackage {
            name,
            version,
            source,
        });
    }
    Ok(out)
}

/// Deno's lock file, versions 3 to 5. Its npm packages live under
/// `packages.npm` (v3) or a top-level `npm` (v4+), keyed `name@version`
/// with an optional peer suffix (`react-dom@18.2.0_react@18.2.0`). JSR and
/// remote modules have no npm advisories and are counted in a note.
fn parse_deno_lock(content: &str) -> Result<(Vec<LockedPackage>, Vec<String>), String> {
    let root: serde_json::Value =
        serde_json::from_str(content).map_err(|e| format!("invalid deno.lock: {e}"))?;
    let Some(version) = root.get("version").and_then(serde_json::Value::as_str) else {
        // Version 1 had no version field: a flat map of remote module URLs to
        // hashes, so remote modules only.
        let remote = root
            .as_object()
            .filter(|object| object.values().all(serde_json::Value::is_string))
            .ok_or("invalid deno.lock: missing version")?;
        let notes = if remote.is_empty() {
            Vec::new()
        } else {
            vec![format!(
                "{} Deno jsr/remote module(s) are not checked against npm advisories",
                remote.len()
            )]
        };
        return Ok((Vec::new(), notes));
    };
    let (npm, jsr) = match version {
        // Version 2 nests npm entries one level down.
        "2" => (root.get("npm").and_then(|npm| npm.get("packages")), None),
        "3" => {
            let packages = root.get("packages");
            (
                packages.and_then(|packages| packages.get("npm")),
                packages.and_then(|packages| packages.get("jsr")),
            )
        }
        "4" | "5" => (root.get("npm"), root.get("jsr")),
        // A newer format than this build knows: say so and let the rest of
        // the scan proceed, rather than failing every other lockfile with it.
        other => {
            return Ok((
                Vec::new(),
                vec![format!(
                    "deno.lock version {other} is not supported; its npm packages were not checked"
                )],
            ))
        }
    };
    let section = |value: Option<&serde_json::Value>, what: &str| -> Result<usize, String> {
        match value {
            None => Ok(0),
            Some(value) => value
                .as_object()
                .map(|object| object.len())
                .ok_or_else(|| format!("invalid deno.lock: {what} must be an object")),
        }
    };
    let mut packages = Vec::new();
    if let Some(npm) = npm {
        let npm = npm
            .as_object()
            .ok_or("invalid deno.lock: npm must be an object")?;
        for (key, _) in crate::sorted_entries(npm) {
            let (name, version) = deno_npm_key(key)
                .ok_or_else(|| format!("invalid deno.lock: npm entry {key} is not name@version"))?;
            // Peer variants of one release are one package.
            if packages
                .iter()
                .any(|known: &LockedPackage| known.name == name && known.version == version)
            {
                continue;
            }
            packages.push(LockedPackage {
                name: name.to_string(),
                version: version.to_string(),
                source: None,
            });
        }
    }
    let unchecked = section(jsr, "jsr")? + section(root.get("remote"), "remote")?;
    let notes = if unchecked > 0 {
        vec![format!(
            "{unchecked} Deno jsr/remote module(s) are not checked against npm advisories"
        )]
    } else {
        Vec::new()
    };
    Ok((packages, notes))
}

/// `chalk@5.3.0`, `@scope/pkg@1.0.0_react@18.2.0` → name and version. The
/// version ends at the peer suffix's `_`; a scope's leading `@` is not the
/// separator.
fn deno_npm_key(key: &str) -> Option<(&str, &str)> {
    let at = key.get(1..)?.find('@')? + 1;
    let name = &key[..at];
    let version = key[at + 1..].split('_').next()?;
    (!name.is_empty() && !version.is_empty()).then_some((name, version))
}

/// PDM's lock format: a `[metadata]` table and `[[package]]` tables. A
/// package with `path` (often `editable`) is project code, `git` a checkout
/// and `url` a direct archive; the rest are PyPI-compatible releases.
fn parse_pdm_lock(content: &str) -> Result<Vec<LockedPackage>, String> {
    let root: toml::Table =
        toml::from_str(content).map_err(|e| format!("invalid pdm.lock: {e}"))?;
    if !root.get("metadata").is_some_and(toml::Value::is_table) {
        return Err("invalid pdm.lock: missing [metadata] table".into());
    }
    let packages = match root.get("package") {
        None => &[][..],
        Some(packages) => packages
            .as_array()
            .ok_or("invalid pdm.lock: package must be an array of tables")?
            .as_slice(),
    };
    let mut out = Vec::new();
    for pkg in packages {
        let pkg = pkg
            .as_table()
            .ok_or("invalid pdm.lock: package must be an array of tables")?;
        let name = pkg
            .get("name")
            .and_then(toml::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or("invalid pdm.lock package: name must be a nonempty string")?
            .to_string();
        let version = pkg
            .get("version")
            .and_then(toml::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| {
                format!("invalid pdm.lock package {name}: version must be a nonempty string")
            })?
            .to_string();
        // One [[package]] per extras variant of the same release.
        if out
            .iter()
            .any(|known: &LockedPackage| known.name == name && known.version == version)
        {
            continue;
        }
        let source = if ["git", "hg", "svn", "bzr"]
            .iter()
            .any(|vcs| pkg.contains_key(*vcs))
        {
            Some("git")
        } else if pkg.contains_key("path") {
            Some("local")
        } else if pkg.contains_key("url") {
            Some("url")
        } else {
            None
        };
        out.push(LockedPackage {
            name,
            version,
            source,
        });
    }
    Ok(out)
}

/// uv's lock format: a top-level integer `version` and `[[package]]` tables
/// whose inline `source` table names where each package came from. Only
/// `registry` sources are PyPI-compatible releases; `editable`, `virtual`,
/// `path` and `directory` are project code, `git` is a checkout and `url` a
/// direct archive.
fn parse_uv_lock(content: &str) -> Result<Vec<LockedPackage>, String> {
    let root: toml::Table = toml::from_str(content).map_err(|e| format!("invalid uv.lock: {e}"))?;
    if !root.get("version").is_some_and(toml::Value::is_integer) {
        return Err("invalid uv.lock: missing integer lockfile version".into());
    }
    let packages = match root.get("package") {
        None => &[][..],
        Some(packages) => packages
            .as_array()
            .ok_or("invalid uv.lock: package must be an array of tables")?
            .as_slice(),
    };
    let mut out = Vec::new();
    for pkg in packages {
        let pkg = pkg
            .as_table()
            .ok_or("invalid uv.lock: package must be an array of tables")?;
        let name = pkg
            .get("name")
            .and_then(toml::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or("invalid uv.lock package: name must be a nonempty string")?
            .to_string();
        let source = match pkg.get("source") {
            None => None,
            Some(source) => {
                let source = source.as_table().ok_or_else(|| {
                    format!("invalid uv.lock package {name}: source must be a table")
                })?;
                if source.contains_key("registry") {
                    None
                } else if source.contains_key("git") {
                    Some("git")
                } else if source.contains_key("url") {
                    Some("url")
                } else if ["editable", "virtual", "path", "directory"]
                    .iter()
                    .any(|key| source.contains_key(*key))
                {
                    Some("local")
                } else {
                    return Err(format!(
                        "invalid uv.lock package {name}: unrecognized source"
                    ));
                }
            }
        };
        let version = match pkg.get("version") {
            Some(version) => version
                .as_str()
                .filter(|value| !value.trim().is_empty())
                .ok_or_else(|| {
                    format!("invalid uv.lock package {name}: version must be a nonempty string")
                })?
                .to_string(),
            // A project with a dynamic version (often a virtual workspace
            // root) is locked without one. It is local code with no release
            // identity to report.
            None if source == Some("local") => continue,
            None => {
                return Err(format!(
                    "invalid uv.lock package {name}: version must be a nonempty string"
                ))
            }
        };
        out.push(LockedPackage {
            name,
            version,
            source,
        });
    }
    Ok(out)
}

/// Deduplicate dependencies by (ecosystem, name, version), keeping first occurrence.
pub fn dedupe_dependencies(deps: Vec<Dependency>) -> Vec<Dependency> {
    let mut seen: BTreeMap<(String, String, String), Dependency> = BTreeMap::new();
    for d in deps {
        let key = dependency_key(&d);
        seen.entry(key).or_insert(d);
    }
    seen.into_values().collect()
}

#[cfg(test)]
mod pom_tests {
    use super::{
        extend_dependencies_bounded, parse_gradle_lockfile, parse_lockfile,
        parse_lockfile_with_limit, parse_package_lock, parse_packages_lock_json, parse_poetry_lock,
        parse_pom_xml,
    };

    /// A `pom.xml` comes from the repository under scan, so every property
    /// asserted here is a property of parsing *untrusted* input.
    fn pom(body: &str) -> String {
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
{body}
</project>"#
        )
    }

    fn lockfile_packages(name: &str, content: &str) -> Result<Vec<(String, String)>, String> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(name);
        std::fs::write(&path, content).unwrap();
        super::parse_lockfile(&path, super::lockfile_kind(name)).map(|dependencies| {
            dependencies
                .into_iter()
                .map(|d| (d.name, d.version))
                .collect()
        })
    }

    /// `(name, version)` of locked packages, in order, without their sources.
    fn pairs(packages: &[super::LockedPackage]) -> Vec<(String, String)> {
        packages
            .iter()
            .map(|package| (package.name.clone(), package.version.clone()))
            .collect()
    }

    #[test]
    fn yarn_classic_resolved_versions_are_queryable() {
        let packages = lockfile_packages(
            "yarn.lock",
            r#"
# yarn lockfile v1
lodash@^4.17.0:
  version "4.17.21"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.21.tgz"

"@scope/tool@^2.0.0":
  version "2.3.0"
"#,
        )
        .unwrap();
        assert_eq!(
            packages,
            vec![
                ("lodash".into(), "4.17.21".into()),
                ("@scope/tool".into(), "2.3.0".into()),
            ]
        );
    }

    #[test]
    fn nested_yarn_dependencies_cannot_overwrite_the_resolved_version() {
        for content in [
            r#"
tool@^1.0.0:
  version "1.2.3"
  dependencies:
    version "^0.1.0"
"#,
            r#"
"tool@npm:^1.0.0":
  version: 1.2.3
  dependencies:
    version: "npm:^0.1.0"
"#,
        ] {
            assert_eq!(
                lockfile_packages("yarn.lock", content).unwrap(),
                vec![("tool".into(), "1.2.3".into())]
            );
        }
    }

    #[test]
    fn yarn_npm_aliases_use_the_registry_package_name() {
        let packages = lockfile_packages(
            "yarn.lock",
            r#"
"my-tool@npm:tool@1.2.3":
  version "1.2.3"
"my-scoped@npm:@scope/tool@^2":
  version "2.3.4"
"my-any@npm:tool":
  version "3.4.5"
"my-scoped-any@npm:@scope/tool":
  version "4.5.6"
"#,
        )
        .unwrap();
        assert_eq!(
            packages,
            vec![
                ("tool".into(), "1.2.3".into()),
                ("@scope/tool".into(), "2.3.4".into()),
                ("tool".into(), "3.4.5".into()),
                ("@scope/tool".into(), "4.5.6".into()),
            ]
        );
        let berry = lockfile_packages(
            "yarn.lock",
            r#"
"tool@npm:^1":
  version: 1.2.3
"alias@npm:@scope/tool@^2":
  version: 2.3.4
"#,
        )
        .unwrap();
        assert_eq!(
            berry,
            vec![
                ("tool".into(), "1.2.3".into()),
                ("@scope/tool".into(), "2.3.4".into())
            ]
        );
    }

    #[test]
    fn yarn_blocks_without_a_version_fail_instead_of_thinning_the_inventory() {
        for content in [
            // A selector block with no `version` field.
            "# yarn lockfile v1\nfoo@^1:\n  resolved \"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz\"\n",
            // A block with an empty version.
            "# yarn lockfile v1\nfoo@^1:\n  version \"\"\n",
            // A block with nothing but its selector.
            "# yarn lockfile v1\nfoo@^1:\n",
            // A malformed block is not saved by a well-formed one beside it.
            "# yarn lockfile v1\nbar@^2:\n  version \"2.0.0\"\nfoo@^1:\n  resolved \"https://registry.yarnpkg.com/foo/-/foo-1.0.0.tgz\"\n",
            // Berry writes the same `version` field.
            "__metadata:\n  version: 8\n\n\"foo@npm:^1\":\n  resolution: \"foo@npm:1.0.0\"\n",
        ] {
            let error = super::parse_lockfile_content("yarn.lock", content)
                .expect_err("a block with selectors but no version must not vanish");
            assert!(error.starts_with("invalid yarn.lock"), "{content}: {error}");
            assert!(
                error.contains("foo@^1") || error.contains("foo@npm:^1"),
                "{content}: {error}"
            );
        }
        // A selector yarn did not write is refused rather than dropped.
        let error = super::parse_lockfile_content(
            "yarn.lock",
            "# yarn lockfile v1\n\"alias@npm:\":\n  version \"1.0.0\"\n",
        )
        .expect_err("an unreadable selector is not a package to drop");
        assert!(
            error.starts_with("invalid yarn.lock: unreadable selector"),
            "{error}"
        );
    }

    #[test]
    fn pnpm_peer_context_does_not_become_part_of_the_package_coordinate() {
        let packages = lockfile_packages(
            "pnpm-lock.yaml",
            r#"
lockfileVersion: '6.0'
packages:
  /plugin@1.2.3(react@18.2.0): {}
  /@scope/tool@2.3.4(@scope/peer@1.0.0): {}
"#,
        )
        .unwrap();
        assert_eq!(
            packages,
            vec![
                ("plugin".into(), "1.2.3".into()),
                ("@scope/tool".into(), "2.3.4".into()),
            ]
        );
    }

    #[test]
    fn pnpm_legacy_slash_coordinates_and_peer_suffixes_are_queryable() {
        let packages = lockfile_packages(
            "pnpm-lock.yaml",
            r#"
lockfileVersion: 5.4
packages:
  /lodash/4.17.21: {}
  /@scope/tool/2.3.4_react@18.2.0: {}
"#,
        )
        .unwrap();
        assert_eq!(
            packages,
            vec![
                ("lodash".into(), "4.17.21".into()),
                ("@scope/tool".into(), "2.3.4".into()),
            ]
        );
    }

    #[test]
    fn pnpm_package_names_keep_underscores_and_scoped_peer_paths() {
        let packages = lockfile_packages(
            "pnpm-lock.yaml",
            r#"
lockfileVersion: 5.4
packages:
  /some_pkg@1.2.3: {}
  /@my_scope/tool_name/2.3.4_@peer/lib@1.0.0: {}
"#,
        )
        .unwrap();
        assert_eq!(
            packages,
            vec![
                ("some_pkg".into(), "1.2.3".into()),
                ("@my_scope/tool_name".into(), "2.3.4".into()),
            ]
        );
    }

    #[test]
    fn pnpm_git_and_link_coordinates_are_not_fabricated_versions() {
        // Real pnpm v9 git coordinates keep the repository URL and commit in
        // the key; reporting that as an installed version is a false identity.
        let packages = lockfile_packages(
            "pnpm-lock.yaml",
            r#"
lockfileVersion: '9.0'
packages:
  left-pad@git+https://git@github.com:stevemao/left-pad.git#2fca6157fcca165438e0f9495cf0e5a4e6f71349:
    resolution: {commit: 2fca6157fcca165438e0f9495cf0e5a4e6f71349, repo: git@github.com:stevemao/left-pad.git, type: git}
  express@4.19.2: {}
"#,
        )
        .unwrap();
        assert_eq!(packages, vec![("express".into(), "4.19.2".into())]);

        // v5 path-like git coordinates are skipped for the same reason.
        let packages = lockfile_packages(
            "pnpm-lock.yaml",
            "lockfileVersion: 5.4\npackages:\n  /github.com/stevemao/left-pad/2fca6157fcca: {}\n  /lodash/4.17.21: {}\n",
        )
        .unwrap();
        assert_eq!(packages, vec![("lodash".into(), "4.17.21".into())]);
    }

    #[test]
    fn pnpm_empty_and_local_only_inventories_are_complete() {
        // A zero-dependency pnpm project omits the packages map entirely;
        // local/git-only projects skip every coordinate. Neither is a parser
        // failure: the registry inventory is complete and empty.
        for content in [
            "lockfileVersion: '9.0'\nsettings: {}\nimporters:\n  .: {}\n",
            "lockfileVersion: '9.0'\npackages: {}\n",
            "lockfileVersion: '9.0'\npackages:\n  left-pad@git+https://github.com/stevemao/left-pad.git#2fca6157fcca: {}\n",
        ] {
            assert!(
                lockfile_packages("pnpm-lock.yaml", content)
                    .unwrap()
                    .is_empty(),
                "{content}"
            );
        }
    }

    #[test]
    fn pnpm_rejects_documents_that_are_not_lockfiles() {
        for (content, expected) in [
            ("name: just some yaml\n", "lockfileVersion"),
            ("metadata: {}\n", "lockfileVersion"),
            ("lockfileVersion: '9.0'\n", "inventory"),
            ("lockfileVersion: wat\npackages: {}\n", "lockfileVersion"),
            ("lockfileVersion: '9.0'\nimporters: false\n", "mapping"),
            ("lockfileVersion: '9.0'\nsnapshots: false\n", "mapping"),
            ("lockfileVersion: '9.0'\nspecifiers: false\n", "mapping"),
        ] {
            let error = lockfile_packages("pnpm-lock.yaml", content).unwrap_err();
            assert!(error.contains(expected), "{content}: {error}");
        }
    }

    #[test]
    fn pnpm_inventory_declaring_registry_dependencies_without_packages_is_truncated() {
        for content in [
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      express:\n        specifier: ^4.18.0\n        version: 4.19.2\n",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      express:\n        specifier: ^4.18.0\n",
            "lockfileVersion: 5.4\nspecifiers:\n  express: ^4.18.0\n",
            "lockfileVersion: 5.4\nimporters:\n  .:\n    dependencies:\n      express: 4.19.2\n",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      my-alias:\n        specifier: npm:@aspect-test/a@5.0.2\n        version: '@aspect-test/a@5.0.2'\n",
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      tb:\n        specifier: https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz\n        version: left-pad@1.3.0\n",
            "lockfileVersion: '9.0'\nsnapshots:\n  express@4.19.2: {}\n",
            "lockfileVersion: '9.0'\nimporters:\n  .: {}\npackages: {}\nsnapshots:\n  express@4.19.2: {}\n",
        ] {
            let error = lockfile_packages("pnpm-lock.yaml", content).unwrap_err();
            assert!(error.contains("packages inventory"), "{content}: {error}");
        }
    }

    #[test]
    fn pnpm_importer_sections_and_entries_are_type_checked() {
        for (content, expected) in [
            (
                "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies: false\n",
                "sections must be mappings",
            ),
            (
                "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      express:\n        version: {}\n",
                "version must be a string or number",
            ),
            (
                "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      express:\n        specifier: []\n",
                "specifier must be a string or number",
            ),
            (
                "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      express: {}\n",
                "neither version nor specifier",
            ),
            (
                "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      express: true\n",
                "strings, numbers, or specifier/version objects",
            ),
            (
                "lockfileVersion: '9.0'\nspecifiers:\n  express: {version: 1.0.0}\n",
                "specifier values must be strings or numbers",
            ),
        ] {
            let error = lockfile_packages("pnpm-lock.yaml", content).unwrap_err();
            assert!(error.contains(expected), "{content}: {error}");
        }
    }

    #[test]
    fn pnpm_version_markers_accept_numeric_strings_and_legacy_versions() {
        // Unquoted YAML floats deserialize as numbers; string markers quote
        // '6.0'/'9.0'. All are the same marker and all must be readable,
        // including the 5.2 era predating the v5+ slash format.
        for content in [
            "lockfileVersion: 5.2\npackages: {}\n",
            "lockfileVersion: 5.4\npackages: {}\n",
            "lockfileVersion: 6.0\npackages: {}\n",
            "lockfileVersion: 9.0\npackages: {}\n",
            "lockfileVersion: '6.0'\npackages: {}\n",
            "lockfileVersion: '9.0'\npackages: {}\n",
            "lockfileVersion: '6.1'\npackages: {}\n",
            // Local-only importers are a complete empty inventory.
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ui:\n        specifier: workspace:*\n        version: link:../ui\n",
            "lockfileVersion: 5.4\nspecifiers:\n  ui: workspace:*\n",
            // The actual local resolution overrides a registry-looking
            // specifier: the package is not a registry install.
            "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ui:\n        specifier: ^4.0.0\n        version: file:../ui\n",
        ] {
            assert!(
                lockfile_packages("pnpm-lock.yaml", content)
                    .unwrap()
                    .is_empty(),
                "{content}"
            );
        }
    }

    #[test]
    fn pnpm_unreadable_package_coordinates_are_malformed_not_ignored() {
        for coordinate in ["tool", "'@1.2.3'", "tool@", "/tool/", "'@scope@1.2.3'"] {
            let content = format!("lockfileVersion: '9.0'\npackages:\n  {coordinate}: {{}}\n");
            let error = lockfile_packages("pnpm-lock.yaml", &content).unwrap_err();
            assert!(error.contains("coordinate"), "{content}: {error}");
        }
    }

    #[test]
    fn yaml_lockfiles_preserve_aliases_and_package_order() {
        for (name, content, expected) in [
            (
                "pnpm-lock.yaml",
                "lockfileVersion: '9.0'\nmetadata: &metadata {integrity: sha512-example}\npackages:\n  zebra@2.0.0: *metadata\n  alpha@1.0.0: *metadata\n",
                vec![("zebra", "2.0.0"), ("alpha", "1.0.0")],
            ),
            (
                "pubspec.lock",
                "version: &version '1.2.3'\npackages:\n  zebra: {source: hosted, version: *version}\n  no: {source: git, version: '2.3.4'}\n  local: {source: path, version: '3.4.5'}\n  flutter: {source: sdk, version: '4.5.6'}\n",
                vec![("zebra", "1.2.3"), ("no", "2.3.4")],
            ),
            (
                "Pipfile.lock",
                r#"{"_meta":{"pipfile-spec":6},"default":{"zebra":{"version":"==2.0.0","hashes":["sha256:example"]},"alpha":{"version":"==1.0.0"}},"develop":{"pytest":{"version":"==8.0.0"}}}"#,
                vec![("zebra", "2.0.0"), ("alpha", "1.0.0"), ("pytest", "8.0.0")],
            ),
        ] {
            let packages = lockfile_packages(name, content).unwrap();
            let packages: Vec<_> = packages
                .iter()
                .map(|(name, version)| (name.as_str(), version.as_str()))
                .collect();
            assert_eq!(packages, expected, "{name}");
        }
    }

    #[test]
    fn yaml_lockfiles_keep_binary_tagged_versions_as_literal_strings() {
        for (name, content, version) in [
            (
                "pubspec.lock",
                "packages: {tool: {source: hosted, version: !!binary 'MS4yLjM='}}",
                "MS4yLjM=",
            ),
            (
                "Pipfile.lock",
                "default: {tool: {version: !!binary '==1.2.3'}}",
                "1.2.3",
            ),
        ] {
            assert_eq!(
                lockfile_packages(name, content).unwrap(),
                vec![("tool".to_string(), version.to_string())],
                "{name}"
            );
        }
    }

    #[test]
    fn yaml_lockfiles_reject_malformed_and_ambiguous_documents() {
        for (name, inventory) in [
            ("pnpm-lock.yaml", "packages: {tool@1.2.3: {}}\n"),
            (
                "pubspec.lock",
                "packages: {tool: {source: hosted, version: '1.2.3'}}\n",
            ),
            ("Pipfile.lock", "default: {tool: {version: '==1.2.3'}}\n"),
        ] {
            for suffix in [
                "metadata: [unterminated",
                "metadata: *undefined",
                "metadata: &cycle {self: *cycle}",
                "metadata: {}\nmetadata: {}",
                "---\nmetadata: {}",
            ] {
                let content = format!("{inventory}{suffix}");
                assert!(
                    lockfile_packages(name, &content).is_err(),
                    "accepted {name}: {content}"
                );
            }
        }
    }

    #[test]
    fn yaml_lockfiles_report_excessive_nesting_as_a_resource_limit() {
        let content = format!("metadata: {}0{}\n", "[".repeat(96), "]".repeat(96));
        for name in ["pnpm-lock.yaml", "pubspec.lock", "Pipfile.lock"] {
            let error = lockfile_packages(name, &content).unwrap_err();
            assert!(super::is_resource_limit_error(&error), "{name}: {error}");
        }
    }

    #[test]
    fn yaml_lockfiles_bound_alias_expansion() {
        let content = format!(
            "base: &base [a, b, c, d]\nmetadata: [{}]\n",
            vec!["*base"; 2_000].join(", ")
        );
        for name in ["pnpm-lock.yaml", "pubspec.lock", "Pipfile.lock"] {
            let error = lockfile_packages(name, &content).unwrap_err();
            assert!(super::is_resource_limit_error(&error), "{name}: {error}");
        }
    }

    #[test]
    fn pipfile_constraints_are_noted_instead_of_read_as_exact_versions() {
        for version in ["!=1.2.3", ">=1.2.3", "~=1.2.3", "==1.*"] {
            let content = format!(
                r#"{{"_meta":{{"pipfile-spec":6}},"default":{{"foo":{{"version":"{version}"}},"bar":{{"version":"==2.0.0"}}}},"develop":{{}}}}"#
            );
            let inventory = super::parse_lockfile_content("Pipfile.lock", &content)
                .expect("a constraint does not fail the lockfile");
            let found: Vec<(&str, &str)> = inventory
                .dependencies
                .iter()
                .map(|d| (d.name.as_str(), d.version.as_str()))
                .collect();
            assert_eq!(found, [("bar", "2.0.0")], "{version}");
            let notes = inventory.notes.join("\n");
            assert!(
                notes.contains("1 Pipfile.lock package without an exact `==` version pin"),
                "{version}: {notes}"
            );
            assert!(
                notes.contains(&format!("foo ({version})")),
                "{version}: {notes}"
            );
            assert!(!notes.contains("bar"), "{version}: {notes}");
        }
        // Alone, a constraint leaves an empty inventory that says so.
        let inventory = super::parse_lockfile_content(
            "Pipfile.lock",
            r#"{"_meta":{},"default":{"foo":{"version":"!=1.2.3"}},"develop":{}}"#,
        )
        .unwrap();
        assert!(inventory.dependencies.is_empty());
        assert_eq!(inventory.notes.len(), 1, "{:?}", inventory.notes);
        // `==` (and `===`) still pin one release.
        let inventory = super::parse_lockfile_content(
            "Pipfile.lock",
            r#"{"_meta":{},"default":{"a":{"version":"== 1.2.3"},"b":{"version":"===2.0.0"}},"develop":{}}"#,
        )
        .unwrap();
        let found: Vec<(&str, &str)> = inventory
            .dependencies
            .iter()
            .map(|d| (d.name.as_str(), d.version.as_str()))
            .collect();
        assert_eq!(found, [("a", "1.2.3"), ("b", "2.0.0")]);
        assert!(inventory.notes.is_empty());
    }

    #[test]
    fn pinned_requirements_strip_extras_comments_and_hash_options() {
        let packages = lockfile_packages(
            "requirements.txt",
            r#"requests[security,socks]==2.31.0 # pinned
example==1.0+local \
    --hash=sha256:abcdef
"#,
        )
        .unwrap();
        assert_eq!(
            packages,
            vec![
                ("requests".into(), "2.31.0".into()),
                ("example".into(), "1.0+local".into()),
            ]
        );
    }

    #[test]
    fn requirements_that_pin_no_registry_release_are_named_in_notes() {
        let inventory = super::parse_lockfile_content(
            "requirements.txt",
            r#"--index-url https://pypi.example/simple
-r base.txt
-c constraints.txt
requests==2.31.0
flask>=2.0
django~=4.2
celery
numpy==1.*
attrs==23.1.0, !=23.0.0
-e .
-e git+https://example.com/repo.git#egg=internal
local-lib @ file:///srv/libs/local_lib-1.0.whl
./vendor/wheel-1.0-py3-none-any.whl
https://example.com/pkg-1.0.tar.gz
"#,
        )
        .unwrap();
        let pinned: Vec<(String, String)> = inventory
            .dependencies
            .iter()
            .map(|d| (d.name.clone(), d.version.clone()))
            .collect();
        assert_eq!(
            pinned,
            vec![
                ("requests".into(), "2.31.0".into()),
                ("attrs".into(), "23.1.0".into()),
            ]
        );
        let notes = inventory.notes.join("\n");
        for unpinned in ["flask", "django", "celery", "numpy"] {
            assert!(notes.contains(unpinned), "{unpinned} missing from {notes}");
        }
        assert!(notes.contains("without an exact"), "{notes}");
        assert!(notes.contains("editable"), "{notes}");
        assert!(
            notes.contains("git+https://example.com/repo.git"),
            "{notes}"
        );
        assert!(notes.contains("local-lib"), "{notes}");
        assert!(notes.contains("wheel-1.0-py3-none-any.whl"), "{notes}");
        assert!(
            notes
                .lines()
                .all(|note| note.starts_with("not checked against advisories")),
            "{notes}"
        );
    }

    #[test]
    fn malformed_requirement_lines_still_fail() {
        for malformed in [
            "this is not a requirement",
            "--unknown-option value",
            "requests==2.31.0 extra words",
            "[extras]==1.0",
        ] {
            let error = super::parse_lockfile_content(
                "requirements.txt",
                &format!("requests==2.31.0\n{malformed}\n"),
            )
            .expect_err("malformed lines are not silently skipped");
            assert!(error.contains(malformed), "{error}");
        }
    }

    #[test]
    fn requirements_includes_are_listed_for_discovery() {
        assert_eq!(
            super::requirements_includes(
                "-r base.txt\n--requirement=dev.txt\n--requirement extra.txt\n-rtight.txt\n-c constraints.txt\nrequests==2.31.0\n# -r commented.txt\n"
            ),
            vec!["base.txt", "dev.txt", "extra.txt", "tight.txt"]
        );
    }

    #[test]
    fn requirements_file_variants_are_recognised() {
        use std::path::Path;
        for path in [
            "requirements.txt",
            "requirements-dev.txt",
            "requirements_test.txt",
            "requirements.prod.txt",
            "dev-requirements.txt",
            "test_requirements.txt",
            "requirements/base.txt",
            "service/requirements/local.txt",
        ] {
            assert_eq!(
                super::lockfile_format(Path::new(path)),
                Some("requirements.txt"),
                "{path}"
            );
            assert_eq!(
                super::lockfile_kind_for_path(Path::new(path)),
                "pip",
                "{path}"
            );
        }
        for path in [
            "notes.txt",
            "requirements.in",
            "docs/requirements.md",
            "README.txt",
        ] {
            assert_eq!(super::lockfile_format(Path::new(path)), None, "{path}");
        }
        assert_eq!(
            super::lockfile_format(Path::new("x/Cargo.lock")),
            Some("Cargo.lock")
        );
    }

    #[test]
    fn a_requirements_variant_file_parses_as_requirements() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("requirements-dev.txt");
        std::fs::write(&path, "pytest==8.0.0\n").unwrap();
        let inventory =
            super::parse_lockfile_inventory(&path, super::lockfile_kind_for_path(&path)).unwrap();
        assert_eq!(inventory.dependencies.len(), 1);
        assert_eq!(inventory.dependencies[0].ecosystem, "PyPI");
    }

    #[test]
    fn npm_relationships_preserve_workspace_nested_paths_types_and_unknowns() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package-lock.json");
        std::fs::write(&path, r#"{"lockfileVersion":3,"packages":{
          "":{"workspaces":["packages/*"],"dependencies":{"parent":"1.0.0","leaf":"1.0.0"}},
          "packages/worker":{"name":"@qa/worker","devDependencies":{"leaf":"1.0.0"}},
          "node_modules/@qa/worker":{"resolved":"packages/worker","link":true},
          "node_modules/parent":{"version":"1.0.0","optionalDependencies":{"leaf":"2.0.0"},"peerDependencies":{"missing":"*"}},
          "node_modules/parent/node_modules/leaf":{"version":"2.0.0","dependencies":{"parent":"1.0.0"}},
          "node_modules/leaf":{"version":"1.0.0"}}}"#).unwrap();
        let deps = parse_lockfile(&path, "npm").unwrap();
        assert_eq!(deps.len(), 4);
        let leaf = deps
            .iter()
            .find(|d| d.name == "leaf" && d.version == "1.0.0")
            .unwrap();
        let json = serde_json::to_value(leaf).unwrap();
        assert_eq!(json["occurrence"]["installPath"], "node_modules/leaf");
        let paths = json["occurrence"]["paths"].as_array().unwrap();
        assert!(paths.iter().any(
            |p| p["workspace"] == "packages/worker" && p["chain"][0]["dependencyType"] == "dev"
        ));
        assert!(paths
            .iter()
            .any(|p| p["workspace"] == "" && p["entryPoint"] == "leaf"));
        let nested = deps.iter().find(|d| d.version == "2.0.0").unwrap();
        let json = serde_json::to_value(nested).unwrap();
        assert_eq!(json["occurrence"]["paths"][0]["entryPoint"], "parent");
        assert_eq!(
            json["occurrence"]["paths"][0]["chain"][1]["dependencyType"],
            "optional"
        );
        assert!(json["occurrence"]["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|w| w.as_str().unwrap().contains("missing")));
        assert!(deps
            .iter()
            .any(|d| d.name == "@qa/worker" && d.version.is_empty()));
    }

    #[test]
    fn npm_authoritative_inventory_uses_nested_and_alias_identity() {
        let packages = parse_package_lock(
            r#"{"lockfileVersion":2,"packages":{
          "":{},"node_modules/parent":{"version":"1.0.0"},
          "node_modules/parent/node_modules/@scope/child":{"version":"2.0.0"},
          "node_modules/alias":{"name":"actual","version":"3.0.0"}},
          "dependencies":{"ghost":{"version":"9.0.0"}}}"#,
        )
        .unwrap();
        assert_eq!(
            pairs(&packages),
            vec![
                ("actual".into(), "3.0.0".into()),
                ("parent".into(), "1.0.0".into()),
                ("@scope/child".into(), "2.0.0".into())
            ]
        );
    }

    #[test]
    fn aggregate_preserves_repeated_lockfile_occurrences_and_budgets_them() {
        let first = crate::models::Dependency {
            license: None,
            occurrence: Default::default(),
            ecosystem: "npm".into(),
            name: "example".into(),
            version: "1.0.0".into(),
            lockfile: "a/package-lock.json".into(),
        };
        let mut second = first.clone();
        second.lockfile = "b/package-lock.json".into();
        let mut aggregate = vec![first];
        extend_dependencies_bounded(&mut aggregate, vec![second.clone()], 2).unwrap();
        assert_eq!(aggregate.len(), 2, "inventory must preserve both locations");
        assert!(extend_dependencies_bounded(&mut aggregate, vec![second], 2).is_err());
    }

    #[test]
    fn oversized_lockfiles_are_rejected_before_their_contents_are_read() {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("requirements.txt");
        std::fs::write(&path, "package==1.0\n").expect("fixture");

        let error = parse_lockfile_with_limit(&path, "pip", 8).expect_err("oversized");

        assert!(error.contains("resource limit"), "{error}");
        assert!(error.contains("8 bytes"), "{error}");
    }

    #[test]
    fn npm_v3_root_only_inventory_is_a_valid_empty_result() {
        let empty = parse_package_lock(
            r#"{"name":"empty-app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"empty-app","version":"1.0.0"}}}"#,
        )
        .expect("a root-only npm lockfile is a complete empty inventory");
        assert!(empty.is_empty());

        let populated = parse_package_lock(
            r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/example":{"version":"1.2.3"}}}"#,
        )
        .expect("a populated npm lockfile parses alongside the empty form");
        assert_eq!(pairs(&populated), vec![("example".into(), "1.2.3".into())]);
    }

    #[test]
    fn valid_empty_and_populated_npm_lockfiles_parse_together() {
        let directory = tempfile::tempdir().expect("temporary monorepo");
        let empty_path = directory.path().join("package-lock.json");
        let populated_path = directory.path().join("package").join("package-lock.json");
        std::fs::create_dir_all(populated_path.parent().expect("nested package"))
            .expect("nested directory");
        std::fs::write(
            &empty_path,
            r#"{"lockfileVersion":3,"packages":{"":{"name":"empty-app","version":"1.0.0"}}}"#,
        )
        .expect("empty lockfile");
        std::fs::write(
            &populated_path,
            r#"{"lockfileVersion":3,"packages":{"":{},"node_modules/example":{"version":"1.2.3"}}}"#,
        )
        .expect("populated lockfile");

        assert!(parse_lockfile(&empty_path, "npm")
            .expect("valid empty inventory")
            .is_empty());
        assert_eq!(
            parse_lockfile(&populated_path, "npm")
                .expect("populated inventory")
                .len(),
            1
        );
    }

    #[test]
    fn npm_v1_dependency_without_a_version_is_malformed_not_queryable() {
        let error = parse_package_lock(r#"{"dependencies":{"example":{"version":""}}}"#)
            .expect_err("an unqueryable v1 dependency must not look complete");
        assert!(error.contains("example"), "{error}");
        assert!(error.contains("no version"), "{error}");
    }

    #[test]
    fn npm_v3_rejects_missing_null_and_empty_package_versions() {
        for package in [r#"{}"#, r#"{"version":null}"#, r#"{"version":""}"#] {
            let error = parse_package_lock(&format!(
                r#"{{"lockfileVersion":3,"packages":{{"node_modules/example":{package}}}}}"#
            ))
            .expect_err("a non-link package needs a queryable version");
            assert!(error.contains("node_modules/example"), "{error}");
            assert!(error.contains("version"), "{error}");
        }
    }

    #[test]
    fn npm_v3_validates_root_metadata_and_preserves_workspace_links() {
        for root in [r#"null"#, r#"{"version":null}"#, r#"{"version":""}"#] {
            let error = parse_package_lock(&format!(
                r#"{{"lockfileVersion":3,"packages":{{"":{root}}}}}"#
            ))
            .expect_err("malformed root metadata must not make an empty inventory clean");
            assert!(error.contains("root package"), "{error}");
        }

        let packages = parse_package_lock(
            r#"{
              "lockfileVersion": 3,
              "packages": {
                "": { "name": "workspace-root", "version": "1.0.0", "workspaces":["packages/*"] },
                "packages/workspace-package": { "name":"workspace-package" },
                "node_modules/workspace-package": {
                  "resolved": "packages/workspace-package",
                  "link": true
                },
                "node_modules/registry-package": { "version": "2.0.0" }
              }
            }"#,
        )
        .expect("workspace links are metadata rather than unversioned registry packages");

        assert_eq!(
            pairs(&packages),
            vec![
                ("registry-package".into(), "2.0.0".into()),
                ("workspace-package".into(), "".into())
            ]
        );
    }

    #[test]
    fn npm_v1_nested_dependencies_are_walked_without_rebuilding_subtrees() {
        let packages = parse_package_lock(
            r#"{"dependencies":{"outer":{"version":"1.0.0","dependencies":{"inner":{"version":"2.0.0"}}}}}"#,
        )
        .expect("nested v1 dependencies parse");
        assert_eq!(
            pairs(&packages),
            vec![
                ("outer".into(), "1.0.0".into()),
                ("inner".into(), "2.0.0".into()),
            ]
        );
    }

    #[test]
    fn npm_v1_aliases_resolve_to_the_registry_package() {
        // npm 6 writes aliases as "version": "npm:name@version"; the JSON
        // key is the alias, not the registry identity.
        let packages = parse_package_lock(
            r#"{"lockfileVersion":1,"dependencies":{
                "my-lodash":{"version":"npm:lodash@4.17.21"},
                "my-scoped":{"version":"npm:@babel/core@7.0.0"},
                "plain":{"version":"3.0.0"}
            }}"#,
        )
        .expect("v1 aliases pin a registry version");
        assert_eq!(
            pairs(&packages),
            vec![
                ("lodash".into(), "4.17.21".into()),
                ("@babel/core".into(), "7.0.0".into()),
                ("plain".into(), "3.0.0".into()),
            ]
        );
    }

    #[test]
    fn npm_v1_non_registry_versions_are_inventoried_not_fabricated() {
        // npm 6 keeps git and file resolutions as "version" strings. They are
        // inventoried with their source, never asked about as a registry
        // release.
        let packages = parse_package_lock(
            r#"{"lockfileVersion":1,"dependencies":{
                "left-pad":{"version":"git+https://github.com/stevemao/left-pad.git#2fca6157fcca165438e0f9495cf0e5a4e6f71349"},
                "locdep":{"version":"file:local"},
                "regular":{"version":"1.2.3","dependencies":{"nested":{"version":"npm:lodash@2.0.0"}}}
            }}"#,
        )
        .expect("non-registry v1 entries are inventoried, not fabricated");
        assert_eq!(
            packages,
            vec![
                super::LockedPackage { name: "left-pad".into(), version: "git+https://github.com/stevemao/left-pad.git#2fca6157fcca165438e0f9495cf0e5a4e6f71349".into(), source: Some("git") },
                super::LockedPackage { name: "locdep".into(), version: "file:local".into(), source: Some("local") },
                super::LockedPackage { name: "regular".into(), version: "1.2.3".into(), source: None },
                super::LockedPackage { name: "lodash".into(), version: "2.0.0".into(), source: None },
            ]
        );
    }

    #[test]
    fn npm_v1_unresolved_aliases_are_malformed_not_skipped() {
        for version in ["npm:", "npm:lodash", "npm:@babel/core", "npm:@scope@1.0.0"] {
            let error = parse_package_lock(&format!(
                r#"{{"dependencies":{{"alias":{{"version":"{version}"}}}}}}"#
            ))
            .expect_err("an alias without a pinned registry version must not vanish");
            assert!(error.contains("alias"), "{version}: {error}");
        }
    }

    #[test]
    fn aggregate_dependency_overflow_is_rejected_before_extension() {
        let dependency = crate::models::Dependency {
            license: None,
            occurrence: Default::default(),
            ecosystem: "npm".into(),
            name: "package".into(),
            version: "1.0.0".into(),
            lockfile: "package-lock.json".into(),
        };
        let distinct = crate::models::Dependency {
            license: None,
            occurrence: Default::default(),
            name: "other-package".into(),
            ..dependency.clone()
        };
        let mut aggregate = vec![dependency.clone()];

        let error = extend_dependencies_bounded(&mut aggregate, vec![distinct], 1)
            .expect_err("aggregate overflow");

        assert!(error.contains("resource limit"), "{error}");
        assert_eq!(aggregate.len(), 1, "overflow must not partially extend");
        assert!(error.contains("smaller subdirectory"), "{error}");
    }

    #[test]
    fn duplicate_dependencies_consume_the_occurrence_budget() {
        let dependency = crate::models::Dependency {
            license: None,
            occurrence: Default::default(),
            ecosystem: "npm".into(),
            name: "package".into(),
            version: "1.0.0".into(),
            lockfile: "package-lock.json".into(),
        };
        let mut aggregate = vec![dependency.clone()];

        extend_dependencies_bounded(&mut aggregate, vec![dependency], 1)
            .expect_err("every inventory occurrence consumes budget");

        assert_eq!(aggregate.len(), 1);
    }

    #[test]
    fn reads_group_artifact_and_version() {
        let out = parse_pom_xml(&pom(r#"  <dependencies>
    <dependency>
      <groupId>org.apache.commons</groupId>
      <artifactId>commons-lang3</artifactId>
      <version>3.12.0</version>
    </dependency>
  </dependencies>"#))
        .expect("a well-formed pom with one dependency parses");
        assert_eq!(
            out,
            vec![("org.apache.commons:commons-lang3".into(), "3.12.0".into())]
        );
    }

    #[test]
    fn reads_every_dependency_in_order() {
        let out = parse_pom_xml(&pom(r#"  <dependencies>
    <dependency>
      <groupId>com.example</groupId><artifactId>alpha</artifactId><version>1.0</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId><artifactId>beta</artifactId><version>2.0</version>
    </dependency>
  </dependencies>"#))
        .expect("two dependencies parse");
        assert_eq!(
            out,
            vec![
                ("com.example:alpha".into(), "1.0".into()),
                ("com.example:beta".into(), "2.0".into()),
            ]
        );
    }

    #[test]
    fn reads_dependency_management_section() {
        let out = parse_pom_xml(&pom(r#"  <dependencyManagement>
    <dependency>
      <groupId>io.netty</groupId><artifactId>netty-all</artifactId><version>4.1.68.Final</version>
    </dependency>
  </dependencyManagement>"#))
        .expect("dependencyManagement is treated as a dependency source");
        assert_eq!(
            out,
            vec![("io.netty:netty-all".into(), "4.1.68.Final".into())]
        );
    }

    #[test]
    fn skips_a_dependency_with_no_version() {
        // Version comes from a parent POM or a BOM oxAudit does not fetch.
        // Reporting it as unversioned would produce a bogus advisory query;
        // the skip is a visible note, not a failure of the whole scan.
        let (out, notes) = super::parse_pom(&pom(r#"  <dependencies>
    <dependency>
      <groupId>com.example</groupId><artifactId>inherited</artifactId>
    </dependency>
  </dependencies>"#))
        .expect("a dependency with no version is skipped, not fatal");
        assert!(out.is_empty());
        assert!(
            notes.join("\n").contains("com.example:inherited"),
            "{notes:?}"
        );
    }

    #[test]
    fn falls_back_to_artifact_id_when_group_is_absent() {
        let out = parse_pom_xml(&pom(r#"  <dependencies>
    <dependency><artifactId>lonely</artifactId><version>0.1</version></dependency>
  </dependencies>"#))
        .expect("an artifactId with a version is still identifiable");
        assert_eq!(out, vec![("lonely".into(), "0.1".into())]);
    }

    #[test]
    fn ignores_dependency_elements_outside_a_dependencies_block() {
        let out = parse_pom_xml(&pom(r#"  <build>
    <dependency>
      <groupId>com.example</groupId><artifactId>stray</artifactId><version>9.9</version>
    </dependency>
  </build>"#))
        .expect("a <dependency> outside <dependencies> is not a declared dependency");
        assert!(out.is_empty(), "got: {out:?}");
    }

    #[test]
    fn unescapes_xml_entities_in_values() {
        let out = parse_pom_xml(&pom(r#"  <dependencies>
    <dependency>
      <groupId>a&amp;b</groupId><artifactId>c&amp;d</artifactId><version>1.0</version>
    </dependency>
  </dependencies>"#))
        .expect("entities are decoded rather than passed through");
        assert_eq!(out, vec![("a&b:c&d".into(), "1.0".into())]);
    }

    #[test]
    fn a_pom_with_no_dependencies_is_an_empty_inventory() {
        let out = parse_pom_xml(&pom("  <name>empty</name>"))
            .expect("a project with no dependencies is a complete, empty inventory");
        assert!(out.is_empty(), "got: {out:?}");
    }

    #[test]
    fn dependencies_without_an_artifact_id_are_counted_not_dropped() {
        let (out, notes) = super::parse_pom(&pom(
            r#"  <dependencies>
    <dependency><groupId>com.example</groupId><version>1.0</version></dependency>
    <dependency />
    <dependency></dependency>
    <dependency><groupId>com.example</groupId><artifactId>kept</artifactId><version>2.0</version></dependency>
  </dependencies>"#,
        ))
        .expect("an incomplete dependency does not fail the pom");
        assert_eq!(out, vec![("com.example:kept".into(), "2.0".into())]);
        let notes = notes.join("\n");
        assert!(
            notes.contains("3 Maven dependencies without an artifactId"),
            "{notes}"
        );
        assert!(notes.contains("com.example (1.0)"), "{notes}");
        assert!(notes.contains("<dependency>"), "{notes}");
        // Alone they leave an empty inventory that says so, not a clean one.
        let (out, notes) =
            super::parse_pom(&pom(r#"  <dependencies><dependency /></dependencies>"#)).unwrap();
        assert!(out.is_empty());
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].starts_with(
                "not checked against advisories: 1 Maven dependency without an artifactId"
            ),
            "{notes:?}"
        );
    }

    #[test]
    fn an_undecodable_entity_makes_the_coordinate_unresolved() {
        for body in [
            // An entity no DTD oxAudit reads defines, and a malformed
            // character reference, in each coordinate of a dependency.
            r#"<dependency><groupId>com.&bogus;example</groupId><artifactId>lib</artifactId><version>1.0</version></dependency>"#,
            r#"<dependency><groupId>com.example</groupId><artifactId>&bogus;lib</artifactId><version>1.0</version></dependency>"#,
            r#"<dependency><groupId>com.example</groupId><artifactId>lib</artifactId><version>1.&bogus;0</version></dependency>"#,
            r#"<dependency><groupId>com&#xZZ;example</groupId><artifactId>lib</artifactId><version>1.0</version></dependency>"#,
        ] {
            let (out, notes) = super::parse_pom(&pom(&format!(
                r#"  <dependencies>
    {body}
    <dependency><groupId>com.example</groupId><artifactId>kept</artifactId><version>2.0</version></dependency>
  </dependencies>"#
            )))
            .expect("an undecodable entity does not fail the pom");
            assert_eq!(
                out,
                vec![("com.example:kept".into(), "2.0".into())],
                "{body}"
            );
            let notes = notes.join("\n");
            assert!(
                notes.contains(
                    "1 Maven dependency whose coordinate contains an XML entity oxAudit cannot decode"
                ),
                "{body}: {notes}"
            );
            assert!(
                notes.contains("&bogus;") || notes.contains("&#xZZ;"),
                "{body}: {notes}"
            );
            assert!(
                !notes.contains("using properties this POM does not define"),
                "{body}: {notes}"
            );
        }
        // What XML does define is decoded, so the coordinate is checked.
        let out = parse_pom_xml(&pom(
            r#"  <dependencies>
    <dependency><groupId>com&#46;example</groupId><artifactId>lib&amp;tool</artifactId><version>1.&#48;</version>
    </dependency>
  </dependencies>"#,
        ))
        .unwrap();
        assert_eq!(out, vec![("com.example:lib&tool".into(), "1.0".into())]);
    }

    #[test]
    fn an_undecodable_entity_in_a_property_or_project_value_does_not_resolve() {
        let (out, notes) = super::parse_pom(&pom(
            r#"  <groupId>com.&bogus;example</groupId><artifactId>app</artifactId><version>2.&bogus;0</version>
  <dependencies>
    <dependency><groupId>${project.groupId}</groupId><artifactId>lib</artifactId><version>${project.version}</version></dependency>
    <dependency><groupId>com.example</groupId><artifactId>tool</artifactId><version>${tool.version}</version></dependency>
  </dependencies>
  <properties><tool.version>1.&bogus;0</tool.version></properties>"#,
        ))
        .unwrap();
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("2 Maven dependencies whose coordinate contains an XML entity"),
            "{notes:?}"
        );
        assert!(
            notes[0].contains("${project.groupId}:lib (${project.version})"),
            "{notes:?}"
        );
        assert!(
            notes[0].contains("com.example:tool (${tool.version})"),
            "{notes:?}"
        );
    }

    #[test]
    fn cdata_is_read_as_the_text_of_its_element() {
        let out = parse_pom_xml(&pom(
            r#"  <dependencies>
    <dependency><groupId>com.example</groupId><artifactId><![CDATA[lib]]></artifactId><version><![CDATA[1.0]]></version>
    </dependency>
  </dependencies>"#,
        ))
        .unwrap();
        assert_eq!(out, vec![("com.example:lib".into(), "1.0".into())]);
    }

    #[test]
    fn reports_malformed_xml_as_an_error() {
        let err = parse_pom_xml("<project><dependencies><dependency>")
            .expect_err("an unterminated document is an error, not a panic");
        assert!(
            err.contains("invalid pom.xml") || err.contains("no dependencies"),
            "got: {err}"
        );
    }

    #[test]
    fn deeply_nested_input_terminates_without_exhausting_the_stack() {
        // A scan target can ship a hostile pom.xml. The parser is iterative, so
        // nesting depth must cost heap, not stack. This is a regression guard
        // for the class of bug RUSTSEC-2026-0187 describes in lopdf.
        let depth = 50_000;
        let mut xml = String::with_capacity(depth * 8);
        xml.push_str("<project>");
        for _ in 0..depth {
            xml.push_str("<x>");
        }
        for _ in 0..depth {
            xml.push_str("</x>");
        }
        xml.push_str("</project>");

        // Either outcome is acceptable; hanging or aborting is not.
        let _ = parse_pom_xml(&xml);
    }

    #[test]
    fn repeated_attributes_do_not_stall_the_parser() {
        // RUSTSEC-2026-0194 is quadratic only for callers that read attributes.
        // oxAudit never does, and this locks that in: a start tag carrying many
        // duplicate attributes must still parse promptly.
        let attributes = (0..2_000)
            .map(|index| format!(r#"a{index}="v""#))
            .collect::<Vec<_>>()
            .join(" ");
        let xml = format!(
            r#"<project><dependencies><dependency {attributes}>
                 <groupId>g</groupId><artifactId>a</artifactId><version>1</version>
               </dependency></dependencies></project>"#
        );
        let out = parse_pom_xml(&xml).expect("attributes are skipped, not enumerated");
        assert_eq!(out, vec![("g:a".into(), "1".into())]);
    }

    // ------------------------------------------------------ gradle.lockfile

    #[test]
    fn gradle_locked_modules_become_maven_coordinates() {
        let out = parse_gradle_lockfile(
            "# This is a Gradle generated file for dependency locking.\n\
             # Manual edits can break the build and are not advised.\n\
             com.google.guava:guava:32.1.1-jre=compileClasspath,runtimeClasspath\n\
             org.slf4j:slf4j-api:1.7.36=compileClasspath\n\
             \n\
             # Another module's block\n\
             org.junit.jupiter:junit-jupiter:5.10.1=testCompileClasspath\n\
             empty=\n",
        )
        .expect("a generated gradle.lockfile parses");
        assert_eq!(
            out,
            vec![
                ("com.google.guava:guava".into(), "32.1.1-jre".into()),
                ("org.slf4j:slf4j-api".into(), "1.7.36".into()),
                ("org.junit.jupiter:junit-jupiter".into(), "5.10.1".into()),
            ]
        );
    }

    #[test]
    fn gradle_classifier_coordinates_keep_their_identity() {
        let out = parse_gradle_lockfile(
            "org.example:lib:1.0.0:sources=compileClasspath\norg.example:lib:1.0.0=runtimeClasspath\n",
        )
        .expect("classifier and plain entries both parse");
        assert_eq!(
            out,
            vec![
                ("org.example:lib".into(), "1.0.0".into()),
                ("org.example:lib".into(), "1.0.0".into()),
            ]
        );
    }

    #[test]
    fn a_gradle_lockfile_with_only_the_empty_marker_is_a_valid_empty_inventory() {
        let out = parse_gradle_lockfile("# only comments\n\nempty=\n")
            .expect("Gradle's empty= marker declares a complete, empty inventory");
        assert!(out.is_empty(), "got: {out:?}");
        let error = parse_gradle_lockfile("# only comments\n")
            .expect_err("without modules or the empty= marker the file is not a lockfile");
        assert!(error.contains("no locked modules"), "got: {error}");
    }

    #[test]
    fn gradle_kind_maps_to_the_maven_ecosystem() {
        assert_eq!(super::lockfile_kind("gradle.lockfile"), "gradle");
        assert_eq!(super::ecosystem_for_kind("gradle"), "Maven");
    }

    // --------------------------------------------------- packages.lock.json

    #[test]
    fn nuget_lock_parses_frameworks_and_deduplicates_targets() {
        let out = parse_packages_lock_json(
            r#"{
              "version": 1,
              "dependencies": {
                "net8.0": {
                  "Newtonsoft.Json": {
                    "type": "Direct",
                    "requested": "[13.0.3, )",
                    "resolved": "13.0.3",
                    "contentHash": "HrC5BXdl00IP9zeV+0Z848QWPAoCr9P3vDE+f5sL6xRx9GmnNlbA5J6JpPj4iGH9MDm5fzq"
                  },
                  "Microsoft.Extensions.Primitives": {
                    "type": "Transitive",
                    "resolved": "2.2.0"
                  }
                },
                "net8.0/linux-x64": {
                  "Newtonsoft.Json": {
                    "type": "Direct",
                    "resolved": "13.0.3"
                  }
                },
                "netstandard2.0": {}
              }
            }"#,
        )
        .expect("a restore lock with two targets parses");
        assert_eq!(
            out,
            vec![
                ("Microsoft.Extensions.Primitives".into(), "2.2.0".into()),
                ("Newtonsoft.Json".into(), "13.0.3".into()),
            ]
        );
    }

    #[test]
    fn nuget_project_references_have_no_version_and_are_skipped() {
        let out = parse_packages_lock_json(
            r#"{"version":1,"dependencies":{"net8.0":{
              "MyApp.Core":{"type":"Project"},
              "Serilog":{"type":"Direct","resolved":"3.1.1"}
            }}}"#,
        )
        .expect("project entries are not registry packages");
        assert_eq!(out, vec![("Serilog".into(), "3.1.1".into())]);
    }

    #[test]
    fn a_nuget_lock_without_an_inventory_is_malformed() {
        let error = parse_packages_lock_json(r#"{"version":1}"#)
            .expect_err("no dependencies key means the file is not a restore lock");
        assert!(error.contains("no dependencies inventory"), "got: {error}");
    }

    #[test]
    fn nuget_kind_maps_to_its_own_ecosystem() {
        assert_eq!(super::lockfile_kind("packages.lock.json"), "nuget");
        assert_eq!(super::ecosystem_for_kind("nuget"), "NuGet");
    }

    // ---------------------------------------------------------- poetry.lock

    #[test]
    fn malformed_registry_records_cannot_be_silently_dropped() {
        let cases = [
            ("packages.lock.json", r#"{"version":1,"dependencies":{"net8.0":{"Good":{"type":"Direct","resolved":"1.0.0"},"Broken":{"type":"Transitive"}}}}"#),
            ("packages.lock.json", r#"{"version":1,"dependencies":{"net8.0":{"Good":{"resolved":"1.0.0"},"Broken":null}}}"#),
            ("Cargo.lock", "[[package]]\nname = \"good\"\nversion = \"1.0.0\"\n[[package]]\nname = \"broken\"\n"),
            ("poetry.lock", "[[package]]\nname = \"good\"\nversion = \"1.0.0\"\n[[package]]\nname = \"broken\"\nversion = 123\n"),
            ("composer.lock", r#"{"packages":[{"name":"vendor/good","version":"1.0.0"},{"name":"vendor/broken"}]}"#),
            ("composer.lock", r#"{"packages":[{"name":"vendor/good","version":"1.0.0"}],"packages-dev":{}}"#),
            ("pubspec.lock", "packages:\n  good:\n    source: hosted\n    version: '1.0.0'\n  broken:\n    source: hosted\n"),
            ("pubspec.lock", "packages:\n  good:\n    source: hosted\n    version: '1.0.0'\n  broken: null\n"),
        ];
        let failures = cases
            .into_iter()
            .filter_map(|(name, content)| {
                lockfile_packages(name, content)
                    .ok()
                    .map(|packages| format!("{name}: {packages:?}"))
            })
            .collect::<Vec<_>>();
        assert!(
            failures.is_empty(),
            "malformed inventories were accepted: {failures:?}"
        );
    }

    #[test]
    fn poetry_lock_parses_packages_and_ignores_metadata() {
        let out = parse_poetry_lock(
            "[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\noptional = false\n\n\
             [[package]]\nname = \"certifi\"\nversion = \"2024.2.2\"\n\n\
             [metadata]\nlock-version = \"2.0\"\npython-versions = \"^3.8\"\n",
        )
        .expect("a poetry lock with two packages parses");
        let out = out
            .into_iter()
            .map(|package| (package.name, package.version))
            .collect::<Vec<(String, String)>>();
        assert_eq!(
            out,
            vec![
                ("requests".into(), "2.31.0".into()),
                ("certifi".into(), "2024.2.2".into()),
            ]
        );
    }

    #[test]
    fn a_poetry_lock_with_only_metadata_is_a_valid_empty_inventory() {
        let out = parse_poetry_lock("[metadata]\nlock-version = \"2.0\"\n")
            .expect("a dependency-free poetry project locks only [metadata]");
        assert!(out.is_empty(), "got: {out:?}");
        let error = parse_poetry_lock("title = \"not a lockfile\"\n")
            .expect_err("a TOML file without packages or metadata is not a poetry lock");
        assert!(error.contains("no packages"), "got: {error}");
    }

    #[test]
    fn poetry_kind_maps_to_the_pypi_ecosystem() {
        assert_eq!(super::lockfile_kind("poetry.lock"), "poetry");
        assert_eq!(super::ecosystem_for_kind("poetry"), "PyPI");
    }

    // ------------------------------------------- end-to-end through the CLI path

    #[test]
    fn new_lockfiles_parse_through_the_shared_entry_point_with_kinds() {
        let directory = tempfile::tempdir().expect("tempdir");
        let gradle = directory.path().join("gradle.lockfile");
        std::fs::write(
            &gradle,
            "org.apache.commons:commons-text:1.9=runtimeClasspath\n",
        )
        .expect("gradle fixture");
        let deps = parse_lockfile(&gradle, "gradle").expect("gradle parses");
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].ecosystem, "Maven");
        assert_eq!(deps[0].name, "org.apache.commons:commons-text");
        assert_eq!(deps[0].version, "1.9");

        let nuget = directory.path().join("packages.lock.json");
        std::fs::write(
            &nuget,
            r#"{"version":1,"dependencies":{"net6.0":{"NLog":{"type":"Direct","resolved":"5.2.8"}}}}"#,
        )
        .expect("nuget fixture");
        let deps = parse_lockfile(&nuget, "nuget").expect("nuget parses");
        assert_eq!(deps[0].ecosystem, "NuGet");
        assert_eq!(deps[0].name, "NLog");

        let poetry = directory.path().join("poetry.lock");
        std::fs::write(
            &poetry,
            "[[package]]\nname = \"flask\"\nversion = \"3.0.0\"\n",
        )
        .expect("poetry fixture");
        let deps = parse_lockfile(&poetry, "poetry").expect("poetry parses");
        assert_eq!(deps[0].ecosystem, "PyPI");
        assert_eq!(deps[0].name, "flask");
    }

    fn parse(name: &str, content: &str) -> Vec<(String, String)> {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(name);
        std::fs::write(&path, content).unwrap();
        let deps = parse_lockfile(&path, super::lockfile_kind(name)).unwrap();
        deps.into_iter().map(|d| (d.name, d.version)).collect()
    }

    #[test]
    fn ruby_inventory_ignores_nested_constraints_and_normalizes_platform_versions() {
        assert_eq!(parse("Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.8)\n    rack-protection (3.0.6)\n      rack (~> 2.2, >= 2.2.4)\n    nokogiri (1.16.0-x86_64-linux)\n\nPLATFORMS\n  x86_64-linux\n\nDEPENDENCIES\n  rack-protection\n"),
            [("rack".into(), "2.2.8".into()), ("rack-protection".into(), "3.0.6".into()), ("nokogiri".into(), "1.16.0".into())]);
    }

    #[test]
    fn ruby_inventory_rejects_malformed_specification_rows() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Gemfile.lock");
        for row in ["    broken", "    broken (>= 1.0)", "    broken ()"] {
            std::fs::write(&path, format!("GEM\n  specs:\n    rack (2.2.8)\n{row}\n")).unwrap();
            assert!(parse_lockfile(&path, "bundler").is_err(), "{row}");
        }
    }

    #[test]
    fn go_inventory_applies_replacements_without_promoting_checksum_history() {
        let root = tempfile::tempdir().unwrap();
        std::fs::write(root.path().join("go.mod"), "module example.com/app\nrequire example.com/original v1.0.0\nreplace example.com/original => example.com/fork v1.2.0\n").unwrap();
        std::fs::write(
            root.path().join("go.sum"),
            "example.com/original v0.1.0 h1:old\nexample.com/fork v1.2.0 h1:new\n",
        )
        .unwrap();
        let deps = parse_lockfile(&root.path().join("go.mod"), "gomod").unwrap();
        assert_eq!(
            deps.iter()
                .map(|d| (d.name.as_str(), d.version.as_str()))
                .collect::<Vec<_>>(),
            [("example.com/fork", "1.2.0")]
        );
        assert!(parse_lockfile(&root.path().join("go.sum"), "go")
            .unwrap()
            .is_empty());
    }

    #[test]
    fn go_inventory_rejects_standalone_checksums_and_malformed_directives() {
        let root = tempfile::tempdir().unwrap();
        let sum = root.path().join("go.sum");
        std::fs::write(&sum, "example.com/old v0.1.0 h1:old\n").unwrap();
        assert!(parse_lockfile(&sum, "go").is_err());
        let path = root.path().join("go.mod");
        for body in [
            "require broken",
            "require example.com/a latest",
            "require (\nexample.com/a v1.0.0",
            "replace example.com/a =>",
            "require example.com/a v1.0.0\nexclude example.com/a v1.0.0",
        ] {
            std::fs::write(&path, format!("module example.com/app\n{body}\n")).unwrap();
            assert!(parse_lockfile(&path, "gomod").is_err(), "{body}");
        }
    }

    #[test]
    fn go_replacements_are_version_scoped_and_local_sources_are_unqueryable() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("go.mod");
        std::fs::write(
            &path,
            r#"module example.com/app
require (
 example.com/a v1.0.0
 example.com/b v2.0.0+incompatible
 example.com/c v0.0.0-20260101000000-abcdefabcdef
)
replace (
 example.com/a v0.9.0 => example.com/unused v8.0.0
 example.com/a => example.com/fallback v1.1.0
 example.com/a v1.0.0 => example.com/exact v1.2.0
 example.com/b => `../local//with spaces`
)
"#,
        )
        .unwrap();
        let deps = parse_lockfile(&path, "gomod").unwrap();
        assert_eq!(deps[0].name, "example.com/exact");
        assert_eq!(deps[0].version, "1.2.0");
        assert!(deps[1].occurrence.local_workspace);
        assert!(deps[1].version.is_empty());
        assert!(!crate::models::is_queryable_dependency(&deps[1]));
        assert_eq!(deps[2].version, "0.0.0-20260101000000-abcdefabcdef");
        assert!(deps[1]
            .occurrence
            .warnings
            .iter()
            .any(|s| s.contains("../local//with spaces")));
    }

    #[test]
    fn go_inventory_accepts_local_dot_paths_empty_blocks_and_go_string_escapes() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("go.mod");
        for target in [".", "..", r#""../\x61""#, r#""../\141""#, r#""../\u0061""#] {
            std::fs::write(&path, format!("module example.com/app\ngo 1.22\nrequire example.com/a v1.0.0\nreplace example.com/a => {target}\n")).unwrap();
            let deps = parse_lockfile(&path, "gomod").unwrap();
            assert!(deps[0].version.is_empty(), "{target}");
            assert!(deps[0].occurrence.local_workspace, "{target}");
        }
        assert!(parse(
            "go.mod",
            "module example.com/app\nrequire ()\nreplace ()\nexclude ()\n"
        )
        .is_empty());
    }

    #[test]
    fn go_inventory_rejects_invalid_prereleases_and_language_versions() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("go.mod");
        for body in [
            "require example.com/a v1.2.3-..",
            "require example.com/a v1.2.3-01",
            "require example.com/a v1.2.3-a..b",
            "go garbage",
            "go 1.22 trailing",
        ] {
            std::fs::write(&path, format!("module example.com/app\n{body}\n")).unwrap();
            assert!(parse_lockfile(&path, "gomod").is_err(), "{body}");
        }
    }

    #[test]
    fn go_inventory_handles_metadata_and_escaped_utf8_paths_without_guessing() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("go.mod");
        std::fs::write(
            &path,
            r#"module example.com/app
go 1.26rc1
toolchain default
godebug panicnil=1
tool example.com/tool/cmd
ignore ./generated
retract [v0.1.0, v0.2.0]
require example.com/a v1.0.0-rc.1
replace example.com/a=>"../\xC3\xA9\U00000061"
"#,
        )
        .unwrap();
        let deps = parse_lockfile(&path, "gomod").unwrap();
        assert!(deps[0]
            .occurrence
            .warnings
            .iter()
            .any(|s| s.contains("../éa")));
        for target in [
            r#""../\q""#,
            r#""../\777""#,
            r#""../\uD800""#,
            r#""../\xF""#,
        ] {
            std::fs::write(&path, format!("module example.com/app\nrequire example.com/a v1.0.0\nreplace example.com/a=>{target}\n")).unwrap();
            assert!(parse_lockfile(&path, "gomod").is_err(), "{target}");
        }
    }

    #[test]
    fn ruby_source_and_platform_evidence_survive_without_registry_claims() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("Gemfile.lock");
        std::fs::write(&path, "GIT\n  remote: https://example.com/project.git\n  revision: abcdef\n  specs:\n    private-gem (1.2.0)\nPATH\n  remote: ../local\n  specs:\n    local-gem (2.0.0)\nGEM\n  specs:\n    nokogiri (1.16.0-x86_64-linux)\n").unwrap();
        let deps = parse_lockfile(&path, "bundler").unwrap();
        assert_eq!(deps.len(), 3);
        assert_eq!(deps[0].occurrence.source.as_deref(), Some("git"));
        assert_eq!(deps[1].occurrence.source.as_deref(), Some("local"));
        assert_eq!(deps[2].occurrence.platform.as_deref(), Some("x86_64-linux"));
        assert_eq!(crate::models::queryable_dependencies(&deps).count(), 1);
        assert!(deps[..2].iter().all(|d| !d.occurrence.warnings.is_empty()));
    }

    #[test]
    fn go_mod_yields_requires_from_lines_and_blocks() {
        let deps = parse(
            "go.mod",
            "module example.com/m\n\ngo 1.21\n\nrequire github.com/spf13/cobra v1.8.0\n\nrequire (\n\tgopkg.in/yaml.v3 v3.0.1 // indirect\n\tgithub.com/pkg/errors v0.9.1\n)\n\nreplace github.com/x/y => ../y\nexclude github.com/bad/dep v1.0.0\n",
        );
        assert_eq!(
            deps,
            vec![
                ("github.com/spf13/cobra".to_string(), "1.8.0".to_string()),
                ("gopkg.in/yaml.v3".to_string(), "3.0.1".to_string()),
                ("github.com/pkg/errors".to_string(), "0.9.1".to_string()),
            ]
        );
    }

    #[test]
    fn go_mod_without_requires_is_a_valid_empty_inventory() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("go.mod");
        std::fs::write(&path, "module example.com/m\n").unwrap();
        assert!(parse_lockfile(&path, super::lockfile_kind("go.mod"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn bun_lock_uses_resolved_tuple_identity_for_aliases_and_nested_packages() {
        let deps = parse(
            "bun.lock",
            r#"{"lockfileVersion":1,"packages":{
                "alias": ["@scope/pkg@2.0.0", "", {}, "sha512-test"],
                "left-pad": ["left-pad@1.3.0", "", {}, "sha512-test"],
                "parent/left-pad": ["left-pad@1.1.0", "", {}, "sha512-test"],
                "local": ["local@workspace:packages/local"],
                "file-pkg": ["file-pkg@file:../pkg", {}],
                "git-pkg": ["git-pkg@github:owner/repo#abc", {}, "owner-repo-abc"]
            }}"#,
        );
        assert_eq!(
            deps,
            vec![
                ("@scope/pkg".to_string(), "2.0.0".to_string()),
                ("left-pad".to_string(), "1.3.0".to_string()),
                ("left-pad".to_string(), "1.1.0".to_string()),
            ]
        );
    }

    #[test]
    fn bun_lock_accepts_jsonc_without_rewriting_strings() {
        let deps = parse(
            "bun.lock",
            r#"{
            // Generated by Bun
            "lockfileVersion": 1,
            "packages": {
                "example": ["example@1.2.3", "https://registry.npmjs.org/example", {
                    "note": "escaped quote: \" // /* ,} ,] λ",
                }, "sha512-test", /* comment after comma */],
            },
        }"#,
        );
        assert_eq!(deps, vec![("example".into(), "1.2.3".into())]);
    }

    #[test]
    fn bun_lock_empty_and_local_only_inventories_are_valid() {
        for content in [
            r#"{"lockfileVersion":1,"packages":{}}"#,
            r#"{"lockfileVersion":1,"packages":{"local":["local@workspace:pkg"]}}"#,
        ] {
            assert!(parse("bun.lock", content).is_empty());
        }
    }

    #[test]
    fn bun_lock_rejects_malformed_entries_instead_of_partial_inventory() {
        for entry in ["{}", "[]", "[5]", r#"["no-version"]"#, r#"["pkg@"]"#] {
            let content = format!(
                r#"{{"packages":{{"valid":["valid@1.0.0","",{{}},"hash"],"bad@2.0.0":{entry}}}}}"#
            );
            assert!(
                super::parse_bun_lock(&content).is_err(),
                "accepted {content}"
            );
        }
        assert!(super::parse_bun_lock("{ /* unterminated").is_err());
        for content in [r#"{"packages":{,}}"#, r#"{"packages":{},,"workspaces":{}}"#] {
            assert!(
                super::parse_bun_lock(content).is_err(),
                "accepted {content}"
            );
        }
    }

    #[test]
    fn mix_lock_reads_hex_packages_and_skips_paths() {
        let deps = parse(
            "mix.lock",
            "%{\n  \"phoenix\": {:hex, :phoenix, \"1.7.10\", \"abcdef0123\", [:mix], [{:castore, \"~> 1.0\", [hex: :castore]}], \"hexpm\", \"hash\"},\n  \"my_lib\": {:path, \"libs/my_lib\"},\n}\n",
        );
        assert_eq!(deps, vec![("phoenix".to_string(), "1.7.10".to_string())]);
    }

    #[test]
    fn malformed_hex_entries_fail_instead_of_skipping_the_package() {
        for entry in [
            "{:hex, :bad, 123}",
            "{:hex, :bad}",
            "{:hex, 123, \"1.0.0\"}",
            "{:hex, :bad, \"\"}",
            "{:hex, :bad, \"1.0.0\"junk}",
            "{:hex, :bad, \"1.0.0",
            "{:hex",
        ] {
            // Malformed on its own, and beside a well-formed entry.
            for content in [
                format!("%{{\n  \"bad\": {entry},\n}}\n"),
                format!(
                    "%{{\n  \"good\": {{:hex, :good, \"1.0.0\", \"abcdef0123\", [:mix], []}},\n  \"bad\": {entry},\n}}\n"
                ),
            ] {
                let error = super::parse_mix_lock(&content)
                    .expect_err("a Hex entry that cannot be read is not a package to skip");
                assert!(
                    error.starts_with("invalid mix.lock: unreadable Hex entry"),
                    "{content}: {error}"
                );
            }
        }
        // A key that names no package names nothing to report either.
        assert!(
            super::parse_mix_lock("%{\n  \"\": {:hex, :bad, \"1.0.0\", \"h\", []},\n}\n").is_err()
        );
        // Git and path entries are still not registry packages, and not errors.
        assert!(parse(
            "mix.lock",
            "%{\n  \"bad\": {:git, \"https://example.com/b.git\", \"0123\", []},\n  \"lib\": {:path, \"lib\"},\n}\n"
        )
        .is_empty());
    }

    #[test]
    fn pubspec_lock_keeps_hosted_packages_only() {
        let deps = parse(
            "pubspec.lock",
            "packages:\n  http:\n    dependency: transitive\n    description:\n      name: http\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"1.1.2\"\n  local_widget:\n    dependency: \"direct main\"\n    source: path\n  flutter:\n    dependency: \"direct main\"\n    source: sdk\n",
        );
        assert_eq!(deps, vec![("http".to_string(), "1.1.2".to_string())]);
    }

    #[test]
    fn new_lockfiles_map_to_their_osv_ecosystems() {
        assert_eq!(super::ecosystem_for_kind("gomod"), "Go");
        assert_eq!(super::ecosystem_for_kind("bun"), "npm");
        assert_eq!(super::ecosystem_for_kind("mix"), "Hex");
        assert_eq!(super::ecosystem_for_kind("pubspec"), "Pub");
    }
}

#[cfg(test)]
mod coverage_gap_tests {
    use super::{parse_lockfile, parse_lockfile_inventory};

    fn write(name: &str, content: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(name);
        std::fs::write(&path, content).unwrap();
        (directory, path)
    }

    fn parsed(name: &str, content: &str) -> Result<Vec<crate::models::Dependency>, String> {
        let (_directory, path) = write(name, content);
        parse_lockfile(&path, super::lockfile_kind(name))
    }

    fn inventory(name: &str, content: &str) -> Result<super::LockfileInventory, String> {
        let (_directory, path) = write(name, content);
        parse_lockfile_inventory(&path, super::lockfile_kind(name))
    }

    // ------------------------------------------------ alternative lockfile names

    fn name_version(dependencies: &[crate::models::Dependency]) -> Vec<(String, String, String)> {
        dependencies
            .iter()
            .map(|d| (d.ecosystem.clone(), d.name.clone(), d.version.clone()))
            .collect()
    }

    #[test]
    fn a_short_option_with_a_non_ascii_tail_does_not_panic() {
        // Found by fuzzing: `-` then a multi-byte character used to slice the
        // option inside that character and abort the whole scan.
        for content in [
            "-\u{e9}\u{e9}\n",
            "-r\u{e9}.txt\n",
            "-\u{fffd}\u{fffd}\u{fffd}\n",
        ] {
            let _ = super::parse_lockfile_content("requirements.txt", content);
            let _ = super::requirements_includes(content);
        }
        assert_eq!(
            super::requirements_includes("-r\u{e9}.txt\n"),
            ["\u{e9}.txt"]
        );
    }

    #[test]
    fn npm_shrinkwrap_parses_as_a_package_lock() {
        let dependencies = parsed(
            "npm-shrinkwrap.json",
            r#"{"lockfileVersion":3,"packages":{"":{"name":"app"},"node_modules/example":{"version":"1.2.3"}}}"#,
        )
        .expect("shrinkwrap");
        assert_eq!(
            name_version(&dependencies),
            [(
                "npm".to_string(),
                "example".to_string(),
                "1.2.3".to_string()
            )]
        );
        assert_eq!(super::lockfile_kind("npm-shrinkwrap.json"), "npm");
    }

    #[test]
    fn gems_locked_parses_as_a_gemfile_lock() {
        let dependencies = parsed(
            "gems.locked",
            "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (3.0.8)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack\n",
        )
        .expect("gems.locked");
        assert_eq!(
            name_version(&dependencies),
            [(
                "RubyGems".to_string(),
                "rack".to_string(),
                "3.0.8".to_string()
            )]
        );
    }

    // ------------------------------------------------ item 1: valid empties

    #[test]
    fn structurally_valid_lockfiles_with_no_registry_packages_are_complete_and_empty() {
        for (name, content) in [
            ("gradle.lockfile", "# This is a Gradle generated file for dependency locking.\n# Manual edits can break the build and are not advised.\n# This file is expected to be part of source control.\nempty=\n"),
            ("gradle.lockfile", "# comment\nempty=compileClasspath,runtimeClasspath\n"),
            ("composer.lock", r#"{"_readme":["generated"],"content-hash":"abc","packages":[],"packages-dev":[],"aliases":[]}"#),
            ("poetry.lock", "# generated by poetry\npackage = []\n\n[metadata]\nlock-version = \"2.0\"\npython-versions = \"^3.11\"\ncontent-hash = \"abc\"\n"),
            ("poetry.lock", "[metadata]\nlock-version = \"2.0\"\n"),
            ("mix.lock", "%{}\n"),
            ("mix.lock", "%{\n  \"private\": {:git, \"https://example.com/private.git\", \"0123456789abcdef\", []},\n}\n"),
            ("Pipfile.lock", r#"{"_meta":{"hash":{"sha256":"abc"},"pipfile-spec":6,"requires":{},"sources":[]},"default":{},"develop":{}}"#),
            ("Pipfile.lock", r#"{"_meta":{"pipfile-spec":6},"default":{"local":{"editable":true,"path":"."},"private":{"git":"https://example.com/p.git","ref":"0123abc"}},"develop":{}}"#),
            ("packages.lock.json", r#"{"version":1,"dependencies":{"net8.0":{"MyApp.Core":{"type":"Project"}}}}"#),
            ("packages.lock.json", r#"{"version":1,"dependencies":{}}"#),
            ("pubspec.lock", "packages:\n  flutter:\n    dependency: \"direct main\"\n    description: flutter\n    source: sdk\n    version: \"0.0.0\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n"),
            ("yarn.lock", "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.\n# yarn lockfile v1\n\n\n"),
            ("yarn.lock", "# This file is generated by running \"yarn install\" inside your project.\n\n__metadata:\n  version: 8\n  cacheKey: 10c0\n"),
            ("requirements.txt", "# no dependencies yet\n"),
        ] {
            let result = parsed(name, content);
            assert!(
                result.as_ref().is_ok_and(Vec::is_empty),
                "{name} must parse as a complete empty inventory: {result:?}\n{content}"
            );
        }
    }

    #[test]
    fn junk_in_a_lockfile_name_is_still_a_parse_failure() {
        for (name, content) in [
            ("gradle.lockfile", "this is not a gradle lockfile\n"),
            ("gradle.lockfile", "# only comments\n"),
            (
                "gradle.lockfile",
                "org.example:lib:1.0=runtimeClasspath\nnot a coordinate\n",
            ),
            ("composer.lock", "{}"),
            ("composer.lock", "[]"),
            ("composer.lock", "not json"),
            ("poetry.lock", "title = \"not a lockfile\"\n"),
            ("poetry.lock", "not = [valid toml\n"),
            ("mix.lock", "hello world\n"),
            ("mix.lock", ""),
            ("Pipfile.lock", "{}"),
            (
                "Pipfile.lock",
                r#"{"_meta":{"pipfile-spec":6},"default":{"broken":{"hashes":[]}}}"#,
            ),
            ("packages.lock.json", r#"{"version":1}"#),
            ("pubspec.lock", "sdks: {}\n"),
            ("yarn.lock", "just some text\n"),
            ("yarn.lock", ""),
        ] {
            assert!(
                parsed(name, content).is_err(),
                "{name} junk must not look like a complete inventory:\n{content}"
            );
        }
    }

    // ------------------------------------------------------ item 2: maven

    fn pom(body: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?>\n<project xmlns=\"http://maven.apache.org/POM/4.0.0\">\n<modelVersion>4.0.0</modelVersion>\n{body}\n</project>"
        )
    }

    fn coordinates(deps: &[crate::models::Dependency]) -> Vec<(&str, &str)> {
        deps.iter()
            .map(|d| (d.name.as_str(), d.version.as_str()))
            .collect()
    }

    #[test]
    fn pom_placeholders_resolve_from_properties_and_project_versions() {
        let content = pom(
            r#"<groupId>com.acme</groupId><artifactId>app</artifactId><version>2.4.0</version>
<parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>7.1</version></parent>
<dependencies>
  <dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>${slf4j.version}</version></dependency>
  <dependency><groupId>${project.groupId}</groupId><artifactId>core</artifactId><version>${project.version}</version></dependency>
  <dependency><groupId>com.acme</groupId><artifactId>bom-thing</artifactId><version>${project.parent.version}</version></dependency>
  <dependency><groupId>com.fasterxml</groupId><artifactId>jackson</artifactId><version>${jackson.version}</version>
    <exclusions><exclusion><groupId>x.y</groupId><artifactId>z</artifactId></exclusion></exclusions>
  </dependency>
</dependencies>
<properties>
  <slf4j.version>2.0.9</slf4j.version>
  <jackson.major>2.15</jackson.major>
  <jackson.version>${jackson.major}.3</jackson.version>
</properties>"#,
        );
        let inventory = inventory("pom.xml", &content).expect("a resolvable pom parses");
        assert_eq!(
            coordinates(&inventory.dependencies),
            vec![
                ("org.slf4j:slf4j-api", "2.0.9"),
                ("com.acme:core", "2.4.0"),
                ("com.acme:bom-thing", "7.1"),
                ("com.fasterxml:jackson", "2.15.3"),
            ]
        );
        assert!(inventory.notes.is_empty(), "{:?}", inventory.notes);
    }

    #[test]
    fn pom_project_version_is_inherited_from_the_parent() {
        let content = pom(
            r#"<parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>3.0.1</version></parent>
<artifactId>child</artifactId>
<dependencies>
  <dependency><groupId>com.acme</groupId><artifactId>sibling</artifactId><version>${project.version}</version></dependency>
</dependencies>"#,
        );
        let deps = parsed("pom.xml", &content).unwrap();
        assert_eq!(coordinates(&deps), vec![("com.acme:sibling", "3.0.1")]);
    }

    #[test]
    fn unresolved_pom_placeholders_are_skipped_with_a_visible_note_not_queried() {
        let content = pom(r#"<dependencies>
  <dependency><groupId>org.example</groupId><artifactId>from-parent</artifactId><version>${parent.defined.version}</version></dependency>
  <dependency><groupId>org.example</groupId><artifactId>cyclic</artifactId><version>${a}</version></dependency>
  <dependency><groupId>org.example</groupId><artifactId>pinned</artifactId><version>1.0</version></dependency>
</dependencies>
<properties><a>${b}</a><b>${a}</b></properties>"#);
        let inventory =
            inventory("pom.xml", &content).expect("unresolved entries do not fail the pom");
        assert_eq!(
            coordinates(&inventory.dependencies),
            vec![("org.example:pinned", "1.0")]
        );
        assert!(
            inventory
                .dependencies
                .iter()
                .all(|d| !d.version.contains("${")),
            "placeholders must never become literal versions"
        );
        let notes = inventory.notes.join("\n");
        assert!(notes.contains("org.example:from-parent"), "{notes}");
        assert!(notes.contains("org.example:cyclic"), "{notes}");
        assert!(notes.contains("${parent.defined.version}"), "{notes}");
    }

    #[test]
    fn pom_property_expansion_is_bounded() {
        let mut properties = String::from("<p0>xxxxxxxxxxxxxxxx</p0>");
        for index in 1..40 {
            let previous = index - 1;
            properties.push_str(&format!(
                "<p{index}>${{p{previous}}}${{p{previous}}}</p{index}>"
            ));
        }
        let content = pom(&format!(
            "<dependencies><dependency><groupId>g</groupId><artifactId>a</artifactId><version>${{p39}}</version></dependency></dependencies><properties>{properties}</properties>"
        ));
        let inventory = inventory("pom.xml", &content).expect("bounded expansion");
        assert!(inventory.dependencies.is_empty());
        assert!(inventory.notes.join("\n").contains("g:a"));
    }

    #[test]
    fn a_pom_with_no_versioned_dependencies_is_an_empty_inventory_with_a_note() {
        for body in [
            // Aggregator: modules only.
            "<packaging>pom</packaging><modules><module>api</module><module>impl</module></modules>",
            // Child relying on its parent's dependencyManagement / an imported BOM.
            "<parent><groupId>g</groupId><artifactId>p</artifactId><version>1</version></parent><dependencies><dependency><groupId>org.example</groupId><artifactId>managed</artifactId></dependency></dependencies>",
        ] {
            let inventory = inventory("pom.xml", &pom(body)).expect("must not fail the scan");
            assert!(inventory.dependencies.is_empty(), "{body}");
            if body.contains("managed") {
                let notes = inventory.notes.join("\n");
                assert!(notes.contains("org.example:managed"), "{notes}");
            }
        }
    }

    #[test]
    fn pom_documents_that_are_not_maven_projects_still_fail() {
        for content in [
            "not xml at all",
            "<settings><dependencies/></settings>",
            "<project><dependencies><dependency>",
            "",
        ] {
            assert!(
                parsed("pom.xml", content).is_err(),
                "accepted a non-project pom: {content}"
            );
        }
    }

    // ------------------------------------- item 3: non-registry sources

    fn sources(deps: &[crate::models::Dependency]) -> Vec<(String, Option<String>)> {
        deps.iter()
            .map(|d| (d.name.clone(), d.occurrence.source.clone()))
            .collect()
    }

    fn queried(deps: &[crate::models::Dependency]) -> Vec<&str> {
        crate::models::queryable_dependencies(deps)
            .map(|d| d.name.as_str())
            .collect()
    }

    const PDM_LOCK: &str = r#"# This file is @generated by PDM.
[metadata]
groups = ["default", "dev"]
strategy = ["inherit_metadata"]
lock_version = "4.5.0"
content_hash = "sha256:0000"

[[package]]
name = "requests"
version = "2.31.0"
requires_python = ">=3.7"
summary = "Python HTTP for Humans."
groups = ["default"]
dependencies = ["urllib3<3,>=1.21.1"]
files = [{file = "requests-2.31.0-py3-none-any.whl", hash = "sha256:58cd"}]

[[package]]
name = "mylib"
version = "0.1.0"
path = "./packages/mylib"
editable = true
summary = "Local package"

[[package]]
name = "forked"
version = "1.2.0"
git = "https://github.com/example/forked.git"
revision = "abc123"

[[package]]
name = "wheel-only"
version = "0.3.0"
url = "https://example.com/wheel_only-0.3.0-py3-none-any.whl"
"#;

    #[test]
    fn pdm_lock_reads_registry_packages_and_marks_local_git_and_url_sources() {
        let deps = parsed("pdm.lock", PDM_LOCK).expect("pdm.lock");
        assert_eq!(
            sources(&deps),
            [
                ("requests".to_string(), None),
                ("mylib".to_string(), Some("local".to_string())),
                ("forked".to_string(), Some("git".to_string())),
                ("wheel-only".to_string(), Some("url".to_string())),
            ]
        );
        assert_eq!(queried(&deps), ["requests"]);
        assert!(deps.iter().all(|d| d.ecosystem == "PyPI"));
    }

    #[test]
    fn pdm_lock_kind_maps_to_pypi() {
        assert_eq!(super::lockfile_kind("pdm.lock"), "pdm");
        assert_eq!(super::ecosystem_for_kind("pdm"), "PyPI");
    }

    #[test]
    fn pdm_lock_empty_and_malformed_documents() {
        assert!(parsed("pdm.lock", "[metadata]\nlock_version = \"4.5.0\"\n")
            .unwrap()
            .is_empty());
        let missing_version =
            "[metadata]\nlock_version = \"4.5.0\"\n\n[[package]]\nname = \"requests\"\n";
        assert!(parsed("pdm.lock", missing_version)
            .unwrap_err()
            .starts_with("invalid pdm.lock"));
        assert!(
            parsed("pdm.lock", "[[package]]\nname = \"a\"\nversion = \"1\"\n")
                .unwrap_err()
                .starts_with("invalid pdm.lock")
        );
        assert!(parsed("pdm.lock", "not = [toml")
            .unwrap_err()
            .starts_with("invalid pdm.lock"));
    }

    fn npm_names(deps: &[crate::models::Dependency]) -> Vec<(String, String)> {
        let mut names: Vec<(String, String)> = deps
            .iter()
            .inspect(|d| assert_eq!(d.ecosystem, "npm"))
            .map(|d| (d.name.clone(), d.version.clone()))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn deno_lock_v3_reads_packages_npm() {
        let deps = parsed(
            "deno.lock",
            r#"{"version":"3","packages":{"specifiers":{"npm:chalk@5":"npm:chalk@5.3.0"},
                "npm":{"chalk@5.3.0":{"integrity":"sha512-x","dependencies":{}}}},
                "remote":{}}"#,
        )
        .expect("deno.lock v3");
        assert_eq!(
            npm_names(&deps),
            [("chalk".to_string(), "5.3.0".to_string())]
        );
    }

    #[test]
    fn deno_lock_v4_reads_top_level_npm_and_strips_peer_suffixes() {
        let deps = parsed(
            "deno.lock",
            r#"{"version":"4","specifiers":{},
                "npm":{"chalk@5.3.0":{"integrity":"sha512-x"},
                       "@scope/pkg@1.0.0_react@18.2.0":{"integrity":"sha512-y"},
                       "react-dom@18.2.0_react@18.2.0":{"integrity":"sha512-z"}}}"#,
        )
        .expect("deno.lock v4");
        assert_eq!(
            npm_names(&deps),
            [
                ("@scope/pkg".to_string(), "1.0.0".to_string()),
                ("chalk".to_string(), "5.3.0".to_string()),
                ("react-dom".to_string(), "18.2.0".to_string()),
            ]
        );
        // v5 has the same shape.
        assert!(parsed("deno.lock", r#"{"version":"5","npm":{"a@1.0.0":{}}}"#).is_ok());
    }

    #[test]
    fn deno_lock_counts_jsr_and_remote_entries_in_a_note() {
        let inventory = inventory(
            "deno.lock",
            r#"{"version":"4","jsr":{"@std/assert@1.0.0":{},"@std/path@1.0.2":{}},
                "remote":{"https://deno.land/std@0.200.0/fmt/colors.ts":"abc"},
                "npm":{"chalk@5.3.0":{}}}"#,
        )
        .expect("deno.lock");
        assert_eq!(inventory.dependencies.len(), 1);
        assert_eq!(
            inventory.notes,
            ["3 Deno jsr/remote module(s) are not checked against npm advisories"]
        );
    }

    #[test]
    fn deno_lock_rejects_malformed_documents_and_keys() {
        assert!(parsed("deno.lock", r#"{"npm":{}}"#)
            .unwrap_err()
            .starts_with("invalid deno.lock"));
        assert!(parsed("deno.lock", r#"{"version":"4","npm":{"chalk":{}}}"#)
            .unwrap_err()
            .starts_with("invalid deno.lock"));
        assert!(
            parsed("deno.lock", r#"{"version":"4","npm":{"@scope/pkg":{}}}"#)
                .unwrap_err()
                .starts_with("invalid deno.lock")
        );
        assert!(parsed("deno.lock", "not json")
            .unwrap_err()
            .starts_with("invalid deno.lock"));
        // A lock with no npm section is a valid empty inventory.
        assert!(parsed("deno.lock", r#"{"version":"4","remote":{}}"#)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn dotnet_project_files_map_to_nuget() {
        let path = std::path::Path::new("src/App/App.csproj");
        assert_eq!(super::lockfile_kind_for_path(path), "msbuild");
        assert_eq!(super::ecosystem_for_kind("msbuild"), "NuGet");
    }

    #[test]
    fn the_nearest_directory_packages_props_wins_and_nothing_above_the_root_is_read() {
        let outer = tempfile::tempdir().unwrap();
        let props = |pins: &str| format!("<Project><ItemGroup>{pins}</ItemGroup></Project>");
        let pin = |id: &str, version: &str| {
            format!("<PackageVersion Include=\"{id}\" Version=\"{version}\" />")
        };
        let scan = outer.path().join("scan");
        let app = scan.join("src/App");
        std::fs::create_dir_all(&app).unwrap();
        // Above the scan root: never read.
        std::fs::write(
            outer.path().join("Directory.Packages.props"),
            props(&pin("C", "3.0.0")),
        )
        .unwrap();
        // At the root, and nearer the project: the nearer one wins outright.
        std::fs::write(
            scan.join("Directory.Packages.props"),
            props(&(pin("A", "1.0.0") + &pin("B", "1.0.0"))),
        )
        .unwrap();
        std::fs::write(
            scan.join("src/Directory.Packages.props"),
            props(&pin("A", "2.0.0")),
        )
        .unwrap();
        let project = app.join("App.csproj");
        std::fs::write(
            &project,
            "<Project Sdk=\"Microsoft.NET.Sdk\"><ItemGroup><PackageReference Include=\"A\" /><PackageReference Include=\"B\" /><PackageReference Include=\"C\" /></ItemGroup></Project>",
        )
        .unwrap();
        let inventory = super::parse_msbuild_inventory(&project, &scan).expect("project");
        let found: Vec<(String, String, String)> = inventory
            .dependencies
            .iter()
            .map(|d| (d.ecosystem.clone(), d.name.clone(), d.version.clone()))
            .collect();
        assert_eq!(
            found,
            [("NuGet".to_string(), "A".to_string(), "2.0.0".to_string())]
        );
        assert!(
            inventory.notes.iter().any(|note| note.starts_with("B ")),
            "{:?}",
            inventory.notes
        );
        assert!(
            inventory.notes.iter().any(|note| note.starts_with("C ")),
            "{:?}",
            inventory.notes
        );
    }

    #[test]
    fn dotnet_packages_declared_beside_the_project_are_read() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("src/App");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(
            root.path().join("Directory.Build.props"),
            "<Project><ItemGroup><PackageReference Include=\"System.Net.Http\" Version=\"4.3.0\" /></ItemGroup></Project>",
        )
        .unwrap();
        std::fs::write(
            root.path().join("src/Directory.Build.targets"),
            "<Project><ItemGroup><PackageReference Include=\"Analyzer\" Version=\"1.0.0\" /></ItemGroup></Project>",
        )
        .unwrap();
        std::fs::write(
            root.path().join("Directory.Packages.props"),
            "<Project><ItemGroup><GlobalPackageReference Include=\"System.Text.Encodings.Web\" Version=\"4.5.0\" /></ItemGroup></Project>",
        )
        .unwrap();
        std::fs::write(
            app.join("packages.config"),
            "<packages><package id=\"Newtonsoft.Json\" version=\"12.0.1\" /></packages>",
        )
        .unwrap();
        let project = app.join("App.csproj");
        std::fs::write(&project, "<Project><ItemGroup><PackageReference Include=\"Serilog\" Version=\"3.1.1\" /></ItemGroup></Project>").unwrap();
        let inventory = super::parse_msbuild_inventory(&project, root.path()).expect("project");
        let mut found: Vec<(String, String)> = inventory
            .dependencies
            .iter()
            .map(|d| (d.name.clone(), d.version.clone()))
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                ("Analyzer".to_string(), "1.0.0".to_string()),
                ("Newtonsoft.Json".to_string(), "12.0.1".to_string()),
                ("Serilog".to_string(), "3.1.1".to_string()),
                ("System.Net.Http".to_string(), "4.3.0".to_string()),
                ("System.Text.Encodings.Web".to_string(), "4.5.0".to_string()),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_nearest_props_file_stops_the_walk_with_a_note() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("src/App");
        std::fs::create_dir_all(&app).unwrap();
        // The outer file would pin A; the nearer one is a symlink and is not
        // read, so falling through to the outer file would apply wrong pins.
        std::fs::write(root.path().join("Directory.Packages.props"), "<Project><ItemGroup><PackageVersion Include=\"A\" Version=\"9.9.9\" /></ItemGroup></Project>").unwrap();
        let target = root.path().join("real.props");
        std::fs::write(&target, "<Project><ItemGroup><PackageVersion Include=\"A\" Version=\"1.0.0\" /></ItemGroup></Project>").unwrap();
        std::os::unix::fs::symlink(&target, root.path().join("src/Directory.Packages.props"))
            .unwrap();
        let project = app.join("App.csproj");
        std::fs::write(
            &project,
            "<Project><ItemGroup><PackageReference Include=\"A\" /></ItemGroup></Project>",
        )
        .unwrap();
        let inventory = super::parse_msbuild_inventory(&project, root.path()).expect("project");
        assert!(
            inventory.dependencies.is_empty(),
            "{:?}",
            inventory.dependencies
        );
        assert!(
            inventory
                .notes
                .iter()
                .any(|note| note.contains("Directory.Packages.props") && note.contains("symlink")),
            "{:?}",
            inventory.notes
        );
    }

    #[test]
    fn pdm_and_deno_variants_of_one_release_are_one_package() {
        let pdm = parsed(
            "pdm.lock",
            "[metadata]\nlock_version = \"4.5.0\"\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\n\n[[package]]\nname = \"requests\"\nversion = \"2.31.0\"\nextras = [\"socks\"]\n",
        )
        .unwrap();
        assert_eq!(pdm.len(), 1);
        let deno = parsed(
            "deno.lock",
            r#"{"version":"4","npm":{"minimist@1.2.0_react@18.2.0":{},"minimist@1.2.0_react@18.3.0":{}}}"#,
        )
        .unwrap();
        assert_eq!(deno.len(), 1);
    }

    #[test]
    fn older_and_unknown_deno_lock_versions_do_not_fail_the_scan() {
        // v2 keeps npm entries under npm.packages.
        let v2 = parsed(
            "deno.lock",
            r#"{"version":"2","remote":{},"npm":{"specifiers":{"chalk@5":"chalk@5.3.0"},"packages":{"chalk@5.3.0":{"integrity":"x","dependencies":{}}}}}"#,
        )
        .expect("v2");
        assert_eq!(npm_names(&v2), [("chalk".to_string(), "5.3.0".to_string())]);
        // v1 is a flat map of remote module URLs to hashes.
        let v1 = inventory("deno.lock", r#"{"https://deno.land/std@0.100.0/fmt/colors.ts":"abc","https://deno.land/x/y.ts":"def"}"#).expect("v1");
        assert!(v1.dependencies.is_empty());
        assert_eq!(
            v1.notes,
            ["2 Deno jsr/remote module(s) are not checked against npm advisories"]
        );
        // A future version is named, not a scan-stopping error.
        let future =
            inventory("deno.lock", r#"{"version":"9","npm":{"a@1.0.0":{}}}"#).expect("future");
        assert!(future.dependencies.is_empty());
        assert!(
            future
                .notes
                .iter()
                .any(|note| note.contains("version 9") && note.contains("not checked")),
            "{:?}",
            future.notes
        );
    }

    #[test]
    fn yarn_berry_workspace_file_link_portal_and_git_entries_are_not_registry_queries() {
        let deps = parsed(
            "yarn.lock",
            r#"__metadata:
  version: 8

"my-app@workspace:.":
  version: 0.0.0-use.local
  resolution: "my-app@workspace:."

"ui@workspace:packages/ui":
  version: 1.4.0
  resolution: "ui@workspace:packages/ui"

"vendored@file:./vendor/vendored.tgz::locator=my-app%40workspace%3A.":
  version: 1.0.0

"linked@link:../linked::locator=my-app%40workspace%3A.":
  version: 0.0.0-use.local

"portaled@portal:../portaled::locator=my-app%40workspace%3A.":
  version: 2.0.0

"forked@https://github.com/acme/forked.git#commit=0123456789abcdef":
  version: 3.0.0

"shorthand@github:acme/shorthand#v1":
  version: 4.0.0

"tarball@https://example.com/tarball-5.0.0.tgz":
  version: 5.0.0

"lodash@npm:^4.17.21":
  version: 4.17.21
"#,
        )
        .unwrap();
        let by_name = |name: &str| {
            deps.iter()
                .find(|d| d.name == name)
                .unwrap_or_else(|| panic!("{name} missing: {:?}", sources(&deps)))
                .occurrence
                .source
                .clone()
        };
        assert_eq!(by_name("my-app").as_deref(), Some("local"));
        assert_eq!(by_name("ui").as_deref(), Some("local"));
        assert_eq!(by_name("vendored").as_deref(), Some("local"));
        assert_eq!(by_name("linked").as_deref(), Some("local"));
        assert_eq!(by_name("portaled").as_deref(), Some("local"));
        assert_eq!(by_name("forked").as_deref(), Some("git"));
        assert_eq!(by_name("shorthand").as_deref(), Some("git"));
        assert_eq!(by_name("tarball").as_deref(), Some("url"));
        assert_eq!(by_name("lodash"), None);
        assert_eq!(queried(&deps), vec!["lodash"]);
    }

    #[test]
    fn yarn_patch_descriptors_name_the_patched_package() {
        let deps = parsed(
            "yarn.lock",
            r#"__metadata:
  version: 8

"resolve@npm:^1.22.1":
  version: 1.22.8

"resolve@patch:resolve@npm%3A^1.22.1#~builtin<compat/resolve>":
  version: 1.22.8
"#,
        )
        .unwrap();
        assert!(
            deps.iter().all(|d| d.name == "resolve"),
            "{:?}",
            sources(&deps)
        );
        assert!(deps.iter().all(|d| d.occurrence.source.is_none()));
    }

    #[test]
    fn deeply_nested_yarn_patch_descriptors_cannot_exhaust_the_stack() {
        let header = format!("\"{}a@npm:1\":", "a@patch:".repeat(50_000));
        let lockfile = format!("__metadata:\n  version: 8\n\n{header}\n  version: 1.0.0\n");
        let started = std::time::Instant::now();
        // Yarn writes one `patch:` around a descriptor. Anything deeper is
        // not a readable selector, and is refused rather than dropped.
        let error = parsed("yarn.lock", &lockfile)
            .expect_err("a selector nested past what yarn writes is not a lockfile entry");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        assert!(
            error.starts_with("invalid yarn.lock: unreadable selector"),
            "{error}"
        );
        assert!(
            error.len() < 512,
            "a hostile selector must not bloat the error: {error}"
        );
    }

    #[test]
    fn yarn_classic_git_and_tarball_entries_are_not_registry_queries() {
        let deps = parsed(
            "yarn.lock",
            r#"# yarn lockfile v1

"forked@git+https://github.com/acme/forked.git#v1":
  version "1.0.0"
  resolved "git+https://github.com/acme/forked.git#0123456789abcdef"

"tarball@https://example.com/tarball-2.0.0.tgz":
  version "2.0.0"

"local@file:../local":
  version "3.0.0"

lodash@^4.17.21:
  version "4.17.21"
"#,
        )
        .unwrap();
        assert_eq!(queried(&deps), vec!["lodash"], "{:?}", sources(&deps));
    }

    #[test]
    fn composer_path_repositories_and_dev_branches_are_not_registry_queries() {
        let deps = parsed(
            "composer.lock",
            r#"{"packages":[
  {"name":"acme/local","version":"dev-main","dist":{"type":"path","url":"../local"}},
  {"name":"acme/pathed","version":"1.0.0","dist":{"type":"path","url":"../pathed"}},
  {"name":"acme/branch","version":"dev-feature","source":{"type":"git","url":"https://github.com/acme/branch.git"}},
  {"name":"acme/alias","version":"2.x-dev","source":{"type":"git","url":"https://github.com/acme/alias.git"}},
  {"name":"monolog/monolog","version":"3.5.0","dist":{"type":"zip"}}
],"packages-dev":[]}"#,
        )
        .unwrap();
        let by_name = |name: &str| {
            deps.iter()
                .find(|d| d.name == name)
                .unwrap()
                .occurrence
                .source
                .clone()
        };
        assert_eq!(by_name("acme/local").as_deref(), Some("local"));
        assert_eq!(by_name("acme/pathed").as_deref(), Some("local"));
        assert_eq!(by_name("acme/branch").as_deref(), Some("git"));
        assert_eq!(by_name("acme/alias").as_deref(), Some("git"));
        assert_eq!(queried(&deps), vec!["monolog/monolog"]);
    }

    #[test]
    fn pub_git_packages_are_not_registry_queries() {
        let deps = parsed(
            "pubspec.lock",
            "packages:\n  http:\n    dependency: transitive\n    source: hosted\n    version: \"1.1.2\"\n  forked:\n    dependency: \"direct main\"\n    description:\n      url: \"https://github.com/acme/forked.git\"\n      ref: main\n    source: git\n    version: \"0.4.0\"\n",
        )
        .unwrap();
        assert_eq!(
            deps.iter()
                .find(|d| d.name == "forked")
                .unwrap()
                .occurrence
                .source
                .as_deref(),
            Some("git")
        );
        assert_eq!(queried(&deps), vec!["http"]);
    }

    #[test]
    fn cargo_workspace_members_and_git_sources_are_not_registry_queries() {
        let deps = parsed(
            "Cargo.lock",
            r#"version = 3

[[package]]
name = "my-app"
version = "0.1.0"
dependencies = ["serde", "private"]

[[package]]
name = "serde"
version = "1.0.200"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "abc"

[[package]]
name = "private"
version = "0.3.0"
source = "git+https://example.com/private.git?branch=main#0123456789abcdef"

[[package]]
name = "sparse"
version = "2.0.0"
source = "sparse+https://index.crates.io/"
"#,
        )
        .unwrap();
        let by_name = |name: &str| deps.iter().find(|d| d.name == name).unwrap();
        assert_eq!(
            by_name("my-app").occurrence.source.as_deref(),
            Some("local")
        );
        assert!(by_name("my-app").occurrence.local_workspace);
        assert_eq!(by_name("private").occurrence.source.as_deref(), Some("git"));
        assert_eq!(by_name("serde").occurrence.source, None);
        let queried = crate::models::queryable_dependencies(&deps)
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(queried, vec!["serde", "sparse"]);
    }

    #[test]
    fn poetry_non_registry_sources_are_not_registry_queries() {
        let deps = parsed(
            "poetry.lock",
            r#"[[package]]
name = "requests"
version = "2.31.0"

[[package]]
name = "internal"
version = "1.0.0"
[package.source]
type = "legacy"
url = "https://pypi.internal.example/simple"
reference = "internal"

[[package]]
name = "forked"
version = "0.5.0"
[package.source]
type = "git"
url = "https://example.com/forked.git"
reference = "main"
resolved_reference = "0123abcd"

[[package]]
name = "sibling"
version = "0.1.0"
develop = true
[package.source]
type = "directory"
url = "../sibling"

[[package]]
name = "wheel"
version = "0.2.0"
[package.source]
type = "file"
url = "dist/wheel-0.2.0-py3-none-any.whl"

[[package]]
name = "archive"
version = "0.3.0"
[package.source]
type = "url"
url = "https://example.com/archive-0.3.0.tar.gz"

[metadata]
lock-version = "2.0"
"#,
        )
        .unwrap();
        let source = |name: &str| {
            deps.iter()
                .find(|d| d.name == name)
                .unwrap()
                .occurrence
                .source
                .clone()
        };
        assert_eq!(source("requests"), None);
        assert_eq!(source("internal"), None);
        assert_eq!(source("forked").as_deref(), Some("git"));
        assert_eq!(source("sibling").as_deref(), Some("local"));
        assert_eq!(source("wheel").as_deref(), Some("local"));
        assert_eq!(source("archive").as_deref(), Some("url"));
        let queried = crate::models::queryable_dependencies(&deps)
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(queried, vec!["requests", "internal"]);
    }

    #[test]
    fn npm_workspace_members_are_not_registry_queries() {
        let deps = parsed(
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{
              "":{"name":"root","workspaces":["packages/*"],"dependencies":{"@acme/ui":"*","left-pad":"1.3.0"}},
              "packages/ui":{"name":"@acme/ui","version":"1.0.0"},
              "node_modules/@acme/ui":{"resolved":"packages/ui","link":true},
              "node_modules/left-pad":{"version":"1.3.0"}}}"#,
        )
        .unwrap();
        let ui = deps.iter().find(|d| d.name == "@acme/ui").unwrap();
        assert!(ui.occurrence.local_workspace);
        assert_eq!(ui.version, "1.0.0");
        let queried = crate::models::queryable_dependencies(&deps)
            .map(|d| d.name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(queried, vec!["left-pad"]);
    }

    #[test]
    fn npm_v1_non_registry_packages_are_inventoried_with_their_source() {
        // npm 6 keeps the resolution of code that did not come from the
        // registry in `version` itself; a newer npm writing a v1-shaped file
        // keeps it in `resolved`. Neither is a registry release to ask about,
        // but both are installed code the inventory must still name.
        let deps = parsed(
            "package-lock.json",
            r#"{"lockfileVersion":1,"dependencies":{
                "left-pad":{"version":"git+https://github.com/stevemao/left-pad.git#2fca6157fcca165438e0f9495cf0e5a4e6f71349"},
                "locdep":{"version":"file:local"},
                "tarball":{"version":"https://example.com/tarball-2.0.0.tgz"},
                "forked":{"version":"1.0.0","resolved":"git+ssh://git@example/foo.git#0123456789abcdef"},
                "aliased":{"version":"npm:lodash@file:../lodash"},
                "sibling":{"resolved":"file:../sibling","link":true},
                "regular":{"version":"1.2.3","resolved":"https://registry.npmjs.org/regular/-/regular-1.2.3.tgz"}
            }}"#,
        )
        .expect("a v1 lockfile holding non-registry code is readable");
        let listed: Vec<(String, String, Option<String>, bool)> = deps
            .iter()
            .map(|d| {
                (
                    d.name.clone(),
                    d.version.clone(),
                    d.occurrence.source.clone(),
                    d.occurrence.local_workspace,
                )
            })
            .collect();
        assert_eq!(
            listed,
            [
                // The key is an alias; `npm:` names the package it stands for.
                (
                    "lodash".to_string(),
                    "file:../lodash".to_string(),
                    Some("local".to_string()),
                    true
                ),
                (
                    "forked".to_string(),
                    "1.0.0".to_string(),
                    Some("git".to_string()),
                    false
                ),
                (
                    "left-pad".to_string(),
                    "git+https://github.com/stevemao/left-pad.git#2fca6157fcca165438e0f9495cf0e5a4e6f71349"
                        .to_string(),
                    Some("git".to_string()),
                    false
                ),
                (
                    "locdep".to_string(),
                    "file:local".to_string(),
                    Some("local".to_string()),
                    true
                ),
                (
                    "regular".to_string(),
                    "1.2.3".to_string(),
                    None,
                    false
                ),
                // A link with no version of its own is recorded as the
                // v2/v3 inventory records it: an empty version, never a
                // guessed release.
                (
                    "sibling".to_string(),
                    String::new(),
                    Some("local".to_string()),
                    true
                ),
                (
                    "tarball".to_string(),
                    "https://example.com/tarball-2.0.0.tgz".to_string(),
                    Some("url".to_string()),
                    false
                ),
            ]
        );
        for dependency in &deps {
            assert_eq!(dependency.ecosystem, "npm");
            let Some(source) = dependency.occurrence.source.as_deref() else {
                assert_eq!(dependency.name, "regular");
                assert!(dependency.occurrence.warnings.is_empty());
                continue;
            };
            let warning = format!(
                "{} {} is from a {source} source",
                dependency.name, dependency.version
            );
            assert!(
                dependency
                    .occurrence
                    .warnings
                    .iter()
                    .any(|found| found.starts_with(&warning)
                        && found.ends_with(
                            "Registry advisory lookup is skipped; review its source code."
                        )
                        && super::is_inventory_warning(found)),
                "{:?}: {:?}",
                dependency.name,
                dependency.occurrence.warnings
            );
        }
        assert_eq!(queried(&deps), vec!["regular"]);
    }

    // ------------------------------------------------------- item 4: uv

    #[test]
    fn uv_lock_kind_maps_to_pypi() {
        assert_eq!(super::lockfile_kind("uv.lock"), "uv");
        assert_eq!(super::ecosystem_for_kind("uv"), "PyPI");
    }

    #[test]
    fn uv_lock_reads_registry_packages_and_marks_local_and_git_sources() {
        let deps = parsed(
            "uv.lock",
            r#"version = 1
revision = 2
requires-python = ">=3.12"

[[package]]
name = "anyio"
version = "4.3.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "idna" },
]
sdist = { url = "https://files.pythonhosted.org/anyio-4.3.0.tar.gz", hash = "sha256:abc", size = 1 }

[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "my-project"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "anyio" }]

[[package]]
name = "workspace-root"
source = { virtual = "." }

[[package]]
name = "member"
version = "0.2.0"
source = { directory = "packages/member" }

[[package]]
name = "vendored"
version = "0.3.0"
source = { path = "vendor/vendored-0.3.0-py3-none-any.whl" }

[[package]]
name = "forked"
version = "1.1.0"
source = { git = "https://example.com/forked.git?rev=main#0123abcd" }

[[package]]
name = "archive"
version = "2.0.0"
source = { url = "https://example.com/archive-2.0.0.tar.gz" }
"#,
        )
        .unwrap();
        assert!(deps.iter().all(|d| d.ecosystem == "PyPI"));
        assert!(
            deps.iter().all(|d| d.name != "workspace-root"),
            "a versionless virtual root has no identity to report"
        );
        let source = |name: &str| {
            deps.iter()
                .find(|d| d.name == name)
                .unwrap_or_else(|| panic!("{name} missing"))
                .occurrence
                .source
                .clone()
        };
        assert_eq!(source("anyio"), None);
        assert_eq!(source("my-project").as_deref(), Some("local"));
        assert_eq!(source("member").as_deref(), Some("local"));
        assert_eq!(source("vendored").as_deref(), Some("local"));
        assert_eq!(source("forked").as_deref(), Some("git"));
        assert_eq!(source("archive").as_deref(), Some("url"));
        let queried = crate::models::queryable_dependencies(&deps)
            .map(|d| (d.name.as_str(), d.version.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(queried, vec![("anyio", "4.3.0"), ("idna", "3.7")]);
    }

    #[test]
    fn uv_lock_empty_and_malformed_documents() {
        assert!(parsed(
            "uv.lock",
            "version = 1\nrequires-python = \">=3.12\"\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\nsource = { virtual = \".\" }\n"
        )
        .unwrap()
        .iter()
        .all(|d| !crate::models::is_queryable_dependency(d)));
        assert!(parsed("uv.lock", "version = 1\n").unwrap().is_empty());
        for content in [
            "",
            "name = \"not a uv lock\"\n",
            "version = 1\n[[package]\n",
            "version = 1\n[[package]]\nname = \"x\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            "version = 1\n[[package]]\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
            "version = 1\n[[package]]\nname = \"x\"\nversion = \"1.0\"\nsource = { mystery = \"?\" }\n",
            "version = 1\npackage = \"nope\"\n",
        ] {
            assert!(parsed("uv.lock", content).is_err(), "accepted: {content}");
        }
    }
}

#[cfg(test)]
mod content_tests {
    use super::{lockfile_kind, parse_lockfile_content, parse_lockfile_inventory, LOCKFILE_NAMES};

    #[test]
    fn every_supported_name_has_a_kind_and_a_parser() {
        for name in LOCKFILE_NAMES {
            assert_ne!(lockfile_kind(name), "unknown", "{name}");
            if let Err(error) = parse_lockfile_content(name, "") {
                assert_ne!(error, "unsupported lockfile", "{name}");
            }
        }
        assert_eq!(
            parse_lockfile_content("notes.txt", "").unwrap_err(),
            "unsupported lockfile"
        );
    }

    #[test]
    fn content_parsing_matches_the_file_entry_point() {
        let content = "[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n[[package]]\nname = \"private\"\nversion = \"0.3.0\"\nsource = \"git+https://example.com/private.git#0123\"\n";
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("Cargo.lock");
        std::fs::write(&path, content).unwrap();
        let lockfile = path.to_string_lossy().replace('\\', "/");

        let from_file = parse_lockfile_inventory(&path, "cargo").unwrap();
        let from_content = parse_lockfile_content("Cargo.lock", content).unwrap();

        assert_eq!(from_file.dependencies.len(), 2);
        assert_eq!(from_file.notes, from_content.notes);
        for (file, text) in from_file
            .dependencies
            .iter()
            .zip(&from_content.dependencies)
        {
            assert_eq!(file.lockfile, lockfile);
            assert_eq!(text.lockfile, "Cargo.lock");
            assert_eq!(
                (&file.ecosystem, &file.name, &file.version),
                (&text.ecosystem, &text.name, &text.version)
            );
            assert_eq!(file.occurrence.source, text.occurrence.source);
            assert_eq!(file.occurrence.warnings, text.occurrence.warnings);
        }
    }

    /// The content entry point cannot see a sibling `go.mod`, so it only
    /// validates a `go.sum`; the file entry point still refuses a lone one.
    #[test]
    fn a_lone_go_sum_is_refused_only_by_the_file_entry_point() {
        let sums = "example.com/fork v1.2.0 h1:new\n";
        assert!(parse_lockfile_content("go.sum", sums)
            .unwrap()
            .dependencies
            .is_empty());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("go.sum");
        std::fs::write(&path, sums).unwrap();
        assert!(parse_lockfile_inventory(&path, "go")
            .unwrap_err()
            .contains("supply the sibling go.mod"));
    }
}

/// Regression guard for `serde_json`'s `preserve_order` feature.
///
/// `yara-x` enables `preserve_order` for the whole workspace whenever the host's
/// `yara` feature is on, which turns `serde_json::Map` from a key-sorted map
/// into an insertion-ordered one. These fixtures list their JSON keys
/// deliberately out of order: parser output must follow key order in every
/// build, so a parser that iterates a `Map` directly fails here when the
/// feature is on (the workspace-wide test run), not silently in a release.
#[cfg(test)]
mod map_order_independence {
    use super::*;

    fn names(packages: &[super::LockedPackage]) -> Vec<&str> {
        packages
            .iter()
            .map(|package| package.name.as_str())
            .collect()
    }

    #[test]
    fn the_fixtures_really_are_out_of_key_order() {
        let value: serde_json::Value = serde_json::from_str(r#"{"b":1,"a":2}"#).unwrap();
        let keys: Vec<&String> = value.as_object().unwrap().keys().collect();
        // Sorted without `preserve_order`, file order with it: either way the
        // helper below must give the sorted order.
        assert!(keys == ["a", "b"] || keys == ["b", "a"]);
        let sorted: Vec<&String> = crate::sorted_entries(value.as_object().unwrap())
            .into_iter()
            .map(|(key, _)| key)
            .collect();
        assert_eq!(sorted, ["a", "b"]);
    }

    #[test]
    fn npm_v3_inventory_follows_key_order_not_file_order() {
        let out = parse_package_lock(
            r#"{"lockfileVersion":3,"packages":{
                "node_modules/zeta":{"version":"1.0.0"},
                "":{"name":"root","version":"1.0.0"},
                "node_modules/mid":{"version":"2.0.0"},
                "node_modules/alpha":{"version":"3.0.0"}}}"#,
        )
        .unwrap();
        assert_eq!(names(&out), ["alpha", "mid", "zeta"]);
    }

    #[test]
    fn npm_v1_inventory_follows_key_order_not_file_order() {
        let out = parse_package_lock(
            r#"{"lockfileVersion":1,"dependencies":{
                "zeta":{"version":"1.0.0","dependencies":{"yy":{"version":"1.0.0"},"bb":{"version":"1.0.0"}}},
                "alpha":{"version":"2.0.0"}}}"#,
        )
        .unwrap();
        assert_eq!(names(&out), ["alpha", "zeta", "bb", "yy"]);
    }

    #[test]
    fn nuget_inventory_follows_key_order_not_file_order() {
        let out = registry_packages(
            parse_packages_lock_json(
                r#"{"version":1,"dependencies":{
                "net8.0":{"Zed":{"type":"Direct","resolved":"1.0.0"},"Abe":{"type":"Direct","resolved":"2.0.0"}},
                "net6.0":{"Mid":{"type":"Direct","resolved":"3.0.0"}}}}"#,
            )
            .unwrap(),
        );
        assert_eq!(names(&out), ["Mid", "Abe", "Zed"]);
    }

    #[test]
    fn deno_npm_inventory_follows_key_order_not_file_order() {
        let (packages, _) =
            parse_deno_lock(r#"{"version":"4","npm":{"zeta@1.0.0":{},"alpha@2.0.0":{}}}"#).unwrap();
        let found: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(found, ["alpha", "zeta"]);
    }

    #[test]
    fn bun_inventory_follows_key_order_not_file_order() {
        let out = registry_packages(
            parse_bun_lock(
                r#"{"lockfileVersion":1,"packages":{"zeta":["zeta@1.0.0"],"alpha":["alpha@2.0.0"]}}"#,
            )
            .unwrap(),
        );
        assert_eq!(names(&out), ["alpha", "zeta"]);
    }
}
