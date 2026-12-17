//! SQLite-backed local OSV corpus.
//!
//! One row per (advisory, affected package) so a package lookup is a single
//! index seek. The full OSV record is stored zlib-compressed and parsed by the
//! shared OSV path at query time, which keeps a finding from the database and
//! a finding from the network identical in shape and evidence.
//!
//! Coverage is tracked separately from rows: `meta.ecosystems` lists the
//! ecosystems whose dumps were downloaded. A record from the npm dump that
//! also lists a PyPI package is indexed under both, but until the PyPI dump
//! has been downloaded PyPI queries must fail as uncovered, not answer from
//! partial data.
//!
//! An update stages each dump in a table private to the connection and moves
//! the staged rows into the corpus in one transaction, each dump replacing
//! every row its ecosystem held before. A staged row answers no query, so a
//! failed update leaves the corpus as it was, and an advisory or package a
//! dump no longer lists leaves with the rows it replaced. Each covered
//! ecosystem keeps its own build clock and the corpus reports the oldest, so
//! refreshing one dump cannot make the others look fresh.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::Path;

use rusqlite::{params, Connection};
use serde_json::Value;

pub const SCHEMA_VERSION: u64 = 1;
pub const SOURCE_URL: &str = "https://osv-vulnerabilities.storage.googleapis.com";

const MAX_DECOMPRESSED_RECORD: usize = 64 * 1024 * 1024;
const LOCK_POISONED: &str = "advisory database lock poisoned";

fn write_failed(error: rusqlite::Error) -> String {
    format!("advisory write failed: {error}")
}

/// The connection sits in a `Mutex` so a scan can hold `&AdvisoryDb` across
/// an await: `rusqlite::Connection` is `Send` but not `Sync`.
pub struct AdvisoryDb {
    conn: std::sync::Mutex<Connection>,
}

#[derive(Debug)]
pub struct StoredRecord {
    /// The advisory's id as its dump filed it. A distribution's dump writes
    /// one row per release under the same id.
    pub id: String,
    /// The package name exactly as the OSV record spells it (queries arrive
    /// normalized; evidence is presented under the upstream spelling).
    pub package: String,
    pub record: Value,
}

/// The rows one dump has staged, inside that dump's own transaction.
pub(crate) struct StagedDump<'a> {
    connection: &'a Connection,
    dump: &'a str,
    records: usize,
}

impl StagedDump<'_> {
    /// Stage one parsed record's rows.
    pub(crate) fn push(
        &mut self,
        id: &str,
        modified: Option<&str>,
        record: &Value,
        packages: &[(String, String)],
    ) -> Result<(), String> {
        insert_rows(
            self.connection,
            Some(self.dump),
            id,
            modified,
            &compress(record)?,
            packages,
        )?;
        self.records += 1;
        Ok(())
    }
}

fn compress(record: &Value) -> Result<Vec<u8>, String> {
    let raw = oxaudit_parsers::stable_json::to_vec(record).map_err(|error| error.to_string())?;
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
    encoder
        .write_all(&raw)
        .and_then(|_| encoder.finish())
        .map_err(|error| format!("advisory record compression failed: {error}"))
}

fn decompress(bytes: &[u8]) -> Result<Value, String> {
    let mut raw = Vec::new();
    flate2::read::ZlibDecoder::new(bytes)
        .take(MAX_DECOMPRESSED_RECORD as u64)
        .read_to_end(&mut raw)
        .map_err(|error| format!("advisory record decompression failed: {error}"))?;
    serde_json::from_slice(&raw).map_err(|error| format!("advisory record is not JSON: {error}"))
}

impl AdvisoryDb {
    /// Open (creating if absent) an advisory database. The parent directory
    /// is the caller's responsibility; it must be private to the user.
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path)
            .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, String> {
        let conn = Connection::open_in_memory()
            .map_err(|error| format!("cannot open an in-memory advisory database: {error}"))?;
        Self::init(conn)
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, String> {
        self.conn.lock().map_err(|_| LOCK_POISONED.to_string())
    }

    fn init(conn: Connection) -> Result<Self, String> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS advisories (
                 id TEXT NOT NULL,
                 ecosystem TEXT NOT NULL,
                 package TEXT NOT NULL,
                 modified TEXT,
                 record BLOB NOT NULL,
                 PRIMARY KEY (id, ecosystem, package)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS advisories_by_package
                 ON advisories(ecosystem, package);
             CREATE TEMP TABLE IF NOT EXISTS ingest_staging (
                 dump TEXT NOT NULL,
                 id TEXT NOT NULL,
                 ecosystem TEXT NOT NULL,
                 package TEXT NOT NULL,
                 modified TEXT,
                 record BLOB NOT NULL,
                 PRIMARY KEY (dump, id, ecosystem, package)
             ) WITHOUT ROWID;",
        )
        .map_err(|error| format!("advisory database schema failed: {error}"))?;
        let db = Self {
            conn: std::sync::Mutex::new(conn),
        };
        let version = db.meta_u64("schemaVersion").unwrap_or(0);
        match version {
            0 => db.set_meta("schemaVersion", &SCHEMA_VERSION.to_string())?,
            v if v == SCHEMA_VERSION => {}
            other => {
                return Err(format!(
                    "advisory database schema version {other} is newer than this build understands ({SCHEMA_VERSION}); update oxAudit"
                ))
            }
        }
        Ok(db)
    }

    fn meta_u64(&self, key: &str) -> Option<u64> {
        self.meta_string(key).and_then(|value| value.parse().ok())
    }

    fn meta_string(&self, key: &str) -> Option<String> {
        let conn = self.lock().ok()?;
        meta_string(&conn, key)
    }

    fn set_meta(&self, key: &str, value: &str) -> Result<(), String> {
        let conn = self.lock()?;
        set_meta(&conn, key, value)
    }

    /// The ecosystems whose dumps this database ingested — the coverage
    /// boundary for local queries.
    pub fn ecosystems(&self) -> Result<Vec<String>, String> {
        let conn = self.lock()?;
        covered_ecosystems(&conn)
    }

    pub fn source_url(&self) -> Result<String, String> {
        Ok(self
            .meta_string("source")
            .unwrap_or_else(|| SOURCE_URL.to_string()))
    }

    /// When the oldest covered ecosystem's dump was taken: the corpus is no
    /// fresher than that, whatever a partial update has stamped since.
    pub fn built_at_ms(&self) -> Option<u64> {
        let conn = self.lock().ok()?;
        ecosystem_build_clocks(&conn).ok()?.values().copied().min()
    }

    pub fn updated_at_ms(&self) -> Option<u64> {
        self.meta_u64("updatedAtMs")
    }

    pub fn counts(&self) -> Result<(usize, usize), String> {
        let conn = self.lock()?;
        let advisories: i64 = conn
            .query_row("SELECT COUNT(DISTINCT id) FROM advisories", [], |row| {
                row.get(0)
            })
            .map_err(|error| format!("advisory count failed: {error}"))?;
        let packages: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT ecosystem || char(0) || package) FROM advisories",
                [],
                |row| row.get(0),
            )
            .map_err(|error| format!("package count failed: {error}"))?;
        Ok((advisories as usize, packages as usize))
    }

    /// Write one parsed record's rows straight into the corpus. For fixtures
    /// only: these rows answer queries at once, covered or not, where an
    /// update goes through [`Self::stage_dump`] and [`Self::promote`].
    #[cfg(test)]
    pub(crate) fn insert_record(
        &self,
        id: &str,
        modified: Option<&str>,
        record: &Value,
        packages: &[(String, String)],
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(write_failed)?;
        insert_rows(&tx, None, id, modified, &compress(record)?, packages)?;
        tx.commit().map_err(write_failed)
    }

    /// Stage the records `ingest` reads from one dump, replacing whatever an
    /// earlier attempt of this connection left staged for it. Staged rows
    /// answer no query until [`Self::promote`] moves them into the corpus,
    /// and a failed `ingest` stages nothing. Returns the records staged.
    pub(crate) fn stage_dump(
        &mut self,
        dump: &str,
        ingest: impl FnOnce(&mut StagedDump<'_>) -> Result<(), String>,
    ) -> Result<usize, String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(write_failed)?;
        tx.execute("DELETE FROM ingest_staging WHERE dump = ?1", [dump])
            .map_err(write_failed)?;
        let mut staged = StagedDump {
            connection: &tx,
            dump,
            records: 0,
        };
        ingest(&mut staged)?;
        let records = staged.records;
        tx.commit().map_err(write_failed)?;
        Ok(records)
    }

    /// Move the staged rows of `dumps` into the corpus, each dump replacing
    /// every row its ecosystem held, and advance coverage and the clocks
    /// with them. One transaction: the only point at which an update changes
    /// anything a query can see.
    pub(crate) fn promote(
        &mut self,
        dumps: &[String],
        built_at_ms: u64,
        updated_at_ms: u64,
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(write_failed)?;
        {
            // A distribution's dump writes one ecosystem per release
            // (`Debian:12`): those rows leave with the bare name's, and
            // `Debian:` ..< `Debian;` is every `Debian:*` in byte order.
            let own = "(ecosystem = ?1 OR (ecosystem >= ?2 AND ecosystem < ?3))";
            let mut clear = tx
                .prepare(&format!("DELETE FROM advisories WHERE {own}"))
                .map_err(write_failed)?;
            // A record lists packages of other ecosystems too (a GHSA that
            // affects an npm package and a PyPI one is in both dumps), so a
            // dump writes rows outside what it clears. Those rows go in after
            // every clear and before the rows of each ecosystem's own dump:
            // the result then does not depend on the order of `dumps`, and
            // an ecosystem's own dump has the last word on what it lists.
            let mut move_others = tx
                .prepare(&format!(
                    "INSERT OR REPLACE INTO advisories (id, ecosystem, package, modified, record)
                     SELECT id, ecosystem, package, modified, record
                     FROM ingest_staging WHERE dump = ?1 AND NOT {own}"
                ))
                .map_err(write_failed)?;
            let mut move_own = tx
                .prepare(&format!(
                    "INSERT OR REPLACE INTO advisories (id, ecosystem, package, modified, record)
                     SELECT id, ecosystem, package, modified, record
                     FROM ingest_staging WHERE dump = ?1 AND {own}"
                ))
                .map_err(write_failed)?;
            for dump in dumps {
                clear
                    .execute(params![
                        dump.as_str(),
                        format!("{dump}:"),
                        format!("{dump};")
                    ])
                    .map_err(write_failed)?;
            }
            for dump in dumps {
                move_others
                    .execute(params![
                        dump.as_str(),
                        format!("{dump}:"),
                        format!("{dump};")
                    ])
                    .map_err(write_failed)?;
            }
            for dump in dumps {
                move_own
                    .execute(params![
                        dump.as_str(),
                        format!("{dump}:"),
                        format!("{dump};")
                    ])
                    .map_err(write_failed)?;
            }
        }
        record_update(&tx, dumps, built_at_ms, updated_at_ms)?;
        tx.execute("DELETE FROM ingest_staging", [])
            .map_err(write_failed)?;
        tx.commit().map_err(write_failed)
    }

    /// Advance coverage and the clocks for fixtures whose rows went in
    /// through [`Self::insert_record`].
    #[cfg(test)]
    pub(crate) fn finish_update(
        &self,
        ecosystems: &[String],
        built_at_ms: u64,
        updated_at_ms: u64,
    ) -> Result<(), String> {
        let mut conn = self.lock()?;
        let tx = conn.transaction().map_err(write_failed)?;
        record_update(&tx, ecosystems, built_at_ms, updated_at_ms)?;
        tx.commit().map_err(write_failed)
    }

    /// Every row that mentions `package` under `ecosystem`, ordered by
    /// advisory and then by release. `package` is normalized per ecosystem
    /// rules before the lookup. A bare distribution name (`Debian`) also
    /// reads its release-qualified ecosystems (`Debian:12`); an empty or
    /// qualified name reads only itself; see
    /// [`super::versioning::ecosystem_within`]. An advisory with rows under
    /// several releases comes back as several rows, and they can differ: an
    /// older dump's copy can sit beside a newer one's, so no single row
    /// stands for the advisory. Which rows affect a version, and reporting
    /// the advisory once, are the caller's decision.
    pub fn records_for(&self, ecosystem: &str, package: &str) -> Result<Vec<StoredRecord>, String> {
        let normalized = super::versioning::normalize_package(ecosystem, package);
        // `Debian:` ..< `Debian;` is every `Debian:*` in byte order (`;` follows
        // `:`), which the (ecosystem, package) index can range-scan. A
        // qualified name gets an empty range.
        let (release_low, release_high) = if ecosystem.is_empty() || ecosystem.contains(':') {
            (String::new(), String::new())
        } else {
            (format!("{ecosystem}:"), format!("{ecosystem};"))
        };
        let conn = self.lock()?;
        let case_insensitive = matches!(ecosystem, "npm" | "NuGet" | "Packagist" | "Composer");
        let sql = if case_insensitive {
            "SELECT id, package, record FROM advisories
             WHERE (package = ?2 OR lower(package) = ?2)
               AND (ecosystem = ?1 OR (ecosystem >= ?3 AND ecosystem < ?4))
             ORDER BY id, ecosystem"
        } else {
            "SELECT id, package, record FROM advisories
             WHERE package = ?2
               AND (ecosystem = ?1 OR (ecosystem >= ?3 AND ecosystem < ?4))
             ORDER BY id, ecosystem"
        };
        let mut statement = conn
            .prepare(sql)
            .map_err(|error| format!("advisory lookup failed: {error}"))?;
        let rows = statement
            .query_map(
                params![ecosystem, normalized, release_low, release_high],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .map_err(|error| format!("advisory lookup failed: {error}"))?;
        let mut out = Vec::new();
        for row in rows {
            let (id, stored_name, blob) =
                row.map_err(|error| format!("advisory lookup failed: {error}"))?;
            out.push(StoredRecord {
                id,
                package: stored_name,
                record: decompress(&blob)?,
            });
        }
        Ok(out)
    }
}

fn meta_string(connection: &Connection, key: &str) -> Option<String> {
    connection
        .query_row(
            "SELECT value FROM meta WHERE key = ?1",
            params![key],
            |row| row.get::<_, String>(0),
        )
        .ok()
}

fn set_meta(connection: &Connection, key: &str, value: &str) -> Result<(), String> {
    connection
        .execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )
        .map_err(|error| format!("advisory database metadata write failed: {error}"))?;
    Ok(())
}

fn covered_ecosystems(connection: &Connection) -> Result<Vec<String>, String> {
    let Some(raw) = meta_string(connection, "ecosystems") else {
        return Ok(Vec::new());
    };
    serde_json::from_str(&raw).map_err(|error| format!("ecosystem metadata is invalid: {error}"))
}

/// When each covered ecosystem's dump was ingested. A database written before
/// ecosystems kept their own clocks has one for all of them.
fn ecosystem_build_clocks(connection: &Connection) -> Result<BTreeMap<String, u64>, String> {
    if let Some(raw) = meta_string(connection, "builtAtByEcosystem") {
        return serde_json::from_str(&raw)
            .map_err(|error| format!("ecosystem build clocks are invalid: {error}"));
    }
    let legacy = meta_string(connection, "builtAtMs").and_then(|value| value.parse().ok());
    Ok(covered_ecosystems(connection)?
        .into_iter()
        .map(|ecosystem| (ecosystem, legacy.unwrap_or(0)))
        .collect())
}

/// Stamp coverage and the clocks for `ecosystems` inside `connection`'s
/// transaction: merge them into the coverage list and give each the time its
/// dump was taken. Ecosystems not listed keep theirs.
fn record_update(
    connection: &Connection,
    ecosystems: &[String],
    built_at_ms: u64,
    updated_at_ms: u64,
) -> Result<(), String> {
    let mut covered = covered_ecosystems(connection)?;
    let mut clocks = ecosystem_build_clocks(connection)?;
    for ecosystem in ecosystems {
        if !covered.contains(ecosystem) {
            covered.push(ecosystem.clone());
        }
        clocks.insert(ecosystem.clone(), built_at_ms);
    }
    covered.sort();
    // One clock for the whole corpus, for readers that predate per-ecosystem ones.
    let oldest = clocks.values().copied().min().unwrap_or(built_at_ms);
    set_meta(connection, "ecosystems", &stable_json(&covered)?)?;
    set_meta(connection, "source", SOURCE_URL)?;
    set_meta(connection, "builtAtByEcosystem", &stable_json(&clocks)?)?;
    set_meta(connection, "builtAtMs", &oldest.to_string())?;
    set_meta(connection, "updatedAtMs", &updated_at_ms.to_string())
}

fn stable_json<T: serde::Serialize>(value: &T) -> Result<String, String> {
    oxaudit_parsers::stable_json::to_string(value).map_err(|error| error.to_string())
}

/// Write one record's rows into the corpus, or into the staging table under
/// `dump` when there is one.
fn insert_rows(
    connection: &Connection,
    dump: Option<&str>,
    id: &str,
    modified: Option<&str>,
    compressed: &[u8],
    packages: &[(String, String)],
) -> Result<(), String> {
    let mut statement = connection
        .prepare(if dump.is_some() {
            "INSERT OR REPLACE INTO ingest_staging (dump, id, ecosystem, package, modified, record)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)"
        } else {
            "INSERT OR REPLACE INTO advisories (id, ecosystem, package, modified, record)
             VALUES (?1, ?2, ?3, ?4, ?5)"
        })
        .map_err(write_failed)?;
    for (ecosystem, package) in packages {
        let normalized = super::versioning::normalize_package(ecosystem, package);
        let written = match dump {
            Some(dump) => statement.execute(params![
                dump, id, ecosystem, normalized, modified, compressed
            ]),
            None => statement.execute(params![id, ecosystem, normalized, modified, compressed]),
        };
        written.map_err(write_failed)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_record(id: &str, ecosystem: &str, package: &str) -> (Value, Vec<(String, String)>) {
        let record = serde_json::json!({
            "id": id,
            "summary": "test advisory",
            "affected": [{
                "package": { "ecosystem": ecosystem, "name": package },
                "ranges": [{ "type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}] }]
            }]
        });
        let packages = vec![(ecosystem.to_string(), package.to_string())];
        (record, packages)
    }

    fn staged_rows(db: &AdvisoryDb) -> i64 {
        db.conn
            .lock()
            .unwrap()
            .query_row("SELECT COUNT(*) FROM ingest_staging", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn round_trips_records_and_normalizes_lookups() {
        let db = AdvisoryDb::open_in_memory().unwrap();
        let (record, packages) = fixture_record("GHSA-1", "PyPI", "django");
        db.insert_record("GHSA-1", Some("2024-01-01T00:00:00Z"), &record, &packages)
            .unwrap();

        let rows = db.records_for("PyPI", "Django").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].package, "django");
        assert_eq!(rows[0].record["id"], "GHSA-1");
        assert_eq!(
            rows[0].record["affected"][0]["ranges"][0]["events"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        assert!(db.records_for("PyPI", "flask").unwrap().is_empty());
        assert!(db.records_for("npm", "django").unwrap().is_empty());
    }

    #[test]
    fn a_bare_distribution_lookup_reads_every_release_row_of_an_advisory() {
        let db = AdvisoryDb::open_in_memory().unwrap();
        let record = serde_json::json!({
            "id": "DEBIAN-CVE-1",
            "affected": [
                { "package": { "ecosystem": "Debian:11", "name": "openssl" } },
                { "package": { "ecosystem": "Debian:12", "name": "openssl" } }
            ]
        });
        let packages = vec![
            ("Debian:11".to_string(), "openssl".to_string()),
            ("Debian:12".to_string(), "openssl".to_string()),
        ];
        db.insert_record("DEBIAN-CVE-1", None, &record, &packages)
            .unwrap();
        // One release's row carries a different copy of the advisory than
        // the other's, as rows written by different dumps can.
        let (restated, restated_packages) = fixture_record("DEBIAN-CVE-1", "Debian:12", "openssl");
        db.insert_record("DEBIAN-CVE-1", None, &restated, &restated_packages)
            .unwrap();
        let (other, other_packages) = fixture_record("DebianLike-1", "Debianish", "openssl");
        db.insert_record("DebianLike-1", None, &other, &other_packages)
            .unwrap();

        let bare = db.records_for("Debian", "openssl").unwrap();
        assert_eq!(
            bare.iter().map(|row| row.id.as_str()).collect::<Vec<_>>(),
            vec!["DEBIAN-CVE-1", "DEBIAN-CVE-1"],
            "one row per release, in release order, none shadowed"
        );
        assert_eq!(
            bare[0].record["affected"][0]["package"]["ecosystem"],
            "Debian:11"
        );
        assert_eq!(
            bare[1].record["affected"][0]["package"]["ecosystem"],
            "Debian:12"
        );
        assert_eq!(db.records_for("Debian:12", "openssl").unwrap().len(), 1);
        assert!(db.records_for("Debian:10", "openssl").unwrap().is_empty());
    }

    #[test]
    fn coverage_starts_empty_and_merges_across_updates() {
        let db = AdvisoryDb::open_in_memory().unwrap();
        assert!(db.ecosystems().unwrap().is_empty());
        assert_eq!(db.built_at_ms(), None);

        db.finish_update(&["npm".into()], 100, 100).unwrap();
        assert_eq!(db.ecosystems().unwrap(), vec!["npm"]);
        assert_eq!(db.built_at_ms(), Some(100));

        db.finish_update(&["PyPI".into(), "npm".into()], 200, 200)
            .unwrap();
        assert_eq!(db.ecosystems().unwrap(), vec!["PyPI", "npm"]);
        assert_eq!(db.built_at_ms(), Some(200));
        assert_eq!(db.updated_at_ms(), Some(200));
    }

    #[test]
    fn refreshing_one_ecosystem_leaves_the_other_clocks_alone() {
        let db = AdvisoryDb::open_in_memory().unwrap();
        db.finish_update(&["npm".into()], 100, 100).unwrap();
        db.finish_update(&["PyPI".into()], 200, 200).unwrap();

        // npm is downloaded again; PyPI's dump is as old as it was.
        db.finish_update(&["npm".into()], 300, 300).unwrap();
        assert_eq!(
            db.built_at_ms(),
            Some(200),
            "the corpus is as old as its oldest dump"
        );
        assert_eq!(db.updated_at_ms(), Some(300));

        db.finish_update(&["PyPI".into()], 400, 400).unwrap();
        assert_eq!(db.built_at_ms(), Some(300));
    }

    #[test]
    fn a_database_from_before_per_ecosystem_clocks_reads_its_one_clock_for_all() {
        let db = AdvisoryDb::open_in_memory().unwrap();
        db.set_meta("ecosystems", r#"["npm","PyPI"]"#).unwrap();
        db.set_meta("builtAtMs", "500").unwrap();
        assert_eq!(db.built_at_ms(), Some(500));

        // The next update carries the ecosystem it did not touch over.
        db.finish_update(&["npm".into()], 900, 900).unwrap();
        assert_eq!(db.built_at_ms(), Some(500));
        db.finish_update(&["PyPI".into()], 1000, 1000).unwrap();
        assert_eq!(db.built_at_ms(), Some(900));
    }

    #[test]
    fn counts_are_distinct_over_advisories_and_packages() {
        let db = AdvisoryDb::open_in_memory().unwrap();
        let (record, packages) = fixture_record("GHSA-1", "npm", "lodash");
        db.insert_record("GHSA-1", None, &record, &packages)
            .unwrap();
        let (record, packages) = fixture_record("GHSA-2", "npm", "lodash");
        db.insert_record("GHSA-2", None, &record, &packages)
            .unwrap();
        let (record, packages) = fixture_record("GHSA-2", "PyPI", "lodash");
        db.insert_record("GHSA-2", None, &record, &packages)
            .unwrap();

        let (advisories, packages) = db.counts().unwrap();
        assert_eq!(advisories, 2);
        assert_eq!(packages, 2);
    }

    #[test]
    fn a_promoted_dump_replaces_its_ecosystems_rows_and_leaves_the_others() {
        let mut db = AdvisoryDb::open_in_memory().unwrap();
        let (record, packages) = fixture_record("GHSA-old", "npm", "lodash");
        db.insert_record("GHSA-old", None, &record, &packages)
            .unwrap();
        let (record, packages) = fixture_record("GHSA-pypi", "PyPI", "django");
        db.insert_record("GHSA-pypi", None, &record, &packages)
            .unwrap();
        db.finish_update(&["npm".into(), "PyPI".into()], 1, 1)
            .unwrap();

        let (record, packages) = fixture_record("GHSA-new", "npm", "chalk");
        let staged = db
            .stage_dump("npm", |dump| {
                dump.push("GHSA-new", None, &record, &packages)
            })
            .unwrap();
        assert_eq!(staged, 1);
        // Until the update is promoted the staged rows answer nothing.
        assert_eq!(db.records_for("npm", "chalk").unwrap().len(), 0);
        assert_eq!(db.records_for("npm", "lodash").unwrap().len(), 1);

        db.promote(&["npm".to_string()], 2, 2).unwrap();
        assert!(
            db.records_for("npm", "lodash").unwrap().is_empty(),
            "an advisory the new dump no longer lists must go with the old rows"
        );
        assert_eq!(db.records_for("npm", "chalk").unwrap().len(), 1);
        assert_eq!(db.records_for("PyPI", "django").unwrap().len(), 1);
        assert_eq!(db.built_at_ms(), Some(1), "PyPI's clock is untouched");
        assert_eq!(db.counts().unwrap(), (2, 2));
        // Nothing stays staged for a later update to promote by mistake.
        assert_eq!(staged_rows(&db), 0);
    }

    #[test]
    fn a_promoted_dump_takes_its_release_qualified_rows_too() {
        let mut db = AdvisoryDb::open_in_memory().unwrap();
        // A distribution's dump writes one ecosystem per release.
        let (record, packages) = fixture_record("DLA-old", "Debian:11", "curl");
        db.insert_record("DLA-old", None, &record, &packages)
            .unwrap();
        let (record, packages) = fixture_record("DLA-old", "Debian:12", "curl");
        db.insert_record("DLA-old", None, &record, &packages)
            .unwrap();
        db.finish_update(&["Debian".into()], 1, 1).unwrap();
        // One row per release the dump filed the advisory under.
        assert_eq!(db.records_for("Debian", "curl").unwrap().len(), 2);

        // The next Debian dump lists Debian 12 only, and another advisory.
        let (record, packages) = fixture_record("DLA-new", "Debian:12", "curl");
        db.stage_dump("Debian", |dump| {
            dump.push("DLA-new", None, &record, &packages)
        })
        .unwrap();
        db.promote(&["Debian".to_string()], 2, 2).unwrap();

        let rows = db.records_for("Debian", "curl").unwrap();
        assert_eq!(
            rows.len(),
            1,
            "the withdrawn advisory leaves with the rows it replaced"
        );
        assert_eq!(rows[0].record["id"], "DLA-new");
        assert!(
            db.records_for("Debian:11", "curl").unwrap().is_empty(),
            "a release the dump no longer lists is emptied"
        );
        assert_eq!(db.counts().unwrap(), (1, 1));
    }

    #[test]
    fn an_ecosystems_own_dump_has_the_last_word_whatever_the_update_order() {
        for order in [["npm", "PyPI"], ["PyPI", "npm"]] {
            let mut db = AdvisoryDb::open_in_memory().unwrap();
            let (from_npm, _) = fixture_record("GHSA-both", "npm", "left-pad");
            let mut from_npm = from_npm;
            from_npm["summary"] = "as the npm dump has it".into();
            let npm_packages = vec![
                ("npm".to_string(), "left-pad".to_string()),
                ("PyPI".to_string(), "left-pad".to_string()),
            ];
            let (from_pypi, _) = fixture_record("GHSA-both", "PyPI", "left-pad");
            let mut from_pypi = from_pypi;
            from_pypi["summary"] = "as the PyPI dump has it".into();
            let pypi_packages = vec![("PyPI".to_string(), "left-pad".to_string())];
            db.stage_dump("npm", |dump| {
                dump.push("GHSA-both", None, &from_npm, &npm_packages)
            })
            .unwrap();
            db.stage_dump("PyPI", |dump| {
                dump.push("GHSA-both", None, &from_pypi, &pypi_packages)
            })
            .unwrap();

            let dumps: Vec<String> = order.iter().map(|dump| dump.to_string()).collect();
            db.promote(&dumps, 1, 1).unwrap();

            assert_eq!(
                db.records_for("npm", "left-pad").unwrap()[0].record["summary"],
                "as the npm dump has it",
                "{order:?}"
            );
            assert_eq!(
                db.records_for("PyPI", "left-pad").unwrap()[0].record["summary"],
                "as the PyPI dump has it",
                "{order:?}"
            );
        }
    }

    #[test]
    fn a_record_another_dump_still_lists_returns_with_that_dump() {
        // The dump promoted most recently is the freshest statement of what
        // a record still affects. A PyPI package the npm dump still lists
        // comes back with that dump even after a PyPI dump left it out: the
        // next PyPI dump replaces every PyPI row again, and reporting a
        // record a covered dump carries beats answering nothing with a stale
        // omission.
        let mut db = AdvisoryDb::open_in_memory().unwrap();
        let (record, _) = fixture_record("GHSA-shared", "npm", "left-pad");
        let packages = vec![
            ("npm".to_string(), "left-pad".to_string()),
            ("PyPI".to_string(), "left-pad".to_string()),
        ];
        db.stage_dump("npm", |dump| {
            dump.push("GHSA-shared", None, &record, &packages)
        })
        .unwrap();
        db.promote(&["npm".to_string()], 1, 1).unwrap();
        assert_eq!(db.records_for("PyPI", "left-pad").unwrap().len(), 1);

        // A PyPI dump that no longer lists it: every PyPI row goes.
        db.promote(&["PyPI".to_string()], 2, 2).unwrap();
        assert!(db.records_for("PyPI", "left-pad").unwrap().is_empty());

        db.stage_dump("npm", |dump| {
            dump.push("GHSA-shared", None, &record, &packages)
        })
        .unwrap();
        db.promote(&["npm".to_string()], 3, 3).unwrap();
        let rows = db.records_for("PyPI", "left-pad").unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].record["id"], "GHSA-shared");
        assert_eq!(db.records_for("npm", "left-pad").unwrap().len(), 1);
    }

    #[test]
    fn a_failed_dump_stages_nothing_and_leaves_the_corpus_as_it_was() {
        let mut db = AdvisoryDb::open_in_memory().unwrap();
        let (record, packages) = fixture_record("GHSA-kept", "npm", "lodash");
        db.insert_record("GHSA-kept", None, &record, &packages)
            .unwrap();
        db.finish_update(&["npm".into()], 1, 1).unwrap();

        let (record, packages) = fixture_record("GHSA-half", "npm", "chalk");
        let error = db
            .stage_dump("npm", |dump| {
                dump.push("GHSA-half", None, &record, &packages)?;
                Err("dump member \"broken.json\" is not JSON".to_string())
            })
            .unwrap_err();
        assert!(error.contains("broken.json"), "{error}");
        assert_eq!(staged_rows(&db), 0, "a failed dump stages nothing");
        assert_eq!(db.records_for("npm", "chalk").unwrap().len(), 0);
        assert_eq!(db.records_for("npm", "lodash").unwrap().len(), 1);
    }

    #[test]
    fn a_newer_schema_version_is_refused_with_a_hint() {
        let db = AdvisoryDb::open_in_memory().unwrap();
        db.set_meta("schemaVersion", "99").unwrap();
        let error = match AdvisoryDb::init(db.conn.into_inner().expect("lock")) {
            Err(error) => error,
            Ok(_) => panic!("a newer database must not be silently downgraded"),
        };
        assert!(error.contains("update oxAudit"), "{error}");
    }
}
