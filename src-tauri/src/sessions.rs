//! Session persistence: JSONL transcript per session + a `sessions.json`
//! index. Modeled on y-agent's `transcript.rs` (append-only, corrupt lines
//! skipped on read) with a lightweight metadata index instead of SQLite.

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

use tauri::Manager;

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub id: String,
    pub title: String,
    pub auto_title: bool,
    pub created_at: String,
    pub updated_at: String,
    pub message_count: usize,
    pub project_path: Option<String>,
    /// Where the indexed messages end, in bytes. An append cuts the transcript
    /// back to it first, so a line a failed append could not take back, or a
    /// crash left half-written, cannot take the next message with it. `None`
    /// in an index written before the length was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transcript_len: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct StoredToolRecord {
    pub tool_call_id: String,
    pub name: String,
    pub arguments: String,
    pub status: String,
    pub duration_ms: Option<u64>,
    pub result_preview: Option<String>,
}

/// Record of a compaction seam: the turn this message answers was generated
/// from a summary of `summarized_messages` earlier turns, reproduced verbatim
/// so the divider can be reconstructed after a reload.
#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct CompactionMarker {
    pub summarized_messages: u32,
    pub summary: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct StoredMessage {
    pub id: String,
    pub role: String,
    pub content: String,
    #[serde(default)]
    pub tools: Vec<StoredToolRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Present when the conversation was compacted for the turn this message
    /// answers; the UI renders it as a seam divider, and it is never replayed
    /// into the prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<CompactionMarker>,
    pub at: String,
}

pub struct SessionStore {
    pub dir: PathBuf,
}

// Session commands construct lightweight stores on demand. A process-wide
// guard therefore protects every read-modify-write sequence, regardless of
// which command instance initiated it.
static SESSION_IO_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
thread_local! {
    /// One-shot fault for the index save, as a full disk would cause.
    static FAIL_NEXT_INDEX_SAVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// One-shot fault for the transcript sync, as a failing disk would cause.
    static FAIL_NEXT_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// One-shot fault for cutting the transcript back, as a failing disk would.
    static FAIL_NEXT_TAKE_BACK: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Hand an appended line to the disk. The index may only claim a message
/// once it survives a crash, which a line in the page cache does not.
fn sync_appended(file: &fs::File) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_NEXT_SYNC.with(|flag| flag.replace(false)) {
        return Err(std::io::Error::other("injected fault"));
    }
    file.sync_data()
}

/// Take back a line the index does not hold, and make that durable before
/// anything is written after it: a crash in between must not bring it back.
fn take_back(file: &fs::File, written_from: u64) -> std::io::Result<()> {
    #[cfg(test)]
    if FAIL_NEXT_TAKE_BACK.with(|flag| flag.replace(false)) {
        return Err(std::io::Error::other("injected fault"));
    }
    file.set_len(written_from)?;
    file.sync_data()
}

fn lock_session_io() -> Result<MutexGuard<'static, ()>, String> {
    SESSION_IO_LOCK
        .lock()
        .map_err(|_| "session storage lock is unavailable".to_string())
}

/// Core deletion ordering: unlink the transcript before committing the index
/// removal. A missing transcript counts as already removed, so the same
/// ordering makes a failed index save retryable and a failed unlink leaves the
/// session fully intact.
fn delete_transcript_then_index(
    remove_transcript: impl FnOnce() -> std::io::Result<()>,
    commit_index_removal: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    match remove_transcript() {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(format!("cannot delete transcript: {error}")),
    }
    commit_index_removal()
}

impl SessionStore {
    pub fn new(app: &tauri::AppHandle) -> Result<Self, String> {
        let dir = app
            .path()
            .app_config_dir()
            .map_err(|e| format!("cannot resolve config dir: {e}"))?
            .join("sessions");
        Self::open_in_dir(dir)
    }

    /// The headless server keeps sessions beside its own config directory.
    pub fn open_in_dir(dir: std::path::PathBuf) -> Result<Self, String> {
        crate::private_storage::ensure_private_dir(&dir)?;
        Ok(Self { dir })
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("sessions.json")
    }

    fn parse_session_id(id: &str) -> Result<uuid::Uuid, String> {
        uuid::Uuid::parse_str(id).map_err(|_| "invalid session id".to_string())
    }

    fn transcript_path(&self, id: &uuid::Uuid) -> PathBuf {
        self.dir.join(format!("{id}.jsonl"))
    }

    fn indexed_position(index: &[SessionInfo], id: &uuid::Uuid) -> Result<usize, String> {
        let trusted = id.to_string();
        index
            .iter()
            .position(|session| session.id == trusted)
            .ok_or_else(|| "session not found".to_string())
    }

    /// A transcript read whole. A missing transcript for an indexed session is
    /// corruption, not an empty conversation: fail loudly so the UI cannot
    /// present it as a fresh chat while the index still reports
    /// message_count > 0.
    fn read_transcript(&self, id: &uuid::Uuid) -> Result<String, String> {
        crate::private_storage::read_to_string(&self.transcript_path(id))
            .map_err(|error| format!("cannot read transcript: {error}"))
    }

    /// The well-formed lines of a transcript; a corrupt line is skipped.
    fn parse_messages(content: &str) -> Vec<StoredMessage> {
        content
            .lines()
            .filter_map(|line| serde_json::from_str::<StoredMessage>(line).ok())
            .collect()
    }

    fn read_messages(&self, id: &uuid::Uuid) -> Result<Vec<StoredMessage>, String> {
        Ok(Self::parse_messages(&self.read_transcript(id)?))
    }

    fn load_index(&self) -> Result<Vec<SessionInfo>, String> {
        match crate::private_storage::read_to_string(&self.index_path()) {
            Ok(content) => serde_json::from_str(&content).map_err(|e| e.to_string()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(format!("cannot read session index: {error}")),
        }
    }

    fn save_index(&self, index: &[SessionInfo]) -> Result<(), String> {
        #[cfg(test)]
        if FAIL_NEXT_INDEX_SAVE.with(|flag| flag.replace(false)) {
            return Err("cannot write index: injected fault".into());
        }
        let content =
            oxaudit_parsers::stable_json::to_string_pretty(index).map_err(|e| e.to_string())?;
        crate::private_storage::atomic_write(&self.index_path(), content.as_bytes())
            .map_err(|error| format!("cannot write index: {error}"))
    }

    fn now() -> String {
        chrono::Utc::now().to_rfc3339()
    }

    // ------------------------------------------------------------------ list
    pub fn list(&self) -> Result<Vec<SessionInfo>, String> {
        let _guard = lock_session_io()?;
        let mut index = self.load_index()?;
        index.sort_by(|a, b| b.updated_at.cmp(&a.updated_at));
        Ok(index)
    }

    // ---------------------------------------------------------------- create
    pub fn create(
        &self,
        title: Option<String>,
        project_path: Option<String>,
    ) -> Result<SessionInfo, String> {
        let _guard = lock_session_io()?;
        let auto_title = title.is_none();
        let session_id = uuid::Uuid::new_v4();
        let info = SessionInfo {
            id: session_id.to_string(),
            title: title.unwrap_or_else(|| "New chat".into()),
            auto_title,
            created_at: Self::now(),
            updated_at: Self::now(),
            message_count: 0,
            project_path,
            transcript_len: Some(0),
        };
        let mut index = self.load_index()?;
        // Create the transcript before publishing the index entry so a failure
        // cannot leave an indexed session with no transcript file.
        crate::private_storage::open_private_append(&self.transcript_path(&session_id))
            .map_err(|error| format!("cannot create transcript: {error}"))?;
        index.push(info.clone());
        if let Err(error) = self.save_index(&index) {
            // Roll back the just-created transcript so a failed index save does
            // not leave an orphaned file behind.
            let _ = fs::remove_file(self.transcript_path(&session_id));
            return Err(error);
        }
        Ok(info)
    }

    // ------------------------------------------------------------ get_messages
    pub fn get_messages(&self, id: &str) -> Result<Vec<StoredMessage>, String> {
        let _guard = lock_session_io()?;
        let id = Self::parse_session_id(id)?;
        let index = self.load_index()?;
        Self::indexed_position(&index, &id)?;
        self.read_messages(&id)
    }

    // ----------------------------------------------------------------- append
    /// Append one message; updates metadata and auto-titles the session from
    /// its first user message. Returns the updated `SessionInfo`.
    pub fn append(&self, id: &str, msg: &StoredMessage) -> Result<SessionInfo, String> {
        let _guard = lock_session_io()?;
        let id = Self::parse_session_id(id)?;
        let mut index = self.load_index()?;
        let pos = Self::indexed_position(&index, &id)?;
        let mut f =
            crate::private_storage::open_existing_private_append(&self.transcript_path(&id))
                .map_err(|error| format!("cannot open transcript: {error}"))?;
        let line = oxaudit_parsers::stable_json::to_string(msg).map_err(|e| e.to_string())?;
        let mut written_from = f
            .seek(SeekFrom::End(0))
            .map_err(|e| format!("cannot measure the transcript: {e}"))?;
        // The indexed messages end where the index says. Anything after that
        // is a line an append could not take back, or one a crash left
        // half-written. Left in place, the next message would join it on the
        // same line and be skipped with it as corrupt, so it comes off before
        // anything is written after it. An index written before the length
        // was kept says `None`, and there is nothing to check. A transcript
        // shorter than the index counts for has lost messages; extending it
        // would not bring them back.
        if let Some(indexed_len) = index[pos].transcript_len {
            if indexed_len < written_from {
                take_back(&f, indexed_len).map_err(|error| {
                    format!(
                        "cannot append: the transcript could not be cut back from {written_from} \
                         to the {indexed_len} byte(s) the index counts for: {error}"
                    )
                })?;
                // The handle is not in append mode: it writes where it is
                // positioned, so it goes back to the new end of the file.
                f.seek(SeekFrom::Start(indexed_len))
                    .map_err(|e| format!("cannot measure the transcript: {e}"))?;
                written_from = indexed_len;
            }
        }
        // The handle is a plain read-write `File` at the end of the transcript:
        // `writeln!` surfaces any write error directly (File::flush is a no-op),
        // and the line is synced before the index below is advanced, so the
        // index never claims a message a crash could take from the file. A
        // failed write or sync may have left part of the line behind; that
        // comes off too, on every platform, because the handle can truncate,
        // and the truncation is synced like the line was. A rollback that
        // fails is said, and does no lasting harm: the index still ends where
        // it did, so the next append takes the line off first.
        if let Err(e) = writeln!(f, "{line}").and_then(|()| sync_appended(&f)) {
            return Err(match take_back(&f, written_from) {
                Ok(()) => format!("cannot append: {e}"),
                Err(rollback) => {
                    format!("cannot append: {e}; the line could not be taken back: {rollback}")
                }
            });
        }
        let written_to = f
            .seek(SeekFrom::End(0))
            .map_err(|e| format!("cannot measure the transcript: {e}"))?;

        let mut info = index[pos].clone();
        info.updated_at = Self::now();
        info.message_count += 1;
        info.transcript_len = Some(written_to);
        if info.auto_title && msg.role == "user" && info.message_count == 1 {
            info.title = make_title(&msg.content);
        }
        index[pos] = info.clone();
        if let Err(error) = self.save_index(&index) {
            // A message is recorded only once its index entry is. Left in the
            // transcript, the count would trail it for good and the next user
            // message would take the title meant for this one.
            return Err(match take_back(&f, written_from) {
                Ok(()) => error,
                Err(rollback) => format!("{error}; the line could not be taken back: {rollback}"),
            });
        }
        Ok(info)
    }

    // ----------------------------------------------------------------- rename
    pub fn rename(&self, id: &str, title: String) -> Result<(), String> {
        let _guard = lock_session_io()?;
        let id = Self::parse_session_id(id)?;
        let title = title.trim().to_string();
        if title.is_empty() {
            return Err("title cannot be empty".into());
        }
        let mut index = self.load_index()?;
        let pos = Self::indexed_position(&index, &id)?;
        let info = &mut index[pos];
        info.title = title;
        info.auto_title = false;
        self.save_index(&index)
    }

    // ----------------------------------------------------------------- delete
    pub fn delete(&self, id: &str) -> Result<(), String> {
        let _guard = lock_session_io()?;
        let id = Self::parse_session_id(id)?;
        let mut index = self.load_index()?;
        let pos = Self::indexed_position(&index, &id)?;
        let transcript = self.transcript_path(&id);
        delete_transcript_then_index(
            || fs::remove_file(&transcript),
            || {
                index.remove(pos);
                self.save_index(&index)
            },
        )
    }

    // --------------------------------------------------------------- truncate
    /// Keep only the first `keep` messages (rewind / clear).
    pub fn truncate(&self, id: &str, keep: usize) -> Result<(), String> {
        let _guard = lock_session_io()?;
        let id = Self::parse_session_id(id)?;
        let mut index = self.load_index()?;
        let pos = Self::indexed_position(&index, &id)?;
        let path = self.transcript_path(&id);
        // The transcript as it stands, to put back if the index cannot be saved.
        let original = self.read_transcript(&id)?;
        let messages = Self::parse_messages(&original);
        let kept: Vec<&StoredMessage> = messages.iter().take(keep).collect();
        let kept_len = kept.len();
        let mut content = String::new();
        for m in &kept {
            content
                .push_str(&oxaudit_parsers::stable_json::to_string(m).map_err(|e| e.to_string())?);
            content.push('\n');
        }
        crate::private_storage::atomic_write(&path, content.as_bytes())
            .map_err(|error| format!("cannot truncate: {error}"))?;
        let info = &mut index[pos];
        info.message_count = kept_len;
        info.updated_at = Self::now();
        info.transcript_len = Some(content.len() as u64);
        if let Err(error) = self.save_index(&index) {
            // As for an append: the transcript and its index move together.
            // Left cut, the file would hold fewer messages than the index
            // counts for good; if it cannot be put back either, the index
            // error alone would hide that they now disagree.
            return match crate::private_storage::atomic_write(&path, original.as_bytes()) {
                Ok(()) => Err(error),
                Err(restore_error) => Err(format!(
                    "{error}; the transcript could not be restored: {restore_error}"
                )),
            };
        }
        Ok(())
    }
}

/// Heuristic session title from the first user message.
fn make_title(content: &str) -> String {
    let collapsed: String = content.split_whitespace().collect::<Vec<_>>().join(" ");
    let trimmed = collapsed.trim();
    if trimmed.chars().count() <= 60 {
        trimmed.to_string()
    } else {
        let t: String = trimmed.chars().take(60).collect();
        format!("{t}…")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_store() -> (SessionStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = SessionStore {
            dir: dir.path().to_path_buf(),
        };
        (store, dir)
    }

    fn transcript_text(store: &SessionStore, id: &str) -> String {
        let path = store.transcript_path(&uuid::Uuid::parse_str(id).expect("session id"));
        fs::read_to_string(path).expect("transcript readable")
    }

    #[test]
    fn a_line_a_failed_rollback_left_behind_does_not_take_the_next_message() {
        let (store, _dir) = temp_store();
        let s = store.create(None, None).expect("session");
        // The append's sync fails, and so does the rollback: the line stays.
        FAIL_NEXT_SYNC.with(|flag| flag.set(true));
        FAIL_NEXT_TAKE_BACK.with(|flag| flag.set(true));
        let error = store
            .append(&s.id, &msg("1", "user", "lost"))
            .expect_err("the injected sync fault fails the append");
        assert!(error.contains("could not be taken back"), "{error}");
        assert!(transcript_text(&store, &s.id).contains("\"lost\""));

        // The index still ends where it did. The next append takes the line
        // off first, so the message it adds is not joined to it on one
        // corrupt line and skipped with it.
        let info = store
            .append(&s.id, &msg("2", "user", "kept"))
            .expect("append");
        assert_eq!(info.message_count, 1);
        assert_eq!(info.title, "kept");
        let messages = store.get_messages(&s.id).expect("messages");
        assert_eq!(
            messages.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            ["2"]
        );
        assert!(!transcript_text(&store, &s.id).contains("\"lost\""));
    }

    #[test]
    fn a_half_written_line_left_by_a_crash_is_taken_off_before_the_next_append() {
        let (store, _dir) = temp_store();
        let s = store.create(None, None).expect("session");
        store
            .append(&s.id, &msg("1", "user", "first"))
            .expect("append");
        // As a crash mid-write leaves it: not JSON, and no newline at the end.
        let path = store.transcript_path(&uuid::Uuid::parse_str(&s.id).expect("session id"));
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("transcript writable");
        f.write_all(b"{\"id\":\"2\",\"role\":\"assistant\",\"conte")
            .expect("fragment written");

        let info = store
            .append(&s.id, &msg("2", "assistant", "answer"))
            .expect("append");
        assert_eq!(info.message_count, 2);
        let messages = store.get_messages(&s.id).expect("messages");
        assert_eq!(
            messages.iter().map(|m| m.id.as_str()).collect::<Vec<_>>(),
            ["1", "2"]
        );
        assert_eq!(transcript_text(&store, &s.id).lines().count(), 2);
    }

    #[test]
    fn an_index_written_before_the_transcript_length_was_kept_still_appends() {
        let (store, _dir) = temp_store();
        let s = store.create(None, None).expect("session");
        let mut index: Vec<serde_json::Value> =
            serde_json::from_str(&fs::read_to_string(store.index_path()).expect("index"))
                .expect("index JSON");
        index[0]
            .as_object_mut()
            .expect("session object")
            .remove("transcriptLen");
        fs::write(
            store.index_path(),
            serde_json::to_vec(&index).expect("index JSON"),
        )
        .expect("index rewritten");
        assert_eq!(store.list().expect("list")[0].transcript_len, None);

        store
            .append(&s.id, &msg("1", "user", "hello"))
            .expect("append");
        let len =
            fs::metadata(store.transcript_path(&uuid::Uuid::parse_str(&s.id).expect("session id")))
                .expect("transcript")
                .len();
        assert_eq!(store.list().expect("list")[0].transcript_len, Some(len));
    }

    fn msg(id: &str, role: &str, content: &str) -> StoredMessage {
        StoredMessage {
            id: id.into(),
            role: role.into(),
            content: content.into(),
            tools: vec![],
            model: None,
            compaction: None,
            at: "2026-01-01T00:00:00Z".into(),
        }
    }

    #[test]
    fn traversal_ids_cannot_read_or_truncate_neighboring_jsonl_files() {
        let directory = tempfile::tempdir().expect("temporary session parent");
        let sessions = directory.path().join("sessions");
        fs::create_dir(&sessions).expect("sessions directory");
        let store = SessionStore { dir: sessions };
        let outside = directory.path().join("outside.jsonl");
        let original = serde_json::to_string(&msg("outside", "user", "private record"))
            .expect("stored message");
        fs::write(&outside, format!("{original}\n")).expect("outside fixture");

        assert!(store.get_messages("../outside").is_err());
        assert!(store.truncate("../outside", 0).is_err());
        assert_eq!(
            fs::read_to_string(&outside).expect("outside file survives"),
            format!("{original}\n")
        );
    }

    #[test]
    fn an_unindexed_uuid_is_rejected_before_transcript_mutation() {
        let (store, _directory) = temp_store();
        let unknown = uuid::Uuid::new_v4().to_string();
        let transcript = store.transcript_path(&uuid::Uuid::parse_str(&unknown).unwrap());
        fs::write(&transcript, "must remain\n").expect("orphan transcript fixture");

        assert!(store.truncate(&unknown, 0).is_err());
        assert_eq!(
            fs::read_to_string(transcript).expect("orphan survives"),
            "must remain\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn session_index_and_transcripts_are_owner_readable_only() {
        use std::os::unix::fs::PermissionsExt;

        let (store, _directory) = temp_store();
        let session = store.create(None, None).expect("session");
        let id = uuid::Uuid::parse_str(&session.id).expect("uuid");

        let index_mode = fs::metadata(store.index_path())
            .expect("index metadata")
            .permissions()
            .mode()
            & 0o777;
        let transcript_mode = fs::metadata(store.transcript_path(&id))
            .expect("transcript metadata")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(index_mode, 0o600);
        assert_eq!(transcript_mode, 0o600);
    }

    #[test]
    fn concurrent_appends_do_not_lose_session_metadata_updates() {
        use std::sync::{Arc, Barrier};

        const APPENDS: usize = 32;
        let (store, _directory) = temp_store();
        let session = store
            .create(Some("Concurrent".into()), None)
            .expect("session");
        let store = Arc::new(store);
        let barrier = Arc::new(Barrier::new(APPENDS));
        let mut workers = Vec::new();

        for index in 0..APPENDS {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            let session_id = session.id.clone();
            workers.push(std::thread::spawn(move || {
                barrier.wait();
                store
                    .append(
                        &session_id,
                        &msg(&index.to_string(), "assistant", "concurrent message"),
                    )
                    .expect("append");
            }));
        }

        for worker in workers {
            worker.join().expect("worker");
        }

        let info = store.list().expect("session index");
        assert_eq!(info[0].message_count, APPENDS);
        assert_eq!(
            store.get_messages(&session.id).expect("messages").len(),
            APPENDS
        );
    }

    #[test]
    fn create_append_list_roundtrip() {
        let (store, _d) = temp_store();
        let s = store.create(None, Some("/tmp/proj".into())).unwrap();
        assert_eq!(s.message_count, 0);
        store
            .append(&s.id, &msg("1", "user", "Analyze CVE-2024-1234 please"))
            .unwrap();
        store
            .append(&s.id, &msg("2", "assistant", "Here is the analysis…"))
            .unwrap();

        let list = store.list().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].message_count, 2);
        assert_eq!(list[0].project_path.as_deref(), Some("/tmp/proj"));
        // auto-title from first user message
        assert!(list[0].title.starts_with("Analyze CVE-2024-1234"));

        let msgs = store.get_messages(&s.id).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0].role, "user");
        assert_eq!(msgs[1].content, "Here is the analysis…");
    }

    #[test]
    fn explicit_title_never_overwritten() {
        let (store, _d) = temp_store();
        let s = store.create(Some("My Research".into()), None).unwrap();
        store
            .append(&s.id, &msg("1", "user", "first user message"))
            .unwrap();
        let list = store.list().unwrap();
        assert_eq!(list[0].title, "My Research");
        assert!(!list[0].auto_title);
    }

    #[test]
    fn rename_delete_truncate() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        store.append(&s.id, &msg("1", "user", "a")).unwrap();
        store.append(&s.id, &msg("2", "assistant", "b")).unwrap();
        store.append(&s.id, &msg("3", "user", "c")).unwrap();

        store.truncate(&s.id, 1).unwrap();
        assert_eq!(store.get_messages(&s.id).unwrap().len(), 1);

        store.rename(&s.id, "Renamed".into()).unwrap();
        assert_eq!(store.list().unwrap()[0].title, "Renamed");

        store.delete(&s.id).unwrap();
        assert!(store.list().unwrap().is_empty());
    }

    #[test]
    fn corrupt_lines_skipped_on_read() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        store.append(&s.id, &msg("1", "user", "ok")).unwrap();
        let path = store.transcript_path(&uuid::Uuid::parse_str(&s.id).unwrap());
        fs::write(
            &path,
            format!("{}\nTHIS IS NOT JSON\n", fs::read_to_string(&path).unwrap()),
        )
        .unwrap();
        let msgs = store.get_messages(&s.id).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(msgs[0].content, "ok");
    }

    #[test]
    fn compaction_marker_round_trips_through_the_transcript() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        store
            .append(&s.id, &msg("1", "user", "audit this repo"))
            .unwrap();
        let mut answer = msg("2", "assistant", "here is the analysis");
        answer.compaction = Some(CompactionMarker {
            summarized_messages: 1,
            summary: "earlier turn summarized".into(),
        });
        store.append(&s.id, &answer).unwrap();

        let messages = store.get_messages(&s.id).unwrap();
        assert_eq!(messages.len(), 2);
        let marker = messages[1]
            .compaction
            .as_ref()
            .expect("marker survives a reload");
        assert_eq!(marker.summarized_messages, 1);
        assert_eq!(marker.summary, "earlier turn summarized");
    }

    #[test]
    fn title_truncation() {
        let long = "x".repeat(100);
        let title = make_title(&long);
        assert!(title.chars().count() <= 61);
        assert!(title.ends_with('…'));
    }

    #[test]
    fn a_missing_transcript_is_an_error_not_an_empty_session() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        store.append(&s.id, &msg("1", "user", "hello")).unwrap();
        assert_eq!(store.list().unwrap()[0].message_count, 1);

        let transcript = store.transcript_path(&uuid::Uuid::parse_str(&s.id).unwrap());
        fs::remove_file(&transcript).unwrap();

        let error = store
            .get_messages(&s.id)
            .expect_err("a missing transcript must be an error, not an empty session");
        assert!(error.contains("cannot read transcript"), "{error}");
        // The index still reports the message, so the UI cannot mistake this
        // for an empty conversation.
        assert_eq!(store.list().unwrap()[0].message_count, 1);
    }

    #[test]
    fn append_does_not_recreate_a_missing_transcript() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        store.append(&s.id, &msg("1", "user", "hello")).unwrap();

        let transcript = store.transcript_path(&uuid::Uuid::parse_str(&s.id).unwrap());
        fs::remove_file(&transcript).unwrap();

        let error = store
            .append(&s.id, &msg("2", "user", "again"))
            .expect_err("append must not recreate a deleted transcript");
        assert!(error.contains("cannot open transcript"), "{error}");
        // The transcript is not silently restarted with only the new message.
        assert!(!transcript.exists());
        assert_eq!(store.list().unwrap()[0].message_count, 1);
    }

    #[test]
    fn a_failed_index_save_takes_the_message_back_out_of_the_transcript() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        FAIL_NEXT_INDEX_SAVE.with(|flag| flag.set(true));
        let error = store
            .append(&s.id, &msg("1", "user", "lost"))
            .expect_err("the injected index fault fails the append");
        assert!(error.contains("cannot write index"), "{error}");
        // Transcript and index still agree: neither holds the message.
        assert!(store.get_messages(&s.id).unwrap().is_empty());
        assert_eq!(store.list().unwrap()[0].message_count, 0);

        // The next user message is the first one the session really keeps:
        // it takes the title, and the count starts from it.
        let info = store
            .append(&s.id, &msg("2", "user", "real first turn"))
            .unwrap();
        assert_eq!(info.message_count, 1);
        let messages = store.get_messages(&s.id).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, "2");
        assert!(info.title.contains("real first turn"), "{}", info.title);
    }

    #[test]
    fn a_failed_sync_takes_the_message_back_out_of_the_transcript() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        FAIL_NEXT_SYNC.with(|flag| flag.set(true));
        let error = store
            .append(&s.id, &msg("1", "user", "lost"))
            .expect_err("the injected sync fault fails the append");
        assert!(error.contains("cannot append"), "{error}");
        assert!(store.get_messages(&s.id).unwrap().is_empty());
        assert_eq!(store.list().unwrap()[0].message_count, 0);

        let info = store.append(&s.id, &msg("2", "user", "kept")).unwrap();
        assert_eq!(info.message_count, 1);
        assert_eq!(store.get_messages(&s.id).unwrap()[0].id, "2");
    }

    #[test]
    fn a_failed_index_save_after_truncate_puts_the_transcript_back() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        for (id, role) in [("1", "user"), ("2", "assistant"), ("3", "user")] {
            store.append(&s.id, &msg(id, role, id)).unwrap();
        }
        let path = store.transcript_path(&uuid::Uuid::parse_str(&s.id).unwrap());
        let before = fs::read_to_string(&path).unwrap();
        FAIL_NEXT_INDEX_SAVE.with(|flag| flag.set(true));
        let error = store
            .truncate(&s.id, 1)
            .expect_err("the injected index fault fails the truncate");
        assert!(error.contains("cannot write index"), "{error}");
        // Transcript and index still agree: both hold all three messages.
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        assert_eq!(store.list().unwrap()[0].message_count, 3);
        assert_eq!(store.get_messages(&s.id).unwrap().len(), 3);

        // Once the index can be saved again, the rewind goes through.
        store.truncate(&s.id, 1).unwrap();
        assert_eq!(store.list().unwrap()[0].message_count, 1);
        let messages = store.get_messages(&s.id).unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].id, "1");
    }

    #[cfg(unix)]
    #[test]
    fn a_transcript_creation_failure_leaves_no_index_entry() {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("tempdir");
        let store = SessionStore {
            dir: directory.path().to_path_buf(),
        };
        // A read-only directory lets the (absent) index read succeed as empty
        // but makes creating the transcript file fail.
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o555))
            .expect("make directory read-only");

        let error = store
            .create(None, None)
            .expect_err("transcript creation must fail");
        assert!(error.contains("cannot create transcript"), "{error}");
        // No index entry was written, so there is no indexed-but-fileless
        // session left behind.
        assert!(!store.index_path().exists());

        // Restore writability so the TempDir can remove itself.
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700)).ok();
    }

    #[test]
    fn delete_failure_modes_keep_the_session_recoverable() {
        use std::cell::RefCell;

        // A transcript unlink failure must leave the index commit untouched,
        // so the session stays fully addressable.
        let steps: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let result = delete_transcript_then_index(
            || {
                steps.borrow_mut().push("unlink");
                Err(std::io::Error::other("unlink failed"))
            },
            || {
                steps.borrow_mut().push("index");
                Ok(())
            },
        );
        assert!(result.is_err());
        assert_eq!(*steps.borrow(), vec!["unlink"]);

        // A missing transcript is treated as already removed, so the index
        // commit runs and a later retry (transcript already gone) succeeds.
        let steps: RefCell<Vec<&'static str>> = RefCell::new(Vec::new());
        let result = delete_transcript_then_index(
            || {
                steps.borrow_mut().push("unlink");
                Err(std::io::Error::from(std::io::ErrorKind::NotFound))
            },
            || {
                steps.borrow_mut().push("index");
                Ok(())
            },
        );
        assert!(result.is_ok());
        assert_eq!(*steps.borrow(), vec!["unlink", "index"]);
    }

    #[test]
    fn delete_removes_both_transcript_and_index_entry() {
        let (store, _d) = temp_store();
        let s = store.create(None, None).unwrap();
        store.append(&s.id, &msg("1", "user", "x")).unwrap();
        let transcript = store.transcript_path(&uuid::Uuid::parse_str(&s.id).unwrap());
        assert!(transcript.exists());

        store.delete(&s.id).unwrap();

        assert!(store.list().unwrap().is_empty());
        assert!(
            !transcript.exists(),
            "the transcript is removed with the session"
        );
    }
}
