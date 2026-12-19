//! Owner-bound, encrypted browser frame artifacts (#92).
//!
//! Frame bytes never travel on the event bus: they are sealed with the
//! owner's key (namespaced AEAD like KV values) and stored in one shared
//! SQLite table with an `ON DELETE CASCADE` session foreign key. Events and
//! audit rows carry ids/metadata only. Retention is bounded by a TTL and by
//! per-session count/byte caps; the oldest frames are evicted first.

use crate::crypto::Crypto;
use crate::db::{now_ms, random_id, Store};
use crate::events::EventBus;
use base64::Engine;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// AEAD namespace: a row copied to another user or namespace fails to open.
pub const FRAME_NAMESPACE: &str = "browser.frame";
pub const DEFAULT_FRAME_TTL_SECONDS: u64 = 60;
pub const DEFAULT_MAX_FRAME_BYTES: usize = 256 * 1024;
pub const DEFAULT_MAX_FRAME_WIDTH: u32 = 1280;
pub const DEFAULT_MAX_FPS: u32 = 5;
pub const DEFAULT_MAX_FRAMES_PER_SESSION: usize = 32;
pub const DEFAULT_MAX_BYTES_PER_SESSION: u64 = 8 * 1024 * 1024;

pub fn ensure_schema(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS browser_artifacts (
           id TEXT PRIMARY KEY,
           username TEXT NOT NULL,
           session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
           tab_id TEXT NOT NULL DEFAULT '',
           attachment_id TEXT NOT NULL DEFAULT '',
           bytes TEXT NOT NULL,
           byte_len INTEGER NOT NULL DEFAULT 0,
           seq INTEGER NOT NULL DEFAULT 0,
           width INTEGER NOT NULL DEFAULT 0,
           height INTEGER NOT NULL DEFAULT 0,
           created_at INTEGER NOT NULL,
           expires_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS browser_artifacts_owner_session_idx
           ON browser_artifacts(username, session_id, seq);
         CREATE INDEX IF NOT EXISTS browser_artifacts_expiry_idx
           ON browser_artifacts(expires_at);",
    )
    .map_err(|error| format!("cannot initialise browser artifact schema: {error}"))
}

/// Re-key every sealed frame inside the caller's transaction. Frames are
/// short-lived, but a rotation must never leave undecryptable rows behind.
pub fn rekey(conn: &Transaction<'_>, old: &Crypto, new: &Crypto) -> Result<(), String> {
    let rows: Vec<(String, String, String)> = {
        let mut statement = conn
            .prepare("SELECT id, username, bytes FROM browser_artifacts")
            .map_err(|error| error.to_string())?;
        let collected = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .map_err(|error| error.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?;
        collected
    };
    for (id, owner, sealed) in rows {
        let plaintext = old.decrypt_ns(&owner, FRAME_NAMESPACE, &sealed)?;
        let rotated = new.encrypt_ns(&owner, FRAME_NAMESPACE, &plaintext)?;
        conn.execute(
            "UPDATE browser_artifacts SET bytes=?1 WHERE id=?2",
            params![rotated, id],
        )
        .map_err(|error| error.to_string())?;
    }
    Ok(())
}

/// Metadata published with `browser.frame` and returned by the insert path.
/// No bytes, URL or page content is ever included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FrameMeta {
    #[serde(rename = "frameID")]
    pub frame_id: String,
    #[serde(rename = "tabID")]
    pub tab_id: String,
    #[serde(rename = "attachmentID")]
    pub attachment_id: String,
    pub width: u32,
    pub height: u32,
    pub seq: u64,
    pub byte_len: usize,
    pub created_at: i64,
    pub expires_at: i64,
}

impl FrameMeta {
    /// Event payload contract: ids and dimensions only, comfortably under
    /// the 8 KiB event cap. `byte_len` is a count, never an artifact body.
    pub fn event_json(&self, session_id: &str) -> Value {
        json!({
            "sessionId": session_id,
            "frameID": self.frame_id,
            "tabID": self.tab_id,
            "attachmentID": self.attachment_id,
            "width": self.width,
            "height": self.height,
            "seq": self.seq,
        })
    }
}

pub struct BrowserArtifacts {
    store: Arc<Store>,
    events: Arc<EventBus>,
    clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    ttl_seconds: u64,
    max_frame_bytes: usize,
    max_width: u32,
    max_per_session: usize,
    max_bytes_per_session: u64,
    state: Mutex<ArtifactState>,
}

/// Serializes sequence assignment, the owner generation and the row insert
/// that must be atomic with them. Actual lock order: every mutator takes the
/// SQLite connection guard first and `state` second. `insert_frame` and
/// `remove_user` hold `state` across their row statements; `remove_session`
/// takes it after its DELETE while still holding the connection. No path
/// waits for the connection while holding `state`, so the connection → `state`
/// order cannot deadlock. The generation check and the insert are atomic
/// under `state`: a concurrent `remove_user` either bumps before the check
/// (the insert is rejected) or waits for `state` and deletes the inserted row
/// afterwards.
#[derive(Default)]
struct ArtifactState {
    seq: BTreeMap<(String, String), u64>,
    /// Per-owner generation bumped by [`BrowserArtifacts::remove_user`]. A
    /// capture reads it before taking the frame and the insert refuses when
    /// it changed, so a frame produced for deleted data cannot be re-inserted
    /// after the deletion's cleanup. `BrowserManager` has a same-named
    /// generation for in-memory contexts: the two are independent counters
    /// (each owner deletion bumps both through separate `remove_user` calls),
    /// never interchangeable.
    generations: BTreeMap<String, u64>,
}

impl BrowserArtifacts {
    pub fn new(store: Arc<Store>, events: Arc<EventBus>, config: &crate::config::Config) -> Self {
        let frames = &config.browser.frames;
        Self::with_limits(
            store,
            events,
            Arc::new(now_ms),
            frames.ttl_seconds,
            frames.max_bytes,
            frames.max_width,
            frames.max_per_session,
            frames.max_bytes_per_session,
        )
    }

    /// Test seam: injectable clock and caps. Production always uses
    /// [`Self::new`], which takes the strict `browser` config.
    #[doc(hidden)]
    #[allow(clippy::too_many_arguments)]
    pub fn with_limits(
        store: Arc<Store>,
        events: Arc<EventBus>,
        clock: Arc<dyn Fn() -> i64 + Send + Sync>,
        ttl_seconds: u64,
        max_frame_bytes: usize,
        max_width: u32,
        max_per_session: usize,
        max_bytes_per_session: u64,
    ) -> Self {
        Self {
            store,
            events,
            clock,
            ttl_seconds: ttl_seconds.max(1),
            max_frame_bytes,
            max_width,
            max_per_session: max_per_session.max(1),
            max_bytes_per_session,
            state: Mutex::new(ArtifactState::default()),
        }
    }

    fn now(&self) -> i64 {
        (self.clock)()
    }

    pub fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    pub fn max_width(&self) -> u32 {
        self.max_width
    }

    pub fn ttl_seconds(&self) -> u64 {
        self.ttl_seconds
    }

    /// Insert one bounded JPEG still, evicting the oldest frames when the
    /// per-session caps would be exceeded. A single oversized frame is a hard
    /// error: never silently truncate image bytes or metadata. `generation`
    /// is the value [`Self::owner_generation`] returned when the capture
    /// started; a delete that happened in between rejects the insert.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_frame(
        &self,
        username: &str,
        session_id: &str,
        tab_id: &str,
        attachment_id: &str,
        jpeg: &[u8],
        width: u32,
        height: u32,
        generation: u64,
    ) -> Result<FrameMeta, String> {
        if jpeg.is_empty() || jpeg.len() > self.max_frame_bytes {
            return Err("frame exceeds the byte cap".to_string());
        }
        if width == 0 || height == 0 || width > self.max_width || height > self.max_width {
            return Err("frame exceeds the dimension cap".to_string());
        }
        if !self.store.crypto().enabled() {
            return Err("browser frames require encryption".to_string());
        }
        // Seal before taking the connection and state locks: encryption needs
        // only the owner key, so it must not lengthen the critical section
        // that serializes seq assignment and the row insert.
        let encoded = base64::engine::general_purpose::STANDARD.encode(jpeg);
        let sealed = self
            .store
            .crypto()
            .encrypt_ns(username, FRAME_NAMESPACE, &encoded)?;
        let now = self.now();
        let connection = self.store.connection();
        // One critical section under `state` covers the generation check,
        // the expiry/eviction side effects, seq assignment and the insert: a
        // frame captured before an owner deletion consumes no seq and evicts
        // nothing before it is rejected. Lock order is connection -> state
        // (like `remove_session`); `remove_user` takes `state` only to bump
        // and prune, then releases it before its DELETE.
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        if state.generations.get(username).copied().unwrap_or(0) != generation {
            return Err("frame discarded: the owner's browser data was deleted".to_string());
        }
        connection
            .execute(
                "DELETE FROM browser_artifacts
                  WHERE username=?1 AND session_id=?2 AND expires_at<=?3",
                params![username, session_id, now],
            )
            .map_err(|error| error.to_string())?;
        let existing: Vec<(String, i64, i64)> = {
            let mut statement = connection
                .prepare(
                    "SELECT id, byte_len, seq FROM browser_artifacts
                      WHERE username=?1 AND session_id=?2 ORDER BY seq ASC, id ASC",
                )
                .map_err(|error| error.to_string())?;
            let collected = statement
                .query_map(params![username, session_id], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(|error| error.to_string())?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?;
            collected
        };
        let mut count = existing.len();
        let mut bytes: u64 = existing
            .iter()
            .map(|(_, size, _)| (*size).max(0) as u64)
            .sum();
        if bytes.saturating_add(jpeg.len() as u64) > self.max_bytes_per_session {
            return Err("frame exceeds the session byte budget".to_string());
        }
        let frame_id = loop {
            let candidate = random_id("bfr_");
            let exists: bool = connection
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM browser_artifacts WHERE id=?1)",
                    params![candidate],
                    |row| row.get(0),
                )
                .map_err(|error| error.to_string())?;
            if !exists {
                break candidate;
            }
        };
        let expires_at = now.saturating_add(self.ttl_seconds.saturating_mul(1000) as i64);
        // Evict only after every check that can still fail without touching
        // stored frames (caps, frame id) has passed.
        for (id, size, _) in &existing {
            if count < self.max_per_session {
                break;
            }
            connection
                .execute(
                    "DELETE FROM browser_artifacts WHERE id=?1 AND username=?2",
                    params![id, username],
                )
                .map_err(|error| error.to_string())?;
            count -= 1;
            bytes = bytes.saturating_sub((*size).max(0) as u64);
        }
        let seq_key = (username.to_string(), session_id.to_string());
        let seq = state
            .seq
            .get(&seq_key)
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        connection
            .execute(
                "INSERT INTO browser_artifacts
                   (id, username, session_id, tab_id, attachment_id, bytes, byte_len,
                    seq, width, height, created_at, expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    frame_id,
                    username,
                    session_id,
                    tab_id,
                    attachment_id,
                    sealed,
                    jpeg.len() as i64,
                    seq as i64,
                    width as i64,
                    height as i64,
                    now,
                    expires_at,
                ],
            )
            .map_err(|error| error.to_string())?;
        // The seq is committed to the map only after the row exists, so a
        // failed insert never consumes one.
        state.seq.insert(seq_key, seq);
        drop(state);
        drop(connection);
        let meta = FrameMeta {
            frame_id: frame_id.clone(),
            tab_id: tab_id.to_string(),
            attachment_id: attachment_id.to_string(),
            width,
            height,
            seq,
            byte_len: jpeg.len(),
            created_at: now,
            expires_at,
        };
        self.events
            .publish(username, "browser.frame", meta.event_json(session_id));
        Ok(meta)
    }

    /// Owner-scoped read. `None` covers a foreign/wrong-session, expired or
    /// missing id; `Err` means a sealed row could not be opened with this key
    /// (the HTTP layer maps both to `404` without leaking which one applied).
    pub fn get_frame(
        &self,
        username: &str,
        session_id: &str,
        frame_id: &str,
    ) -> Result<Option<(FrameMeta, Vec<u8>)>, String> {
        let now = self.now();
        let connection = self.store.connection();
        type FrameRow = (String, String, String, String, i64, i64, i64, i64, i64);
        let row: Option<FrameRow> = connection
            .query_row(
                "SELECT id, tab_id, attachment_id, bytes, byte_len, width, height, expires_at, seq
                   FROM browser_artifacts
                  WHERE id=?1 AND username=?2 AND session_id=?3 AND expires_at>?4",
                params![frame_id, username, session_id, now],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                        row.get(7)?,
                        row.get(8)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| error.to_string())?;
        let Some((id, tab_id, attachment_id, sealed, byte_len, width, height, expires_at, seq)) =
            row
        else {
            return Ok(None);
        };
        let decoded = self
            .store
            .crypto()
            .decrypt_ns(username, FRAME_NAMESPACE, &sealed)?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(decoded.as_bytes())
            .map_err(|_| "malformed frame artifact".to_string())?;
        if bytes.len() as i64 != byte_len || bytes.len() > self.max_frame_bytes {
            return Err("malformed frame artifact".to_string());
        }
        Ok(Some((
            FrameMeta {
                frame_id: id,
                tab_id,
                attachment_id,
                width: width.max(0) as u32,
                height: height.max(0) as u32,
                seq: seq.max(0) as u64,
                byte_len: byte_len.max(0) as usize,
                created_at: 0,
                expires_at,
            },
            bytes,
        )))
    }

    pub fn reap_expired(&self) -> usize {
        let connection = self.store.connection();
        connection
            .execute(
                "DELETE FROM browser_artifacts WHERE expires_at<=?1",
                params![self.now()],
            )
            .unwrap_or(0)
    }

    /// Delete one session's frames. The DELETE error is returned instead of
    /// being reported as "zero rows"; the seq entry is only pruned after the
    /// rows are actually gone, so a failed delete cannot restart ordering.
    pub fn remove_session(&self, username: &str, session_id: &str) -> Result<usize, String> {
        let connection = self.store.connection();
        let removed = connection
            .execute(
                "DELETE FROM browser_artifacts WHERE username=?1 AND session_id=?2",
                params![username, session_id],
            )
            .map_err(|error| error.to_string())?;
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        state
            .seq
            .remove(&(username.to_string(), session_id.to_string()));
        Ok(removed)
    }

    /// Generation of the owner's frame data, read before a capture starts.
    /// [`Self::remove_user`] bumps it, so a frame captured for data that was
    /// deleted meanwhile is rejected by [`Self::insert_frame`].
    pub fn owner_generation(&self, username: &str) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .generations
            .get(username)
            .copied()
            .unwrap_or(0)
    }

    /// Bump the owner generation, then delete every stored frame of the
    /// owner. The generation bump is what makes a late insert fail; the
    /// DELETE error is returned instead of being reported as "zero rows".
    ///
    /// `state` is held across the DELETE (lock order stays connection ->
    /// state, like [`Self::insert_frame`]): a frame that starts after the
    /// bump cannot insert between the bump and the DELETE and then be deleted
    /// by it, and a failed DELETE leaves the surviving rows with their seq
    /// history instead of restarting at 1.
    pub fn remove_user(&self, username: &str) -> Result<usize, String> {
        let connection = self.store.connection();
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        *state.generations.entry(username.to_string()).or_insert(0) += 1;
        let removed = connection
            .execute(
                "DELETE FROM browser_artifacts WHERE username=?1",
                params![username],
            )
            .map_err(|error| error.to_string())?;
        state.seq.retain(|(owner, _), _| owner != username);
        Ok(removed)
    }

    /// Test seam for expiry assertions without sleeping for the real TTL.
    #[doc(hidden)]
    pub fn expire_frame(&self, frame_id: &str) {
        let connection = self.store.connection();
        let _ = connection.execute(
            "UPDATE browser_artifacts SET expires_at=1 WHERE id=?1",
            params![frame_id],
        );
    }

    /// Row count for one session, used by cap/TTL assertions.
    pub fn count_for_session(&self, username: &str, session_id: &str) -> usize {
        let connection = self.store.connection();
        connection
            .query_row(
                "SELECT COUNT(*) FROM browser_artifacts WHERE username=?1 AND session_id=?2",
                params![username, session_id],
                |row| row.get::<_, i64>(0),
            )
            .unwrap_or(0) as usize
    }

    /// Raw stored ciphertext, for encryption-at-rest assertions in tests.
    pub fn sealed_bytes(&self, frame_id: &str) -> Option<String> {
        let connection = self.store.connection();
        connection
            .query_row(
                "SELECT bytes FROM browser_artifacts WHERE id=?1",
                params![frame_id],
                |row| row.get(0),
            )
            .optional()
            .unwrap_or(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate_config;
    use serde_json::json;
    use std::sync::atomic::{AtomicI64, Ordering};

    fn temp_db(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "hans-artifacts-{name}-{}-{}",
            std::process::id(),
            now_ms()
        ))
    }

    fn fixture(
        name: &str,
    ) -> (
        Arc<Store>,
        Arc<EventBus>,
        Arc<BrowserArtifacts>,
        Arc<AtomicI64>,
    ) {
        let path = temp_db(name);
        let crypto = Crypto::new([11u8; 32]);
        let store = Arc::new(Store::open_with_crypto(&path, crypto.clone()).unwrap());
        // The FK cascade is real: artifacts require a parent session row.
        {
            let connection = store.connection();
            for id in ["ses_1", "ses_2", "ses_3", "ses_4"] {
                connection
                    .execute(
                        "INSERT INTO sessions (id, username, title, created_at, updated_at)
                         VALUES (?1, 'alice', '', 1, 1)",
                        params![id],
                    )
                    .unwrap();
            }
        }
        let events = Arc::new(EventBus::new());
        let clock = Arc::new(AtomicI64::new(1_000_000));
        let tick = clock.clone();
        let artifacts = Arc::new(BrowserArtifacts::with_limits(
            store.clone(),
            events.clone(),
            Arc::new(move || tick.load(Ordering::Relaxed)),
            60,
            256 * 1024,
            1280,
            3,
            4096,
        ));
        (store, events, artifacts, clock)
    }

    fn tiny_jpeg(marker: &[u8]) -> Vec<u8> {
        let mut bytes = b"\xff\xd8\xff\xe0JFIF".to_vec();
        bytes.extend_from_slice(marker);
        bytes.extend_from_slice(b"\xff\xd9");
        bytes
    }

    fn current(artifacts: &BrowserArtifacts) -> u64 {
        artifacts.owner_generation("alice")
    }

    #[test]
    fn get_frame_returns_each_frames_own_persisted_seq() {
        let (_, _, artifacts, _) = fixture("seq");
        let first = artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &tiny_jpeg(b"one"),
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        let second = artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &tiny_jpeg(b"two"),
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        assert_eq!(first.seq, 1);
        assert_eq!(second.seq, 2);
        // The newest seq must not shadow the older row's own value.
        let (older, _) = artifacts
            .get_frame("alice", "ses_1", &first.frame_id)
            .unwrap()
            .unwrap();
        let (newer, _) = artifacts
            .get_frame("alice", "ses_1", &second.frame_id)
            .unwrap()
            .unwrap();
        assert_eq!(older.seq, 1);
        assert_eq!(newer.seq, 2);
    }

    #[test]
    fn insert_is_owner_bound_encrypted_and_capped() {
        let (_, events, artifacts, _) = fixture("encrypted");
        let jpeg = tiny_jpeg(b"frame-marker");
        let meta = artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &jpeg,
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        assert!(meta.frame_id.starts_with("bfr_"));
        let sealed = artifacts.sealed_bytes(&meta.frame_id).unwrap();
        assert!(!sealed.contains("frame-marker"));
        assert!(!sealed
            .as_bytes()
            .windows(2)
            .any(|pair| pair == [0xff, 0xd8]));
        assert_eq!(
            artifacts
                .get_frame("alice", "ses_1", &meta.frame_id)
                .unwrap()
                .unwrap()
                .1,
            jpeg
        );
        // Wrong owner, wrong session and wrong key cannot open the row.
        assert!(artifacts
            .get_frame("bob", "ses_1", &meta.frame_id)
            .unwrap()
            .is_none());
        assert!(artifacts
            .get_frame("alice", "ses_2", &meta.frame_id)
            .unwrap()
            .is_none());
        let other = Crypto::new([12u8; 32]);
        let plaintext = other
            .decrypt_ns("alice", FRAME_NAMESPACE, &sealed)
            .unwrap_err();
        assert!(!plaintext.is_empty());
        // Event metadata cannot carry bytes, URLs or page content.
        let sub = events.subscribe("alice", Some(0));
        // Timeout instead of a bare recv: a lost event fails the test instead
        // of hanging the suite.
        let event = sub
            .rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("browser.frame event");
        assert_eq!(event["type"], "browser.frame");
        let text = event.to_string();
        assert!(!text.contains("frame-marker"));
        assert!(!text.contains("https://"));
        assert!(serde_json::to_vec(&event["data"]).unwrap().len() <= 8192);
    }

    #[test]
    fn caps_evict_oldest_and_oversized_frames_fail() {
        let (_, _, artifacts, _) = fixture("caps");
        let jpeg = tiny_jpeg(b"x");
        let mut ids = Vec::new();
        for _ in 0..5 {
            ids.push(
                artifacts
                    .insert_frame(
                        "alice",
                        "ses_1",
                        "tab-1",
                        "att_1",
                        &jpeg,
                        640,
                        360,
                        current(&artifacts),
                    )
                    .unwrap()
                    .frame_id,
            );
        }
        assert_eq!(artifacts.count_for_session("alice", "ses_1"), 3);
        assert!(artifacts
            .get_frame("alice", "ses_1", &ids[0])
            .unwrap()
            .is_none());
        assert!(artifacts
            .get_frame("alice", "ses_1", &ids[4])
            .unwrap()
            .is_some());
        assert!(artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &vec![7u8; 4097],
                640,
                360,
                current(&artifacts)
            )
            .is_err());
        assert!(artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &jpeg,
                1281,
                10,
                current(&artifacts)
            )
            .is_err());
    }

    #[test]
    fn ttl_cascade_and_user_wipe_remove_artifacts() {
        let (store, _, artifacts, clock) = fixture("lifecycle");
        let jpeg = tiny_jpeg(b"y");
        let first = artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &jpeg,
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        clock.store(1_000_000 + 60_000, Ordering::Relaxed);
        assert!(artifacts
            .get_frame("alice", "ses_1", &first.frame_id)
            .unwrap()
            .is_none());
        assert_eq!(artifacts.reap_expired(), 1);
        let _second = artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &jpeg,
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        assert_eq!(artifacts.remove_session("alice", "ses_1").unwrap(), 1);
        assert_eq!(artifacts.count_for_session("alice", "ses_1"), 0);
        let third = artifacts
            .insert_frame(
                "alice",
                "ses_2",
                "tab-1",
                "att_1",
                &jpeg,
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        assert_eq!(artifacts.remove_user("alice").unwrap(), 1);
        assert!(artifacts.sealed_bytes(&third.frame_id).is_none());
        // Session deletion cascades through the schema FK without a helper.
        let fourth = artifacts
            .insert_frame(
                "alice",
                "ses_3",
                "tab-1",
                "att_1",
                &jpeg,
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        store.delete_session("ses_3", "alice").unwrap();
        assert!(artifacts.sealed_bytes(&fourth.frame_id).is_none());
    }

    #[test]
    fn rekey_rotates_sealed_frames() {
        let (_, _, artifacts, _) = fixture("rekey");
        let jpeg = tiny_jpeg(b"z");
        let meta = artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &jpeg,
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        let old = Crypto::new([11u8; 32]);
        let new = Crypto::new([21u8; 32]);
        let path = temp_db("rekey-path");
        let rotated_store = Arc::new(Store::open_with_crypto(&path, new.clone()).unwrap());
        // Re-key inside the target store's transaction, then read from it.
        let mut conn = rotated_store.connection();
        conn.execute(
            "INSERT INTO sessions (id, username, title, created_at, updated_at)
             VALUES ('ses_1', 'alice', '', 1, 1)",
            [],
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        // Copy the row into the target so the rotation sees the same shape.
        tx.execute(
            "INSERT INTO browser_artifacts
               (id, username, session_id, tab_id, attachment_id, bytes, byte_len,
                width, height, created_at, expires_at) VALUES (?1,'alice','ses_1','tab-1','att_1',?2,?3,640,360,1,999999999999)",
            params![
                meta.frame_id,
                artifacts.sealed_bytes(&meta.frame_id).unwrap(),
                jpeg.len() as i64
            ],
        )
        .unwrap();
        rekey(&tx, &old, &new).unwrap();
        tx.commit().unwrap();
        drop(conn);
        let sealed = rotated_store
            .connection()
            .query_row(
                "SELECT bytes FROM browser_artifacts WHERE id=?1",
                params![meta.frame_id],
                |row| row.get::<_, String>(0),
            )
            .unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(new.decrypt_ns("alice", FRAME_NAMESPACE, &sealed).unwrap())
                .unwrap(),
            jpeg
        );
    }

    #[test]
    fn a_frame_captured_before_a_user_delete_is_rejected_afterwards() {
        let (_, _, artifacts, _) = fixture("generation");
        let jpeg = tiny_jpeg(b"late");
        // The capture reads the generation before taking the frame; the delete
        // completes before the frame is inserted (the pump's capture/insert
        // gap that is not covered by the drive lock).
        let captured = artifacts.owner_generation("alice");
        assert_eq!(artifacts.remove_user("alice").unwrap(), 0);
        assert!(artifacts
            .insert_frame("alice", "ses_1", "tab-1", "att_1", &jpeg, 640, 360, captured)
            .is_err());
        assert_eq!(artifacts.count_for_session("alice", "ses_1"), 0);
        // A capture started after the delete is new activity and works.
        let fresh = artifacts.owner_generation("alice");
        assert_ne!(fresh, captured);
        assert!(artifacts
            .insert_frame("alice", "ses_1", "tab-1", "att_1", &jpeg, 640, 360, fresh)
            .is_ok());
    }

    #[test]
    fn a_failed_owner_delete_keeps_the_seq_history_and_the_generation_bump() {
        let (store, _, artifacts, _) = fixture("failed-remove-user");
        let meta = artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &tiny_jpeg(b"kept"),
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        assert_eq!(meta.seq, 1);
        let generation = current(&artifacts);
        // Force the owner DELETE to fail: the rows survive, so the seq map
        // must not be pruned (a restart at 1 would duplicate seqs) while the
        // generation bump still rejects captures from before the delete.
        store
            .connection()
            .execute_batch("DROP TABLE browser_artifacts")
            .unwrap();
        assert!(artifacts.remove_user("alice").is_err());
        let state = artifacts.state.lock().unwrap();
        assert_eq!(
            state.seq.get(&("alice".to_string(), "ses_1".to_string())),
            Some(&1)
        );
        assert_eq!(
            state.generations.get("alice").copied(),
            Some(generation + 1)
        );
    }

    #[test]
    fn a_failed_session_delete_returns_the_error_and_keeps_the_seq_entry() {
        let (store, _, artifacts, _) = fixture("failed-remove-session");
        artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &tiny_jpeg(b"kept"),
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        store
            .connection()
            .execute_batch("DROP TABLE browser_artifacts")
            .unwrap();
        assert!(artifacts.remove_session("alice", "ses_1").is_err());
        let state = artifacts.state.lock().unwrap();
        assert_eq!(
            state.seq.get(&("alice".to_string(), "ses_1".to_string())),
            Some(&1),
            "a failed DELETE must not reset the seq history"
        );
    }

    #[test]
    fn a_late_frame_evicts_nothing_and_consumes_no_seq() {
        let (_, _, artifacts, _) = fixture("late-side-effects");
        let jpeg = tiny_jpeg(b"late");
        let mut ids = Vec::new();
        for _ in 0..3 {
            ids.push(
                artifacts
                    .insert_frame(
                        "alice",
                        "ses_1",
                        "tab-1",
                        "att_1",
                        &jpeg,
                        640,
                        360,
                        current(&artifacts),
                    )
                    .unwrap()
                    .frame_id,
            );
        }
        let stale = current(&artifacts);
        {
            // The window between remove_user's generation bump and its DELETE.
            let mut state = artifacts.state.lock().unwrap();
            *state.generations.entry("alice".to_string()).or_insert(0) += 1;
        }
        assert!(artifacts
            .insert_frame("alice", "ses_1", "tab-1", "att_1", &jpeg, 640, 360, stale)
            .is_err());
        // The rejected frame evicted nothing: all three rows survive.
        assert_eq!(artifacts.count_for_session("alice", "ses_1"), 3);
        for id in &ids {
            assert!(artifacts.sealed_bytes(id).is_some());
        }
        // ...and no seq was consumed: the next accepted insert continues.
        let next = artifacts
            .insert_frame(
                "alice",
                "ses_1",
                "tab-1",
                "att_1",
                &jpeg,
                640,
                360,
                current(&artifacts),
            )
            .unwrap();
        assert_eq!(next.seq, 4);
    }

    #[test]
    fn strict_config_defaults_are_used() {
        let value = json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "users": [{"username": "alice", "passwordHash": "scrypt$16$test-salt-alice$PD5g5MXSF24JN7QKJ19OriT_q48tuOyOVOYeaCgJSPU", "role": "user"}],
            "browser": {}
        });
        let config = validate_config(&value, "artifact-config-test").unwrap();
        assert_eq!(config.browser.frames.ttl_seconds, 60);
        assert_eq!(config.browser.frames.max_bytes, 256 * 1024);
        assert_eq!(config.browser.frames.fps, 5);
    }
}
