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
fn unknown_dimensions_are_published_as_null_and_half_known_is_rejected() {
    let (_, events, artifacts, _) = fixture("unknown-dimensions");
    let subscription = events.subscribe("alice", Some(0));
    let meta = artifacts
        .insert_frame(
            "alice",
            "ses_1",
            "tab-1",
            "att_1",
            &tiny_jpeg(b"unknown"),
            0,
            0,
            current(&artifacts),
        )
        .unwrap();
    assert_eq!(meta.width, None);
    assert_eq!(meta.height, None);
    let event = subscription
        .rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("browser.frame event");
    assert!(event["data"]["width"].is_null());
    assert!(event["data"]["height"].is_null());
    let (stored, _) = artifacts
        .get_frame("alice", "ses_1", &meta.frame_id)
        .unwrap()
        .unwrap();
    assert_eq!((stored.width, stored.height), (None, None));
    // Exactly one known side is never accepted as a partial size.
    assert!(artifacts
        .insert_frame(
            "alice",
            "ses_1",
            "tab-1",
            "att_1",
            &tiny_jpeg(b"half"),
            640,
            0,
            current(&artifacts),
        )
        .is_err());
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
