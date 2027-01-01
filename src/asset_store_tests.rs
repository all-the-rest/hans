use super::upload::{receipt_counts, ReceiptCounts, UploadClock};
use super::*;

fn retain(
    store: &Store,
    owner: &str,
    session: &str,
    label: &str,
    bytes: &[u8],
) -> Result<String, String> {
    let nonce = asset_id()?;
    let receipt = store.begin_asset_upload(
        owner,
        session,
        &nonce,
        crate::db::now_ms(),
        label,
        bytes.len(),
    )?;
    let result = store.commit_asset_upload(owner, session, &receipt.id, label, bytes);
    if result.is_err() {
        store.cancel_asset_upload(owner, session, &receipt.id)?;
    }
    result
}
use std::{fs, path::PathBuf};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("hans-assets-{}", asset_id().unwrap()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn open(&self, crypto: Crypto) -> Store {
        Store::open_with_crypto(&self.0.join("fixture.sqlite"), crypto).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn ordinary_upload_receipt_uses_injected_server_time() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([1; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let nonce = asset_id().unwrap();
    let now = 2_000;
    let receipt = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            1,
            UploadClock::new(1_000, now),
        )
        .unwrap();
    assert_eq!(receipt.expires_at, now + 15 * 60 * 1000);
}

#[test]
fn exact_original_reopens_and_rotates() {
    let fixture = Fixture::new();
    let old = Crypto::new([1; 32]);
    let new = Crypto::new([2; 32]);
    let store = fixture.open(old.clone());
    let session = store.create_session("fixture", "Asset").unwrap();
    let binary = b"\x00\xff\x01fixture";
    let id = retain(&store, "fixture", &session.id, "example.bin", binary).unwrap();
    let pending_nonce = asset_id().unwrap();
    let pending_time = crate::db::now_ms();
    let pending = store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &pending_nonce,
            pending_time,
            "pending.bin",
            1,
        )
        .unwrap();
    drop(store);
    let store = fixture.open(old.clone());
    let expected = Original {
        label: DisplayLabel::parse("example.bin").unwrap(),
        digest: digest(binary),
        bytes: binary.to_vec(),
    };
    assert!(
        store
            .original_asset("fixture", &session.id, &id)
            .unwrap()
            .as_ref()
            == Some(&expected)
    );
    store.rekey(&old, &new).unwrap();
    drop(store);
    let store = fixture.open(new);
    let recovered = store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &pending_nonce,
            pending_time,
            "pending.bin",
            1,
        )
        .unwrap();
    assert_eq!(recovered.id, pending.id);
    assert!(
        store
            .original_asset("fixture", &session.id, &id)
            .unwrap()
            .as_ref()
            == Some(&expected)
    );
    let listed = store.list_original_assets("fixture", &session.id).unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].label == expected.label);
    assert_eq!(listed[0].digest, expected.digest);
    assert_eq!(listed[0].byte_len, expected.bytes.len());
}

#[test]
fn empty_originals_are_counted_and_session_delete_cascades() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([3; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let first = retain(&store, "fixture", &session.id, "empty.bin", b"").unwrap();
    for _ in 1..MAX_SESSION_COUNT {
        retain(&store, "fixture", &session.id, "empty.bin", b"").unwrap();
    }
    assert!(retain(&store, "fixture", &session.id, "empty.bin", b"").is_err());
    assert_eq!(
        store
            .original_asset("fixture", &session.id, &first)
            .unwrap()
            .unwrap()
            .bytes,
        b""
    );
    assert!(store.delete_session(&session.id, "fixture").unwrap());
    let count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM session_assets", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    let receipts: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM session_asset_receipts", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(receipts, 0);
}

#[test]
fn disabled_encryption_refuses_original_without_record() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::disabled());
    let session = store.create_session("fixture", "Asset").unwrap();
    assert!(retain(&store, "fixture", &session.id, "example.bin", b"x").is_err());
    let count: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM session_assets", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 0);
    let receipts: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM session_asset_receipts", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(receipts, 0);
}

#[test]
fn only_sealed_asset_representation_is_accepted() {
    let crypto = Crypto::new([5; 32]);
    assert!(unseal(
        &crypto,
        "fixture",
        "session",
        "asset",
        "metadata",
        "unsealed fixture text"
    )
    .is_err());
    let sealed = seal(
        &crypto,
        "fixture",
        "session",
        "asset",
        "metadata",
        "synthetic",
    )
    .unwrap();
    assert_eq!(
        unseal(&crypto, "fixture", "session", "asset", "metadata", &sealed).unwrap(),
        "synthetic"
    );
}

#[test]
fn descriptive_display_label_normalizes_without_path_use() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([6; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let id = retain(&store, "fixture", &session.id, "  Beispiel Ñ.bin  ", b"x").unwrap();
    let original = store
        .original_asset("fixture", &session.id, &id)
        .unwrap()
        .unwrap();
    assert!(original.label == DisplayLabel::parse("Beispiel Ñ.bin").unwrap());
    assert!(DisplayLabel::parse("  ").is_err());
}

#[test]
fn ordinary_bounds_and_owner_wipe() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([4; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    assert!(retain(
        &store,
        "fixture",
        &session.id,
        &"a".repeat(MAX_LABEL + 1),
        b"x"
    )
    .is_err());
    assert!(retain(
        &store,
        "fixture",
        &session.id,
        "large.bin",
        &vec![0; MAX_ASSET + 1]
    )
    .is_err());
    let id = retain(&store, "fixture", &session.id, "example.bin", b"x").unwrap();
    let pending = store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            crate::db::now_ms(),
            "example.bin",
            1,
        )
        .unwrap();
    wipe_owner(&store, "fixture").unwrap();
    assert!(store
        .original_asset("fixture", &session.id, &id)
        .unwrap()
        .is_none());
    assert!(store
        .commit_asset_upload("fixture", &session.id, &pending.id, "example.bin", b"x")
        .is_err());
    let receipts: i64 = store
        .connection()
        .query_row("SELECT COUNT(*) FROM session_asset_receipts", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(receipts, 0);
}

#[test]
fn normal_receipt_retry_reopen_and_expiry() {
    let fixture = Fixture::new();
    let crypto = Crypto::new([7; 32]);
    let store = fixture.open(crypto.clone());
    let session = store.create_session("fixture", "Asset").unwrap();
    let nonce = asset_id().unwrap();
    let receipt = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            5,
            UploadClock::new(100, 100),
        )
        .unwrap();
    let id = store
        .commit_asset_upload_at(
            "fixture",
            &session.id,
            &receipt.id,
            "example.bin",
            b"first",
            101,
        )
        .unwrap();
    drop(store);
    let store = fixture.open(crypto);
    assert_eq!(
        store
            .commit_asset_upload_at(
                "fixture",
                &session.id,
                &receipt.id,
                "example.bin",
                b"first",
                102
            )
            .unwrap(),
        id
    );
    assert!(store
        .commit_asset_upload_at(
            "fixture",
            &session.id,
            &receipt.id,
            "example.bin",
            b"other",
            102
        )
        .is_err());
    assert_eq!(
        store
            .list_original_assets("fixture", &session.id)
            .unwrap()
            .len(),
        1
    );
    // Receipt expiry does not remove a retained original. A separate new
    // operation may intentionally create a distinct immutable original.
    let after_expiry = 101 + 24 * 60 * 60 * 1000 + 1;
    let next = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            "example.bin",
            5,
            UploadClock::new(after_expiry, after_expiry),
        )
        .unwrap();
    assert!(store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            5,
            UploadClock::new(100, after_expiry),
        )
        .is_err());
    assert!(store
        .commit_asset_upload_at(
            "fixture",
            &session.id,
            &receipt.id,
            "example.bin",
            b"first",
            after_expiry
        )
        .is_err());
    let second = store
        .commit_asset_upload_at(
            "fixture",
            &session.id,
            &next.id,
            "example.bin",
            b"first",
            after_expiry,
        )
        .unwrap();
    assert_ne!(id, second);
    assert_eq!(
        store
            .list_original_assets("fixture", &session.id)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        store
            .original_asset("fixture", &session.id, &id)
            .unwrap()
            .unwrap()
            .bytes,
        b"first"
    );
}

#[test]
fn normal_list_remove_and_cancel_are_separate_operations() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([8; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let nonce = asset_id().unwrap();
    let issued_at = crate::db::now_ms();
    let receipt = store
        .begin_asset_upload("fixture", &session.id, &nonce, issued_at, "example.bin", 1)
        .unwrap();
    let id = store
        .commit_asset_upload("fixture", &session.id, &receipt.id, "example.bin", b"x")
        .unwrap();
    assert!(!store
        .cancel_asset_upload("fixture", &session.id, &receipt.id)
        .unwrap());
    let listed = store.list_original_assets("fixture", &session.id).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, id);
    assert_eq!(listed[0].byte_len, 1);
    assert!(store
        .remove_original_asset("fixture", &session.id, &id)
        .unwrap());
    assert!(!store
        .remove_original_asset("fixture", &session.id, &id)
        .unwrap());
    assert!(store
        .list_original_assets("fixture", &session.id)
        .unwrap()
        .is_empty());
    assert!(store
        .commit_asset_upload("fixture", &session.id, &receipt.id, "example.bin", b"x")
        .is_err());
    assert!(store
        .begin_asset_upload("fixture", &session.id, &nonce, issued_at, "example.bin", 1)
        .is_err());
    let pending = store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            crate::db::now_ms(),
            "example.bin",
            1,
        )
        .unwrap();
    assert!(store
        .cancel_asset_upload("fixture", &session.id, &pending.id)
        .unwrap());
    assert!(store
        .commit_asset_upload("fixture", &session.id, &pending.id, "example.bin", b"x")
        .is_err());
}

#[test]
fn deleted_original_receipt_retires_after_reference_freshness() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([9; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let issued = 100;
    let nonce = asset_id().unwrap();
    let receipt = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            1,
            UploadClock::new(issued, issued),
        )
        .unwrap();
    let original = store
        .commit_asset_upload_at(
            "fixture",
            &session.id,
            &receipt.id,
            "example.bin",
            b"x",
            issued + 1,
        )
        .unwrap();
    assert!(store
        .remove_original_asset("fixture", &session.id, &original)
        .unwrap());
    let count = || {
        store
            .connection()
            .query_row(
                "SELECT COUNT(*) FROM session_asset_receipts WHERE id=?1",
                [&receipt.id],
                |r| r.get::<_, i64>(0),
            )
            .unwrap()
    };
    assert_eq!(count(), 1);
    let boundary = issued + 15 * 60 * 1000;
    let next = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            "next.bin",
            1,
            UploadClock::new(boundary, boundary),
        )
        .unwrap();
    assert_eq!(count(), 1);
    assert!(store
        .cancel_asset_upload("fixture", &session.id, &next.id)
        .unwrap());
    let later = boundary + 1;
    store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            "later.bin",
            1,
            UploadClock::new(later, later),
        )
        .unwrap();
    assert_eq!(count(), 0);
}

#[test]
fn detached_receipt_releases_only_live_session_slot() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([9; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let other_session = store.create_session("fixture", "Other session").unwrap();
    let other_owner = store.create_session("other", "Other owner").unwrap();
    retain(&store, "fixture", &session.id, "retained.bin", b"x").unwrap();
    let deleted = retain(&store, "fixture", &session.id, "removed.bin", b"y").unwrap();
    retain(&store, "fixture", &other_session.id, "other.bin", b"z").unwrap();
    retain(&store, "other", &other_owner.id, "other.bin", b"q").unwrap();
    let cancelled = store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            crate::db::now_ms(),
            "cancelled.bin",
            1,
        )
        .unwrap();
    assert!(store
        .cancel_asset_upload("fixture", &session.id, &cancelled.id)
        .unwrap());
    store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            crate::db::now_ms(),
            "pending.bin",
            1,
        )
        .unwrap();
    let counts = || {
        receipt_counts(
            &store.connection(),
            "fixture",
            &session.id,
            crate::db::now_ms(),
        )
        .unwrap()
    };
    assert_eq!(
        counts(),
        ReceiptCounts {
            session: 4,
            owner: 5,
            pending: 1,
            global: 6,
        }
    );
    assert!(store
        .remove_original_asset("fixture", &session.id, &deleted)
        .unwrap());
    assert_eq!(
        counts(),
        ReceiptCounts {
            session: 3,
            owner: 5,
            pending: 1,
            global: 6,
        }
    );
    let replacement = retain(&store, "fixture", &session.id, "removed.bin", b"y").unwrap();
    assert_ne!(replacement, deleted);
    assert_eq!(
        counts(),
        ReceiptCounts {
            session: 4,
            owner: 6,
            pending: 1,
            global: 7,
        }
    );
}

// Pure accounting assertions: no bulk uploads or resource pressure.
#[test]
fn receipt_admission_keeps_existing_physical_and_pending_limits() {
    let allowed = ReceiptCounts {
        session: 63,
        owner: 255,
        pending: 1,
        global: 1023,
    };
    assert!(allowed.has_capacity());
    assert!(!ReceiptCounts {
        session: 64,
        ..allowed
    }
    .has_capacity());
    assert!(!ReceiptCounts {
        owner: 256,
        ..allowed
    }
    .has_capacity());
    assert!(!ReceiptCounts {
        global: 1024,
        ..allowed
    }
    .has_capacity());
    assert!(!ReceiptCounts {
        pending: 2,
        ..allowed
    }
    .has_capacity());
}

#[test]
fn pending_receipt_count_bounds_normal_work() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([9; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let first = store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            crate::db::now_ms(),
            "example.bin",
            1,
        )
        .unwrap();
    let second = store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            crate::db::now_ms(),
            "example.bin",
            1,
        )
        .unwrap();
    assert!(store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            crate::db::now_ms(),
            "example.bin",
            1
        )
        .is_err());
    assert!(store
        .cancel_asset_upload("fixture", &session.id, &first.id)
        .unwrap());
    assert!(store
        .begin_asset_upload(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            crate::db::now_ms(),
            "example.bin",
            1
        )
        .is_ok());
    assert!(store
        .cancel_asset_upload("fixture", &session.id, &second.id)
        .unwrap());
}

#[test]
fn lost_begin_reply_recovers_same_operation_and_pending_discovery() {
    let fixture = Fixture::new();
    let crypto = Crypto::new([10; 32]);
    let store = fixture.open(crypto.clone());
    let session = store.create_session("fixture", "Asset").unwrap();
    let nonce = asset_id().unwrap();
    let first = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            3,
            UploadClock::new(100, 100),
        )
        .unwrap();
    drop(store);
    let store = fixture.open(crypto);
    let recovered = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            3,
            UploadClock::new(100, 101),
        )
        .unwrap();
    assert_eq!(first.id, recovered.id);
    assert!(recovered.expires_at >= first.expires_at);
    let listed = store
        .pending_asset_uploads_at("fixture", &session.id, 101)
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].receipt.id, recovered.id);
    assert_eq!(listed[0].declared_len, 3);
    assert!(listed[0].label == DisplayLabel::parse("example.bin").unwrap());
    assert_eq!(listed[0].client_reference, format!("100:{nonce}"));
    assert!(store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "changed.bin",
            3,
            UploadClock::new(100, 101),
        )
        .is_err());
    assert!(store
        .cancel_asset_upload("fixture", &session.id, &recovered.id)
        .unwrap());
    assert!(store
        .pending_asset_uploads_at("fixture", &session.id, 101)
        .unwrap()
        .is_empty());
    assert!(store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            3,
            UploadClock::new(100, 101),
        )
        .is_err());
    assert!(store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            "example.bin",
            3,
            UploadClock::new(101, 101),
        )
        .is_ok());
}

#[test]
fn pending_inactivity_and_absolute_bounds_release_active_slots() {
    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([11; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let nonce = asset_id().unwrap();
    let start = 100;
    let mut receipt = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            1,
            UploadClock::new(start, start),
        )
        .unwrap();
    let idle_nonce = asset_id().unwrap();
    let idle = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &idle_nonce,
            "idle.bin",
            1,
            UploadClock::new(start, start),
        )
        .unwrap();
    // Only the explicit recovered operation extends the pending inactivity
    // deadline; the inactive second receipt disappears from pending discovery.
    let mut now = receipt.expires_at - 1;
    receipt = store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            1,
            UploadClock::new(start, now),
        )
        .unwrap();
    now = idle.expires_at + 1;
    let pending = store
        .pending_asset_uploads_at("fixture", &session.id, now)
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].receipt.id, receipt.id);
    assert!(store
        .commit_asset_upload_at("fixture", &session.id, &idle.id, "idle.bin", b"x", now)
        .is_err());
    assert!(store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &asset_id().unwrap(),
            "new.bin",
            1,
            UploadClock::new(now, now),
        )
        .is_ok());
    let absolute = start + 60 * 60 * 1000;
    for _ in 0..5 {
        now = receipt.expires_at - 1;
        receipt = store
            .begin_asset_upload_at(
                "fixture",
                &session.id,
                &nonce,
                "example.bin",
                1,
                UploadClock::new(start, now),
            )
            .unwrap();
        assert!(receipt.expires_at <= absolute);
    }
    assert_eq!(receipt.expires_at, absolute);
    assert!(store
        .begin_asset_upload_at(
            "fixture",
            &session.id,
            &nonce,
            "example.bin",
            1,
            UploadClock::new(start, absolute),
        )
        .is_err());
    assert!(store
        .commit_asset_upload_at(
            "fixture",
            &session.id,
            &receipt.id,
            "example.bin",
            b"x",
            absolute
        )
        .is_err());
    assert!(store
        .list_original_assets("fixture", &session.id)
        .unwrap()
        .is_empty());
}

#[test]
fn exact_file_only_summary_resolves_metadata_after_reopen_and_remove() {
    let fixture = Fixture::new();
    let crypto = Crypto::new([12; 32]);
    let store = fixture.open(crypto.clone());
    let session = store.create_session("fixture", "Asset").unwrap();
    let first = retain(
        &store,
        "fixture",
        &session.id,
        "Beispiel.bin",
        b"\x00\xfffixture",
    )
    .unwrap();
    let second = retain(&store, "fixture", &session.id, "Other.bin", b"other").unwrap();
    drop(store);
    let store = fixture.open(crypto);
    let summary = store
        .asset_summary("fixture", &session.id, &first)
        .unwrap()
        .unwrap();
    assert_eq!(summary.id, first);
    assert_eq!(summary.label.as_str(), "Beispiel.bin");
    assert_eq!(summary.byte_len, b"\x00\xfffixture".len());
    assert_eq!(summary.digest, digest(b"\x00\xfffixture"));
    assert!(store
        .remove_original_asset("fixture", &session.id, &first)
        .unwrap());
    assert!(store
        .asset_summary("fixture", &session.id, &first)
        .unwrap()
        .is_none());
    assert_eq!(
        store
            .asset_summary("fixture", &session.id, &second)
            .unwrap()
            .unwrap()
            .label
            .as_str(),
        "Other.bin"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn native_retained_original_materializes_with_existing_confined_wrapper() {
    use crate::config::{SandboxConfig, SandboxRuntime};
    use crate::sandbox::{Sandbox, UidResolver};
    use std::sync::{atomic::AtomicBool, Arc};

    let fixture = Fixture::new();
    let store = fixture.open(Crypto::new([13; 32]));
    let session = store.create_session("fixture", "Asset").unwrap();
    let uid_for: Option<UidResolver> = if unsafe { libc::geteuid() } == 0 {
        Some(Arc::new(|_| Ok(20033)))
    } else {
        None
    };
    // Use the established helper discovery and the real native sandbox; no
    // local fallback, mocked writer, or detached direct-child shortcut.
    let sandbox = Sandbox::create(
        SandboxConfig {
            runtime: SandboxRuntime::Landlock,
            data_dir: fixture.0.join("native-workspace"),
            uid_base: 20000,
            command_timeout_ms: 10_000,
            max_output_bytes: 64 * 1024,
            code_timeout_ms: 10_000,
            code_max_output_bytes: 64 * 1024,
            code_max_heap_bytes: 32 * 1024 * 1024,
            cgroup_root: None,
            cgroup_memory_max_bytes: None,
            cgroup_pids_max: None,
            allow_network: false,
            shared_folders: Vec::new(),
        },
        uid_for,
        &mut |_| {},
    )
    .expect("real native sandbox helper for materialization");
    let dirs = sandbox.ensure("fixture").unwrap();
    let bytes = b"\x00\xff\x01original";
    let id = retain(&store, "fixture", &session.id, "example.bin", bytes).unwrap();
    let relative = store
        .materialize_original_asset(&sandbox, "fixture", &session.id, &id, None)
        .unwrap();
    let expected = format!(".hans-assets/{id}.bin");
    assert_eq!(relative, expected);
    let path = dirs.workspace.join(&relative);
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    assert_eq!(
        store
            .materialize_original_asset(&sandbox, "fixture", &session.id, &id, None)
            .unwrap(),
        relative
    );
    assert_eq!(std::fs::read(&path).unwrap(), bytes);

    // An ordinary changed workspace copy is independent of the immutable
    // retained original; an explicit repeat must not overwrite user work.
    std::fs::write(&path, b"ordinary edited copy").unwrap();
    assert!(store
        .materialize_original_asset(&sandbox, "fixture", &session.id, &id, None)
        .is_err());
    assert_eq!(std::fs::read(&path).unwrap(), b"ordinary edited copy");
    assert_eq!(
        store
            .original_asset("fixture", &session.id, &id)
            .unwrap()
            .unwrap()
            .bytes,
        bytes
    );

    // Existing ordinary pending-like file is not this operation's staging.
    // Its contents must survive an explicit copy conflict unchanged.
    let pending_id = retain(&store, "fixture", &session.id, "pending.bin", b"p").unwrap();
    let pending = dirs
        .workspace
        .join(".hans-assets")
        .join(format!("{pending_id}.pending"));
    std::fs::write(&pending, b"ordinary existing file").unwrap();
    assert!(store
        .materialize_original_asset(&sandbox, "fixture", &session.id, &pending_id, None)
        .is_err());
    assert_eq!(std::fs::read(&pending).unwrap(), b"ordinary existing file");
    assert!(!dirs
        .workspace
        .join(".hans-assets")
        .join(format!("{pending_id}.bin"))
        .exists());

    let cancelled_id = retain(&store, "fixture", &session.id, "cancelled.bin", b"c").unwrap();
    let cancelled = AtomicBool::new(true);
    assert!(store
        .materialize_original_asset(
            &sandbox,
            "fixture",
            &session.id,
            &cancelled_id,
            Some(&cancelled)
        )
        .is_err());
    assert!(!dirs
        .workspace
        .join(".hans-assets")
        .join(format!("{cancelled_id}.bin"))
        .exists());
    assert!(!dirs
        .workspace
        .join(".hans-assets")
        .join(format!("{cancelled_id}.pending"))
        .exists());
    assert_eq!(
        store
            .original_asset("fixture", &session.id, &cancelled_id)
            .unwrap()
            .unwrap()
            .bytes,
        b"c"
    );
}
