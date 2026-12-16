//! `hans prune` orchestration (#76): dry-run/apply for Ebene 1, opt-in
//! Ebene 2 (archived-only session trees) and opt-in Ebene 3 (audit_log
//! truncation with mandatory 0600 export). Offline prune never deletes
//! `assistant_draft` rows — only the in-server tick does (D4).

use crate::config::Config;
use crate::crypto::Crypto;
use crate::db::Store;
use crate::retention::{disposable_candidates, sweep_disposable, SweepCounts};
use crate::retention_audit::{prune_audit_log, AuditPruneReport};
use crate::retention_sessions::{prune_archived_sessions, SessionPruneReport};
use serde_json::{json, Value};
use std::path::Path;

/// Honesty boundary D6: retention is disk hygiene, not guaranteed erasure.
pub const HONESTY_NOTE: &str = "retention deletes rows/disk only; backups, WAL pre-checkpoint pages, client caches and provider-side copies are outside Hans and a restore can resurrect deleted rows (docs/retention.md D6)";

pub struct PruneOutcome {
    pub disposable: SweepCounts,
    pub sessions: SessionPruneReport,
    pub audit: AuditPruneReport,
}

/// Open the store in read-only mode for dry-run (never migrates, never
/// writes) or the offline prune open for apply (migrations run, drafts are
/// never swept). Dry-run needs an existing database file.
pub fn run_prune(
    config: &Config,
    apply: bool,
    audit_export: Option<&Path>,
    now: i64,
) -> Result<PruneOutcome, String> {
    let crypto = Crypto::from_config(
        config.encryption.key.as_deref(),
        &config.secret,
        config.encryption.required,
    )?;
    let store = if apply {
        Store::open_for_prune(&config.db, crypto)?
    } else {
        if !config.db.exists() {
            return Err(format!(
                "database not found: {} (start hans once to initialize it)",
                config.db.display()
            ));
        }
        Store::open_read_only(&config.db, crypto)?
    };
    let disposable = if apply {
        sweep_disposable(&store, &config.retention, now, false)?
    } else {
        disposable_candidates(&store, &config.retention, now)?
    };
    let sessions = prune_archived_sessions(&store, config, now, apply)?;
    let default_export;
    let export_path = if apply {
        match audit_export {
            Some(path) => Some(path),
            None => {
                default_export = std::path::PathBuf::from(format!(
                    "{}.audit-export-{now}.json",
                    config.db.display()
                ));
                Some(default_export.as_path())
            }
        }
    } else {
        None
    };
    let audit = prune_audit_log(&store, &config.retention, now, apply, export_path)?;
    Ok(PruneOutcome {
        disposable,
        sessions,
        audit,
    })
}

/// Payload-free JSON report for `hans prune` output.
pub fn outcome_json(config: &Config, apply: bool, outcome: &PruneOutcome, now: i64) -> Value {
    json!({
        "mode": if apply { "apply" } else { "dry-run" },
        "now": now,
        "db": config.db.display().to_string(),
        "retention": config.retention.summary_json(),
        "disposable": outcome.disposable,
        "sessions": outcome.sessions,
        "auditLog": outcome.audit,
        "draftsNeverDeletedOffline": true,
        "honestyNote": HONESTY_NOTE,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::validate_config;
    use serde_json::json;

    fn fixture(name: &str) -> (std::path::PathBuf, Config) {
        let dir = std::env::temp_dir().join(format!(
            "hans-retention-cli-{name}-{}-{}",
            std::process::id(),
            crate::db::now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let raw = json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "db": dir.join("hans.db"),
            "users": [{"username": "alice", "passwordHash": crate::auth::hash_password("pw").unwrap()}],
            "provider": {"type": "fake"},
            "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes")},
        });
        let config = validate_config(&raw, "test").unwrap();
        Store::open(&config.db).unwrap();
        (dir, config)
    }

    #[test]
    fn dry_run_never_writes_and_apply_never_touches_drafts() {
        let (dir, config) = fixture("drafts");
        let store = Store::open(&config.db).unwrap();
        let session = store.create_session("alice", "s").unwrap();
        store
            .add_message(
                &session.id,
                "alice",
                crate::db::NewMessage {
                    role: "assistant_draft",
                    content: "stale draft",
                    ..Default::default()
                },
            )
            .unwrap();
        store
            .add_message(
                &session.id,
                "alice",
                crate::db::NewMessage {
                    role: "user",
                    content: "old delivered queue",
                    ..Default::default()
                },
            )
            .unwrap();
        // Age the rows past the 14-day cutoff and the draft 24h cutoff.
        let old = crate::db::now_ms() - 40 * 24 * 60 * 60 * 1000;
        store
            .lock()
            .execute(
                "UPDATE messages SET created_at = ?1 WHERE role IN ('assistant_draft','user')",
                rusqlite::params![old],
            )
            .unwrap();
        let outcome = run_prune(&config, false, None, crate::db::now_ms()).unwrap();
        assert_eq!(outcome.disposable.drafts, 1);
        // Dry-run leaves the draft and message untouched.
        let count: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2);
        let outcome = run_prune(&config, true, None, crate::db::now_ms()).unwrap();
        assert_eq!(outcome.disposable.drafts, 0);
        let count: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM messages", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 2, "offline apply must never delete drafts");
        let _ = std::fs::remove_dir_all(dir);
    }
}
