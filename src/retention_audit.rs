//! Retention Ebene 3 (#76): `audit_log` truncation, CLI only (opt-in).
//!
//! Maintainer decision D5/D7 (2026-12-16): disabled by default
//! (`retention.auditLog.enabled=false`). Truncation is an offline
//! operator action: before deleting anything, the affected rows are
//! exported atomically with mode `0600` to an operator path (fail
//! closed when the export cannot be written). Deletion happens in one
//! immediate transaction that drops the append-only triggers, removes
//! rows older than the cutoff in bounded batches, restores the exact
//! triggers and writes one payload-free tombstone row (cutoff, count).

use crate::config::RetentionConfig;
use crate::db::Store;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::Serialize;
use std::io::Write;
use std::path::Path;

const DAY_MS: i64 = 24 * 60 * 60 * 1000;
const AUDIT_BATCH: i64 = 1000;

type AuditRow = (i64, String, String, String, Option<String>, i64);

const TRIGGER_RESTORE: &str = "CREATE TRIGGER audit_log_no_update
   BEFORE UPDATE ON audit_log
   BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
 CREATE TRIGGER audit_log_no_delete
   BEFORE DELETE ON audit_log
   BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;";

fn cutoff_for(retention: &RetentionConfig, now: i64) -> i64 {
    now - i64::from(retention.audit_log.days) * DAY_MS
}

/// Count rows older than the cutoff without writing anything (dry-run).
pub fn audit_candidates(
    store: &Store,
    retention: &RetentionConfig,
    now: i64,
) -> Result<u64, String> {
    if !retention.audit_log.enabled {
        return Ok(0);
    }
    let cutoff = cutoff_for(retention, now);
    let conn = store.lock();
    conn.query_row(
        "SELECT COUNT(*) FROM audit_log WHERE created_at < ?1",
        params![cutoff],
        |row| row.get::<_, i64>(0),
    )
    .map(|value| value.max(0) as u64)
    .map_err(|error| error.to_string())
}

/// Write `rows` as JSON to `path` atomically with mode `0600` on Unix.
/// The temporary file is created in the same directory; any failure leaves
/// the target untouched and returns an error (caller must not delete).
fn write_export(path: &Path, rows: &[AuditRow]) -> Result<(), String> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid audit export path: {}", path.display()))?;
    let temporary = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let payload: Vec<serde_json::Value> = rows
        .iter()
        .map(|(id, username, action, detail, ip, created_at)| {
            serde_json::json!({
                "id": id,
                "username": username,
                "action": action,
                "detail": detail,
                "ip": ip,
                "createdAt": created_at,
            })
        })
        .collect();
    let text = serde_json::to_string_pretty(&payload).map_err(|error| error.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        file.write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|error| {
                let _ = std::fs::remove_file(&temporary);
                format!("cannot write {}: {error}", temporary.display())
            })?;
    }
    #[cfg(not(unix))]
    {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)
            .map_err(|error| format!("cannot write {}: {error}", temporary.display()))?;
        file.write_all(text.as_bytes())
            .and_then(|_| file.sync_all())
            .map_err(|error| {
                let _ = std::fs::remove_file(&temporary);
                format!("cannot write {}: {error}", temporary.display())
            })?;
    }
    std::fs::rename(&temporary, path).map_err(|error| {
        let _ = std::fs::remove_file(&temporary);
        format!("cannot replace {}: {error}", path.display())
    })
}

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPruneReport {
    pub enabled: bool,
    pub cutoff_ms: Option<i64>,
    pub candidates: u64,
    pub deleted: u64,
    pub exported_rows: u64,
    pub export_path: Option<String>,
    pub tombstone_written: bool,
    pub applied: bool,
}

/// Ebene 3 truncation. Dry-run (`apply=false`) counts only. Apply requires a
/// writable export path whenever rows are eligible; the export runs before
/// the deletion transaction. One transaction drops and restores the exact
/// append-only triggers and writes one tombstone row.
pub fn prune_audit_log(
    store: &Store,
    retention: &RetentionConfig,
    now: i64,
    apply: bool,
    export_path: Option<&Path>,
) -> Result<AuditPruneReport, String> {
    let mut report = AuditPruneReport {
        enabled: retention.audit_log.enabled,
        applied: apply && retention.audit_log.enabled,
        ..Default::default()
    };
    if !retention.audit_log.enabled {
        return Ok(report);
    }
    let cutoff = cutoff_for(retention, now);
    report.cutoff_ms = Some(cutoff);
    if !apply {
        let count: i64 = store
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE created_at < ?1",
                params![cutoff],
                |row| row.get(0),
            )
            .map_err(|error| error.to_string())?;
        report.candidates = count.max(0) as u64;
        return Ok(report);
    }
    let rows: Vec<AuditRow> = {
        let conn = store.lock();
        let mut statement = conn
            .prepare(
                "SELECT id, username, action, detail, ip, created_at
                   FROM audit_log WHERE created_at < ?1 ORDER BY id",
            )
            .map_err(|error| error.to_string())?;
        let mapped = statement
            .query_map(params![cutoff], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            })
            .map_err(|error| error.to_string())?;
        mapped
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    report.candidates = rows.len() as u64;
    if rows.is_empty() {
        return Ok(report);
    }
    let path = export_path
        .ok_or_else(|| "audit export path is required before audit_log truncation".to_string())?;
    write_export(path, &rows)?;
    report.exported_rows = rows.len() as u64;
    report.export_path = Some(path.display().to_string());

    let mut conn = store.lock();
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| error.to_string())?;
    drop_triggers(&transaction)?;
    let mut deleted = 0u64;
    loop {
        let changes = transaction
            .execute(
                "DELETE FROM audit_log WHERE id IN (
                   SELECT id FROM audit_log WHERE created_at < ?1 ORDER BY id LIMIT ?2)",
                params![cutoff, AUDIT_BATCH],
            )
            .map_err(|error| error.to_string())?;
        deleted += changes as u64;
        if changes == 0 || (changes as i64) < AUDIT_BATCH {
            break;
        }
    }
    transaction
        .execute_batch(TRIGGER_RESTORE)
        .map_err(|error| format!("cannot restore audit_log triggers: {error}"))?;
    let detail = serde_json::json!({"cutoff": cutoff, "deleted": deleted}).to_string();
    transaction
        .execute(
            "INSERT INTO audit_log (username, action, detail, ip, created_at)
             VALUES ('system', 'retention.audit_tombstone', ?1, NULL, ?2)",
            params![detail, now],
        )
        .map_err(|error| error.to_string())?;
    transaction.commit().map_err(|error| error.to_string())?;
    report.deleted = deleted;
    report.tombstone_written = true;
    Ok(report)
}

fn drop_triggers(conn: &Connection) -> Result<(), String> {
    conn.execute_batch(
        "DROP TRIGGER IF EXISTS audit_log_no_update;
         DROP TRIGGER IF EXISTS audit_log_no_delete;",
    )
    .map_err(|error| format!("cannot drop audit_log triggers: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{validate_config, Config};
    use crate::db::now_ms;
    use serde_json::json;

    fn fixture(name: &str) -> (std::path::PathBuf, Config, Store) {
        let dir = std::env::temp_dir().join(format!(
            "hans-retention-audit-{name}-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let raw = json!({
            "secret": "0123456789abcdef0123456789abcdef",
            "db": dir.join("hans.db"),
            "users": [{"username": "alice", "passwordHash": "scrypt$test", "role": "admin"}],
            "provider": {"type": "fake"},
            "sandbox": {"runtime": "local", "dataDir": dir.join("sandboxes")},
            "retention": {"auditLog": {"enabled": true, "days": 30}},
        });
        let config = validate_config(&raw, "test").unwrap();
        let store = Store::open(&config.db).unwrap();
        (dir, config, store)
    }

    #[test]
    fn disabled_audit_truncation_is_a_noop() {
        let (dir, _config, store) = fixture("disabled");
        store.audit("alice", "test", "old", None).unwrap();
        let disabled = RetentionConfig::default();
        let report = prune_audit_log(&store, &disabled, now_ms(), true, None).unwrap();
        assert!(!report.enabled);
        assert_eq!(report.candidates, 0);
        let count: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get(0))
            .unwrap();
        assert_eq!(count, 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn apply_exports_0600_restores_triggers_and_writes_tombstone() {
        let (dir, config, store) = fixture("apply");
        let now = now_ms();
        let old = now - 40 * DAY_MS;
        let recent = now - DAY_MS;
        {
            let conn = store.lock();
            conn.execute(
                "INSERT INTO audit_log (username, action, detail, ip, created_at)
                 VALUES ('alice', 'old.action', 'old detail', NULL, ?1)",
                params![old],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO audit_log (username, action, detail, ip, created_at)
                 VALUES ('alice', 'recent.action', 'recent detail', NULL, ?1)",
                params![recent],
            )
            .unwrap();
        }
        let dry = prune_audit_log(&store, &config.retention, now, false, None).unwrap();
        assert_eq!(dry.candidates, 1);
        assert_eq!(dry.deleted, 0);
        assert!(!dry.tombstone_written);
        // Apply without an export path fails closed before deleting.
        let missing = prune_audit_log(&store, &config.retention, now, true, None).unwrap_err();
        assert!(missing.contains("export path"), "{missing}");
        let old_count: i64 = store
            .lock()
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'old.action'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(old_count, 1);

        let export = dir.join("audit-export.json");
        let applied = prune_audit_log(&store, &config.retention, now, true, Some(&export)).unwrap();
        assert_eq!(applied.deleted, 1);
        assert_eq!(applied.exported_rows, 1);
        assert!(applied.tombstone_written);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&export).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let exported: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&export).unwrap()).unwrap();
        assert_eq!(exported.as_array().unwrap().len(), 1);
        assert_eq!(exported[0]["action"], "old.action");

        let conn = store.lock();
        let old_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'old.action'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(old_count, 0);
        let recent_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'recent.action'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(recent_count, 1);
        let tombstones: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE action = 'retention.audit_tombstone'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tombstones, 1);
        // The append-only triggers are restored exactly.
        let denied = conn
            .execute("DELETE FROM audit_log WHERE action = 'recent.action'", [])
            .unwrap_err();
        assert!(denied.to_string().contains("append-only"), "{denied}");
        drop(conn);
        let _ = std::fs::remove_dir_all(dir);
    }
}
