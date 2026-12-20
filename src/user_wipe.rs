//! Cascading store cleanup for user deletion (issue #131).
//!
//! The operator config file is the user directory; everything else is keyed by
//! the owner name in SQLite. Instead of a hand-maintained list that silently
//! misses a future table, this walks `sqlite_master` and deletes rows from any
//! table carrying a `username` or `owner` column. `sessions` is deleted last so
//! foreign-key cascades still cover rows reached only through a session, and
//! the append-only `audit_log` is never touched (the audit trail must outlive
//! the account it describes).
//!
//! Sandbox UIDs are retired, never recycled: the allocation row is copied into
//! `sandbox_uid_tombstones` before it is deleted, so a process that survived
//! the old tenant can never share a kernel UID with a later account. Only the
//! highest tombstone is kept: allocation reads the maximum UID across live
//! rows and tombstones, so it is a high-water mark and the table stays bounded.
//! The guarantee starts at the upgrade that introduced tombstones: UIDs of
//! users deleted by an older build have no row and may be reallocated once.
//!
//! `wipe_store` runs in one immediate transaction: either all of the user's
//! rows are gone or none are. It cannot roll back `App::wipe_user_data`, which
//! runs before it (browser profiles, workspace tree, MCP connections).

use crate::db::Store;
use rusqlite::{params, Connection, TransactionBehavior};
use std::path::Path;

/// Tables that must survive a user wipe.
const KEEP: &[&str] = &["audit_log"];

/// Every `(table, column)` pair whose rows belong to one owner. `audit_log`
/// is excluded by the caller, not here, so both wipe and residual checks agree
/// on what the schema contains.
fn owner_columns(conn: &Connection) -> Result<Vec<(String, String)>, String> {
    let tables: Vec<String> = {
        let mut statement = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
            .map_err(|error| error.to_string())?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|error| error.to_string())?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|error| error.to_string())?
    };
    let mut pairs = Vec::new();
    for table in tables {
        if KEEP.contains(&table.as_str()) {
            continue;
        }
        let columns: Vec<String> = {
            let mut statement = conn
                .prepare("SELECT name FROM pragma_table_info(?1)")
                .map_err(|error| error.to_string())?;
            let rows = statement
                .query_map(params![table], |row| row.get::<_, String>(0))
                .map_err(|error| error.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|error| error.to_string())?
        };
        for column in ["username", "owner"] {
            if columns.iter().any(|name| name == column) {
                pairs.push((table.clone(), column.to_string()));
            }
        }
    }
    Ok(pairs)
}

/// Whether a name still owns database rows, a sandbox UID/binding or a
/// workspace directory.
///
/// Reusing such a name would hand the old owner's data (and, because the DEK
/// is derived from the name, its decryptability) to the new account.
/// Create/rename refuse it with `409`; a `users` reload that would add the
/// name is rejected.
pub fn residual_state(store: &Store, username: &str, data_dir: &Path) -> Result<bool, String> {
    if data_dir.join(username).exists() {
        return Ok(true);
    }
    let conn = store.lock();
    for (table, column) in owner_columns(&conn)? {
        let sql = format!("SELECT EXISTS(SELECT 1 FROM \"{table}\" WHERE \"{column}\" = ?1)");
        let exists: bool = conn
            .query_row(&sql, params![username], |row| row.get(0))
            .map_err(|error| error.to_string())?;
        if exists {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn wipe_store(store: &Store, username: &str) -> Result<(), String> {
    let mut conn = store.connection();
    let transaction = conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| error.to_string())?;
    // Retire before deleting: allocation only ever moves forward.
    for table in ["sandbox_uids", "sandbox_bindings"] {
        transaction
            .execute(
                &format!(
                    "INSERT OR IGNORE INTO sandbox_uid_tombstones (uid, created_at)
                     SELECT uid, created_at FROM {table} WHERE username = ?1"
                ),
                params![username],
            )
            .map_err(|error| error.to_string())?;
    }
    // Allocation consults only the maximum UID across live rows and
    // tombstones, so the maximum tombstone is a high-water mark: older rows
    // add no protection and would otherwise grow without bound.
    transaction
        .execute(
            "DELETE FROM sandbox_uid_tombstones
              WHERE uid < (SELECT MAX(uid) FROM sandbox_uid_tombstones)",
            [],
        )
        .map_err(|error| error.to_string())?;
    let pairs = owner_columns(&transaction)?;
    for (table, column) in &pairs {
        if table == "sessions" {
            continue;
        }
        let sql = format!("DELETE FROM \"{table}\" WHERE \"{column}\" = ?1");
        transaction
            .execute(&sql, params![username])
            .map_err(|error| error.to_string())?;
    }
    if pairs.iter().any(|(table, _)| table == "sessions") {
        transaction
            .execute(
                "DELETE FROM sessions WHERE username = ?1",
                params![username],
            )
            .map_err(|error| error.to_string())?;
    }
    // `mcp_event_subscriptions` is keyed by automation id only (no owner
    // column and no FK), so the generic owner wipe cannot reach it. The
    // automations are gone by now; the same orphan sweep that runs at startup
    // removes the subscription rows immediately instead of on the next boot.
    crate::mcp_event_store::sweep_orphans(&transaction)?;
    transaction.commit().map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Store;

    fn fixture(name: &str) -> (Store, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "hans-user-wipe-{name}-{}-{}",
            std::process::id(),
            crate::db::random_id("t")
        ));
        std::fs::create_dir_all(&dir).unwrap();
        (Store::open(&dir.join("hans.db")).unwrap(), dir)
    }

    #[test]
    fn wipe_removes_owned_rows_but_not_audit_or_other_users() {
        let (store, dir) = fixture("rows");
        {
            let conn = store.lock();
            for (id, owner) in [("s1", "alice"), ("s2", "bob")] {
                conn.execute(
                    "INSERT INTO sessions (id, username, title, created_at, updated_at) VALUES (?1, ?2, '', 1, 1)",
                    params![id, owner],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO messages (session_id, role, content, created_at) VALUES (?1, 'user', 'x', 1)",
                    params![id],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO sandbox_uids (username, uid, created_at) VALUES (?1, ?2, 1)",
                    params![owner, if owner == "alice" { 1000 } else { 1001 }],
                )
                .unwrap();
            }
            conn.execute(
                "INSERT INTO audit_log (username, action, detail, created_at) VALUES ('alice', 'login', 'password', 1)",
                [],
            )
            .unwrap();
            // An automation and its MCP event subscription: the subscription
            // table has no owner column and no FK, so only the orphan sweep
            // can remove it.
            for (automation, owner) in [("auto-a", "alice"), ("auto-b", "bob")] {
                conn.execute(
                    "INSERT INTO automations (id, username, session_id, next_due_at, created_at, updated_at)
                     VALUES (?1, ?2, 'ses_x', 0, 0, 0)",
                    params![automation, owner],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO mcp_event_subscriptions (automation_id, server, event_name, updated_at)
                     VALUES (?1, 'srv', 'evt', 0)",
                    params![automation],
                )
                .unwrap();
            }
        }
        assert!(residual_state(&store, "alice", &dir).unwrap());
        wipe_store(&store, "alice").unwrap();
        let conn = store.lock();
        let count = |sql: &str| -> i64 { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
        assert_eq!(
            count("SELECT COUNT(*) FROM sessions WHERE username='alice'"),
            0
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM messages WHERE session_id='s1'"),
            0
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM sandbox_uids WHERE username='alice'"),
            0
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM audit_log WHERE username='alice'"),
            1
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM sessions WHERE username='bob'"),
            1
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM messages WHERE session_id='s2'"),
            1
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM mcp_event_subscriptions WHERE automation_id='auto-a'"),
            0,
            "a wiped owner's event subscription must not wait for the next startup sweep"
        );
        assert_eq!(
            count("SELECT COUNT(*) FROM mcp_event_subscriptions WHERE automation_id='auto-b'"),
            1
        );
        drop(conn);
        assert!(!residual_state(&store, "alice", &dir).unwrap());
        assert!(residual_state(&store, "bob", &dir).unwrap());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn wiped_sandbox_uids_are_never_reallocated() {
        let (store, dir) = fixture("uid");
        let first = store.allocate_uid("alice", 20000).unwrap();
        assert_eq!(first, 20000);
        wipe_store(&store, "alice").unwrap();
        let second = store.allocate_uid("bob", 20000).unwrap();
        assert!(second > first, "a wiped UID must stay retired: {second}");
        wipe_store(&store, "bob").unwrap();
        let third = store.allocate_uid("carol", 20000).unwrap();
        assert!(third > second, "allocation only moves forward: {third}");
        // Tombstones are a high-water mark, not an ever-growing log.
        let tombstones: i64 = store
            .lock()
            .query_row("SELECT COUNT(*) FROM sandbox_uid_tombstones", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(tombstones, 1);
        let _ = std::fs::remove_dir_all(dir);
    }
}
